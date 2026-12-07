// SPDX-License-Identifier: Apache-2.0

//! The CI matrix: which suites run in which tmachine environment and
//! installer, read from a file such as `tests/suites/ci-matrix.yaml`.
//!
//! `matrix` prints the rows as the jobs of a GitHub Actions matrix, and
//! `run --matrix` takes a suite's settings from the file. Names a row uses
//! must be defined, so a typo fails before any job starts. Whether an
//! environment or an installer exists is left to `run`, which knows the
//! tmachine configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

/// A matrix file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Matrix {
    installers: BTreeMap<String, Installer>,
    suites: BTreeMap<String, Suite>,
    rows: Vec<Row>,
}

/// The settings of a tmachine installer that the workflow needs.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Installer {
    /// The installer runs a compute driver as an external service, which needs
    /// inputs that only some callers build.
    external_driver: bool,
    /// The installer upgrades from the latest release of this package, such
    /// as `deb`, which the job downloads.
    upgrade_package: Option<String>,
}

/// What a row runs: the runner's `run` flags of the same names.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suite {
    /// The workspace under `tests/suites/`, the runner's `--family`.
    pub path: String,
    pub package: Option<String>,
    pub disruption: Option<String>,
    pub test_threads: Option<NonZeroUsize>,
    pub test_timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct Row {
    suite: String,
    environment: String,
    installer: String,
}

/// The rows `jobs` keeps.
pub struct Select<'a> {
    /// Only suites whose path is this workspace or under it.
    pub family: Option<&'a str>,
    pub external_drivers: bool,
    pub upgrade_source: bool,
}

/// One job of the GitHub Actions matrix. The workflow passes `suite`,
/// `environment` and `installer` back to `run --matrix`; the other fields are
/// what it needs before the runner starts.
#[derive(Debug, Serialize)]
pub struct Job<'a> {
    suite: &'a str,
    family: &'a str,
    environment: &'a str,
    installer: &'a str,
    /// The suffix of the results artifact's name.
    artifact: String,
    /// The prebuilt bundle artifact of the suite's workspace, without the
    /// target the workflow builds it for.
    bundle: String,
    upgrade_package: Option<&'a str>,
}

impl Matrix {
    pub fn load(path: &Path) -> Result<Self> {
        let yaml =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Self::parse(&yaml).with_context(|| format!("{}", path.display()))
    }

    fn parse(yaml: &str) -> Result<Self> {
        let matrix: Self = serde_saphyr::from_str(yaml)?;
        let mut seen = BTreeSet::new();
        for row in &matrix.rows {
            let at = format!(
                "row {{ suite: {}, environment: {}, installer: {} }}",
                row.suite, row.environment, row.installer
            );
            ensure!(
                matrix.suites.contains_key(&row.suite),
                "{at}: no suite {} under suites",
                row.suite
            );
            ensure!(
                matrix.installers.contains_key(&row.installer),
                "{at}: no installer {} under installers",
                row.installer
            );
            ensure!(seen.insert(row), "{at} is listed twice");
        }
        Ok(matrix)
    }

    /// The suite called `name`.
    pub fn suite(&self, name: &str) -> Result<&Suite> {
        self.suites
            .get(name)
            .with_context(|| format!("no suite {name} under suites"))
    }

    /// The jobs of the rows `select` keeps, in the file's order. Keeping none
    /// is an error, as it is most likely a mistyped family.
    pub fn jobs(&self, select: &Select) -> Result<Vec<Job<'_>>> {
        let jobs: Vec<_> = self
            .rows
            .iter()
            .filter_map(|row| {
                let suite = &self.suites[&row.suite];
                let installer = &self.installers[&row.installer];
                let in_family = select.family.is_none_or(|family| {
                    suite.path == family || suite.path.starts_with(&format!("{family}/"))
                });
                let wanted = in_family
                    && (!installer.external_driver || select.external_drivers)
                    && (installer.upgrade_package.is_none() || select.upgrade_source);
                wanted.then(|| Job {
                    suite: &row.suite,
                    family: &suite.path,
                    environment: &row.environment,
                    installer: &row.installer,
                    artifact: format!("{}-{}-{}", row.suite, row.environment, row.installer)
                        .replace('/', "-"),
                    bundle: format!("openshell-e2e-bundle-{}", suite.path.replace('/', "-")),
                    upgrade_package: installer.upgrade_package.as_deref(),
                })
            })
            .collect();
        ensure!(
            !jobs.is_empty(),
            "no rows match family {:?}",
            select.family.unwrap_or_default()
        );
        Ok(jobs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "
installers:
  deb: {}
  deb-external-docker-driver: { external_driver: true }
  deb-upgrade-source: { upgrade_package: deb }
suites:
  conformance: { path: conformance, test_threads: 4 }
  drivers/docker: { path: drivers/docker }
  features/cdi: { path: features, package: cdi }
  continuity/upgrade: { path: continuity, disruption: upgrade }
rows:
  - { suite: conformance, environment: ubuntu-docker-rootful, installer: deb }
  - { suite: conformance, environment: ubuntu-docker-rootful, installer: deb-external-docker-driver }
  - { suite: drivers/docker, environment: ubuntu-docker-rootful, installer: deb }
  - { suite: features/cdi, environment: ubuntu-docker-rootful-cdi, installer: deb }
  - { suite: continuity/upgrade, environment: ubuntu-docker-rootful, installer: deb-upgrade-source }
";

    const ALL: Select = Select {
        family: None,
        external_drivers: true,
        upgrade_source: true,
    };

    fn suites(select: &Select) -> Vec<String> {
        let matrix = Matrix::parse(FILE).unwrap();
        let jobs = matrix.jobs(select).unwrap();
        jobs.iter()
            .map(|job| format!("{} {}", job.suite, job.installer))
            .collect()
    }

    #[test]
    fn lists_what_the_workflow_needs() {
        let matrix = Matrix::parse(FILE).unwrap();
        let jobs = serde_json::to_value(matrix.jobs(&ALL).unwrap()).unwrap();
        assert_eq!(
            jobs[3],
            serde_json::json!({
                "suite": "features/cdi",
                "family": "features",
                "environment": "ubuntu-docker-rootful-cdi",
                "installer": "deb",
                "artifact": "features-cdi-ubuntu-docker-rootful-cdi-deb",
                "bundle": "openshell-e2e-bundle-features",
                "upgrade_package": null,
            })
        );
        assert_eq!(jobs[2]["bundle"], "openshell-e2e-bundle-drivers-docker");
        assert_eq!(jobs[4]["upgrade_package"], "deb");
    }

    #[test]
    fn selects_a_family_by_path_and_leaves_out_optional_inputs() {
        let none = Select {
            family: None,
            external_drivers: false,
            upgrade_source: false,
        };
        assert_eq!(
            suites(&none),
            ["conformance deb", "drivers/docker deb", "features/cdi deb"]
        );
        let drivers = Select {
            family: Some("drivers"),
            ..none
        };
        assert_eq!(suites(&drivers), ["drivers/docker deb"]);
        let continuity = Select {
            family: Some("continuity"),
            ..ALL
        };
        assert_eq!(
            suites(&continuity),
            ["continuity/upgrade deb-upgrade-source"]
        );
        let typo = Select {
            family: Some("driver"),
            ..ALL
        };
        assert!(Matrix::parse(FILE).unwrap().jobs(&typo).is_err());
    }

    #[test]
    fn rejects_mistakes_when_read() {
        let cases = [
            (
                "rootful-cdi, installer: deb }",
                "rootful-cdi, installer: rpm }",
                "no installer rpm",
            ),
            (
                "suite: features/cdi,",
                "suite: features/cdx,",
                "no suite features/cdx",
            ),
            (
                "upgrade_package: deb",
                "upgrade_pakage: deb",
                "upgrade_pakage",
            ),
            ("test_threads: 4", "test_threads: 0", ""),
        ];
        for (from, to, message) in cases {
            assert_eq!(FILE.matches(from).count(), 1, "{from}");
            let err = Matrix::parse(&FILE.replace(from, to)).unwrap_err();
            assert!(format!("{err:#}").contains(message), "{to}: {err:#}");
        }
        let twice = format!(
            "{FILE}  - {{ suite: features/cdi, environment: ubuntu-docker-rootful-cdi, installer: deb }}\n"
        );
        let err = Matrix::parse(&twice).unwrap_err();
        assert!(err.to_string().contains("listed twice"), "{err}");
    }

    /// The repository's own file is valid.
    #[test]
    fn the_ci_matrix_is_valid() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../suites/ci-matrix.yaml");
        // The Nix build sees only the runner's sources.
        if path.exists() {
            Matrix::load(&path).unwrap();
        }
    }
}
