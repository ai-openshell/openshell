// SPDX-License-Identifier: Apache-2.0

//! The CI matrix: which suites run in which tmachine environment and
//! installer, read from a file such as `tests/suites/ci-matrix.yaml`.
//!
//! `matrix` prints the rows as the jobs of a GitHub Actions matrix, and
//! `run --matrix` runs a suite. A suite is a set of `run` flags, which the
//! runner parses as it parses typed ones, so both get the same checks. Whether
//! an environment or an installer exists is left to `run`, which knows the
//! tmachine configuration.

use std::collections::{BTreeMap, BTreeSet};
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

/// A tmachine installer the rows use. Listing it catches a mistyped
/// installer name before any job starts.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Installer {
    /// The installer runs the standalone Kubernetes compute driver, a binary
    /// only some callers build, so its rows run only when asked for.
    kubernetes_driver: bool,
}

/// What a row runs: the `run` flags of the same names.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suite {
    family: String,
    package: Option<String>,
    disruption: Option<String>,
    test_threads: Option<u64>,
    test_timeout: Option<u64>,
}

impl Suite {
    /// The suite as `run` flags.
    pub fn flags(&self) -> Vec<String> {
        let mut flags = vec!["--family".to_string(), self.family.clone()];
        let options = [
            ("--package", self.package.clone()),
            ("--disruption", self.disruption.clone()),
            ("--test-threads", self.test_threads.map(|n| n.to_string())),
            ("--test-timeout", self.test_timeout.map(|n| n.to_string())),
        ];
        for (flag, value) in options {
            if let Some(value) = value {
                flags.extend([flag.to_string(), value]);
            }
        }
        flags
    }
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct Row {
    suite: String,
    environment: String,
    #[serde(default)]
    features: Vec<String>,
    /// This row needs the standalone driver even if other rows use the same installer.
    #[serde(default, skip_serializing)]
    kubernetes_driver: bool,
    installer: String,
}

/// The rows `jobs` keeps.
pub struct Select<'a> {
    /// Only suites whose path is this workspace or under it.
    pub family: Option<&'a str>,
    /// Include the rows whose installer needs the Kubernetes driver binary.
    pub kubernetes_driver: bool,
}

/// One job of the GitHub Actions matrix. The workflow passes `suite`,
/// `environment`, `features` and `installer` back to `run --matrix`; the other fields are
/// what it needs before the runner starts.
#[derive(Debug, Serialize)]
pub struct Job<'a> {
    #[serde(flatten)]
    row: &'a Row,
    family: &'a str,
    label: String,
    /// The suffix of the results artifact's name.
    artifact: String,
    /// The prebuilt bundle artifact of the suite's workspace, without the
    /// target the workflow builds it for.
    bundle: String,
}

impl Select<'_> {
    /// Whether to run a row of `suite` installed by `installer`.
    fn admits(&self, suite: &Suite, needs_driver: bool) -> bool {
        let in_family = self.family.is_none_or(|family| {
            suite.family == family || suite.family.starts_with(&format!("{family}/"))
        });
        in_family && (!needs_driver || self.kubernetes_driver)
    }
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
            tmachine::validate_selection(&row.environment, &row.features)?;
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
            let key = (&row.suite, &row.environment, &row.features, &row.installer);
            ensure!(seen.insert(key), "{at} is listed twice");
        }
        Ok(matrix)
    }

    pub fn check_row(
        &self,
        suite: &str,
        environment: &str,
        features: &[String],
        installer: &str,
    ) -> Result<()> {
        ensure!(
            self.rows.iter().any(|row| row.suite == suite
                && row.environment == environment
                && row.features == features
                && row.installer == installer),
            "no matrix row for {suite} / {environment} / {installer} with features {features:?}; repeat --feature in row order"
        );
        Ok(())
    }

    pub fn suites(&self) -> impl Iterator<Item = (&String, &Suite)> {
        self.suites.iter()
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
                // `load` checked that every row's suite and installer exist.
                let suite = &self.suites[&row.suite];
                let installer = &self.installers[&row.installer];
                let needs_driver = row.kubernetes_driver || installer.kubernetes_driver;
                select.admits(suite, needs_driver).then(|| {
                    let label = tmachine::Selection {
                        environment: row.environment.clone(),
                        features: row.features.clone(),
                    }
                    .to_string();
                    Job {
                        row,
                        family: &suite.family,
                        artifact: format!("{}-{label}-{}", row.suite, row.installer)
                            .replace('/', "-"),
                        label,
                        bundle: format!("openshell-e2e-bundle-{}", suite.family.replace('/', "-")),
                    }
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

#[test]
fn additions_distinguish_rows_and_preserve_order() {
    let matrix = Matrix::parse(
        r"
installers: {ha: {}}
suites: {conformance: {family: conformance}}
rows:
  - {suite: conformance, environment: base, features: [postgres], installer: ha}
  - {suite: conformance, environment: base, features: [ipv6, postgres], installer: ha}
  - {suite: conformance, environment: plain, installer: ha}
  - {suite: conformance, environment: base, features: [external-driver], installer: ha, kubernetes_driver: true}
",
    )
    .unwrap();
    let jobs = matrix
        .jobs(&Select {
            family: None,
            kubernetes_driver: false,
        })
        .unwrap();
    assert_eq!(jobs.len(), 3);
    let all = matrix
        .jobs(&Select {
            family: None,
            kubernetes_driver: true,
        })
        .unwrap();
    assert_eq!(all.len(), 4);
    assert_eq!(all[3].label, "base+external-driver");
    let job = serde_json::to_value(&jobs[1]).unwrap();
    assert_eq!(job["environment"], "base");
    assert_eq!(job["features"], serde_json::json!(["ipv6", "postgres"]));
    assert_eq!(job["label"], "base+ipv6+postgres");
    assert_ne!(jobs[0].artifact, jobs[1].artifact);
    assert_eq!(jobs[2].label, "plain");
    assert!(matrix.check_row("conformance", "base", &[], "ha").is_err());
}
