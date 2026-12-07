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

    /// The repository's matrix file reads. Branch Checks runs this; the Nix
    /// build, which sees only the runner's sources, skips it.
    #[test]
    fn the_ci_matrix_is_valid() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../suites/ci-matrix.yaml");
        if path.exists() {
            Matrix::load(&path).unwrap();
        }
    }
}
