// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Isolated QEMU test machines provisioned with Ansible.
//!
//! The `tmachine` binary drives one-shot `setup`, `install`, and `test`
//! commands. Callers that need to act on a running machine use [`Session`].
//! A binary that starts machines should run its work in [`until_signal`], so
//! a `SIGTERM` does not leave QEMU running.

pub mod ansible;
pub mod config;
mod qemu;

pub use qemu::{EnvironmentDisk, Session, install, ssh_port, test, until_signal};

use anyhow::{Context, Result, ensure};
use config::{Config, Environment};
use std::fmt;
use std::path::Path;

#[derive(clap::Args, Debug)]
pub struct Selection {
    pub environment: String,
    /// Append a feature to the environment (repeat in layer order).
    #[arg(long = "feature")]
    pub features: Vec<String>,
}

/// Display a selection borrowed from a matrix row without copying its fields.
pub struct SelectionLabel<'a>(pub &'a str, pub &'a [String]);

impl fmt::Display for SelectionLabel<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)?;
        for feature in self.1 {
            write!(f, "+{feature}")?;
        }
        Ok(())
    }
}

impl fmt::Display for Selection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        SelectionLabel(&self.environment, &self.features).fmt(f)
    }
}

pub fn validate_selection(environment: &str, features: &[String]) -> Result<()> {
    let valid = |name: &str| {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    ensure!(
        valid(environment),
        "invalid environment {environment:?}; pass additions with --feature"
    );
    for feature in features {
        ensure!(valid(feature), "invalid feature {feature:?}");
    }
    Ok(())
}

pub struct ResolvedEnvironment {
    pub disk: EnvironmentDisk,
    pub environment: Environment,
}

impl Selection {
    pub async fn resolve(
        &self,
        config: &Config,
        dir: Option<&Path>,
    ) -> Result<ResolvedEnvironment> {
        validate_selection(&self.environment, &self.features)?;
        if self.features.is_empty() {
            let environment = config.environment(&self.environment)?.clone();
            let disk = EnvironmentDisk::resolve(self, dir).await?;
            return Ok(ResolvedEnvironment { disk, environment });
        }
        // Only the configured resolver may supply executable hooks. An
        // external directory cannot authorize its own contents or hooks.
        let disk = EnvironmentDisk::resolve(self, None).await?;
        if let Some(path) = dir {
            ensure!(
                path.canonicalize()? == disk.path(),
                "--environment-dir must point to the resolver output for {self:?}"
            );
        }
        let environment = self.read_selection(disk.path())?;
        Ok(ResolvedEnvironment { disk, environment })
    }

    fn read_selection(&self, dir: &Path) -> Result<Environment> {
        let metadata =
            std::fs::read(dir.join("selection.json")).context("read resolved selection")?;
        let env: Environment = serde_json::from_slice(&metadata)?;
        ensure!(
            env.name == self.environment && env.features == self.features,
            "resolver returned a different selection for {self:?}"
        );
        Ok(env)
    }
}

#[test]
fn selection_displays_only_requested_features_in_order() {
    let mut selection = Selection {
        environment: "ubuntu-k3s".into(),
        features: vec![],
    };
    assert_eq!(selection.to_string(), "ubuntu-k3s");
    selection.features = vec!["ipv6".into(), "postgres".into()];
    assert_eq!(selection.to_string(), "ubuntu-k3s+ipv6+postgres");
}

#[test]
fn selection_requires_matching_metadata_and_retains_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let mut request = Selection {
        environment: "preset".into(),
        features: vec!["first".into(), "second".into()],
    };
    assert!(request.read_selection(dir.path()).is_err());
    std::fs::write(
        dir.path().join("selection.json"),
        r#"{
        "features":["first","second"],
        "name":"preset","install":{"playbooks":["setup.yaml"]}
    }"#,
    )
    .unwrap();
    let env = request.read_selection(dir.path()).unwrap();
    assert_eq!(env.install.unwrap().playbooks[0], Path::new("setup.yaml"));
    request.features.reverse();
    assert!(request.read_selection(dir.path()).is_err());
    request.features.reverse();
    request.environment = "other".into();
    assert!(request.read_selection(dir.path()).is_err());
    assert!(validate_selection("base", &["a+b".into()]).is_err());
    assert!(validate_selection("base+a", &[]).is_err());
}
