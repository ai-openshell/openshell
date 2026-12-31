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
use std::path::Path;

/// The declared request travels unchanged through matrix, prebuild and run.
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

impl ResolvedEnvironment {
    pub async fn resolve(
        config: &Config,
        name: &str,
        features: &[String],
        dir: Option<&Path>,
    ) -> Result<Self> {
        validate_selection(name, features)?;
        if features.is_empty() {
            // Existing named environments have trusted hooks in the config.
            let environment = config.environment(name)?.clone();
            let disk = EnvironmentDisk::resolve(name, features, dir).await?;
            return Ok(Self { disk, environment });
        }
        // Only the configured resolver may supply executable hooks. An
        // external directory cannot authorize its own contents or hooks.
        let disk = EnvironmentDisk::resolve(name, features, None).await?;
        if let Some(path) = dir {
            ensure!(
                path.canonicalize()? == disk.path(),
                "--environment-dir must point to the resolver output for {name} with {features:?}"
            );
        }
        let environment = read_selection(disk.path(), name, features)?;
        Ok(Self { disk, environment })
    }
}

fn read_selection(dir: &Path, name: &str, features: &[String]) -> Result<Environment> {
    #[derive(serde::Deserialize)]
    struct Selection {
        features: Vec<String>,
        environment: Environment,
    }
    let metadata = std::fs::read(dir.join("selection.json")).context("read resolved selection")?;
    let selection: Selection = serde_json::from_slice(&metadata)?;
    ensure!(
        selection.environment.name == name && selection.features == features,
        "resolver returned a different selection for {name} with {features:?}"
    );
    Ok(selection.environment)
}

#[test]
fn selection_requires_matching_metadata_and_retains_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let features = ["first".into(), "second".into()];
    assert!(read_selection(dir.path(), "preset", &features).is_err());
    std::fs::write(
        dir.path().join("selection.json"),
        r#"{
        "features":["first","second"],
        "environment":{"name":"preset","install":{"playbooks":["setup.yaml"]}}
    }"#,
    )
    .unwrap();
    assert!(read_selection(dir.path(), "other", &features).is_err());
    assert!(read_selection(dir.path(), "preset", &["second".into(), "first".into()]).is_err());
    let env = read_selection(dir.path(), "preset", &features).unwrap();
    assert_eq!(env.install.unwrap().playbooks[0], Path::new("setup.yaml"));
    assert!(validate_selection("base", &["a+b".into()]).is_err());
    assert!(validate_selection("base+a", &[]).is_err());
}
