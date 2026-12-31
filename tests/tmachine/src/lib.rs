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
pub fn selection_key(environment: &str, features: &[String]) -> Result<String> {
    let valid = |name: &str| {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    ensure!(
        environment.split('+').all(valid),
        "invalid environment {environment:?}"
    );
    let mut key = environment.to_owned();
    for feature in features {
        ensure!(valid(feature), "invalid feature {feature:?}");
        key.push('+');
        key.push_str(feature);
    }
    Ok(key)
}

pub struct ResolvedEnvironment {
    pub disk: EnvironmentDisk,
    pub environment: Environment,
}

impl ResolvedEnvironment {
    pub async fn resolve(config: &Config, key: &str, dir: Option<&Path>) -> Result<Self> {
        selection_key(key, &[])?;
        if !key.contains('+') {
            // Existing named environments have trusted hooks in the config.
            let environment = config.environment(key)?.clone();
            let disk = EnvironmentDisk::resolve(key, dir).await?;
            return Ok(Self { disk, environment });
        }
        // Only the configured resolver may supply executable hooks. An
        // external directory cannot authorize its own contents or hooks.
        let disk = EnvironmentDisk::resolve(key, None).await?;
        if let Some(path) = dir {
            ensure!(
                path.canonicalize()? == disk.path(),
                "--environment-dir must point to the resolver output for {key}"
            );
        }
        let environment = read_selection(disk.path(), key)?;
        Ok(Self { disk, environment })
    }
}

fn read_selection(dir: &Path, key: &str) -> Result<Environment> {
    #[derive(serde::Deserialize)]
    struct Selection {
        key: String,
        environment: Environment,
    }
    let metadata = std::fs::read(dir.join("selection.json")).context("read resolved selection")?;
    let selection: Selection = serde_json::from_slice(&metadata)?;
    ensure!(
        selection.key == key,
        "resolver returned a different selection for {key}"
    );
    Ok(selection.environment)
}

#[test]
fn selection_requires_matching_metadata_and_retains_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let key = selection_key("preset", &["first".into(), "second".into()]).unwrap();
    assert!(read_selection(dir.path(), &key).is_err());
    std::fs::write(
        dir.path().join("selection.json"),
        r#"{
        "key":"preset+first+second",
        "environment":{"name":"preset+first+second","install":{"playbooks":["setup.yaml"]}}
    }"#,
    )
    .unwrap();
    assert!(read_selection(dir.path(), "preset+second+first").is_err());
    let env = read_selection(dir.path(), &key).unwrap();
    assert_eq!(env.name, key);
    assert_eq!(env.install.unwrap().playbooks[0], Path::new("setup.yaml"));
    assert!(selection_key("base", &["a+b".into()]).is_err());
    assert!(selection_key("base++a", &[]).is_err());
}
