// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Clone, Deserialize)]
pub struct Config {
    pub environments: Vec<Environment>,
    pub installers: Vec<Installer>,
    pub testsuites: Vec<Testsuite>,
}

#[derive(Clone, Deserialize)]
pub struct Environment {
    pub name: String,
    /// The Nix store path of the environment's setup disk, which tmachine
    /// realises (from a binary cache when it can).
    pub layer: PathBuf,
    /// Feature setup and build-dependent playbooks run in the install layer
    /// before the installer's.
    #[serde(default)]
    pub install: Stage,
}

#[derive(Clone, Deserialize)]
pub struct NixInput {
    /// Attribute name under `.#tmachine-inputs.<attr>` to build when `path`
    /// is not yet in the local Nix store.
    pub attr: String,
    /// Nix store path of the pinned input.
    pub path: PathBuf,
}

#[derive(Clone, Default, Deserialize)]
pub struct Stage {
    #[serde(default)]
    pub playbooks: Vec<PathBuf>,
    #[serde(default)]
    pub inputs: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub nix_inputs: BTreeMap<String, NixInput>,
}

#[derive(Clone, Deserialize)]
pub struct Installer {
    pub name: String,
    #[serde(flatten)]
    pub stage: Stage,
}

#[derive(Clone, Deserialize)]
pub struct Testsuite {
    pub name: String,
    #[serde(flatten)]
    pub stage: Stage,
    #[serde(default)]
    pub interactive: bool,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let yaml = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read configuration from {}", path.display()))?;
        serde_saphyr::from_str(&yaml)
            .with_context(|| format!("failed to parse configuration from {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stage_with_nix_inputs() {
        let yaml = r#"
environments:
  - name: ubuntu-docker-rootful-oidc
    layer: /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-tmachine-setup-ubuntu-docker-rootful.qcow2
    install:
      playbooks:
        - ansible/playbooks/keycloak.yaml
        - ansible/playbooks/oidc.yaml
      inputs:
        environment_driver: docker
      nix_inputs:
        keycloak_image_archive:
          attr: keycloak-image
          path: /nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-keycloak.tar
installers: []
testsuites: []
"#;
        let config: Config = serde_saphyr::from_str(yaml).unwrap();
        let env = &config.environments[0];
        let input = &env.install.nix_inputs["keycloak_image_archive"];
        assert_eq!(input.attr, "keycloak-image");
        assert_eq!(
            input.path,
            PathBuf::from("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-keycloak.tar")
        );
    }
}
