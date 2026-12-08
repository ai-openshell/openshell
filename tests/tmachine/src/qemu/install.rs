// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use tempfile::Builder;
use tokio::process::Command;

use crate::config::{Environment, Installer};

use super::setup::{find_repo_root, first_output_line, realise_nix_path, setup};

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
enum SpecInput {
    StorePath(String),
    String(String),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InstallSpec {
    environment: String,
    installer: String,
    backing: String,
    ansible_src: String,
    playbooks: Vec<String>,
    inputs: BTreeMap<String, SpecInput>,
}

/// Build (or reuse from the local Nix store) the install layer for
/// `(environment, installer)` on top of `environment`'s setup disk.
pub async fn install(environment: &Environment, installer: &Installer) -> Result<PathBuf> {
    let setup_disk = setup(environment).await?;
    // The environment's own install playbooks run first: they set up what
    // the installer reads, such as gateway overrides.
    let playbooks = [
        &environment.install.playbooks[..],
        &installer.stage.playbooks[..],
    ]
    .concat();
    let mut raw_inputs = environment.install.inputs.clone();
    raw_inputs.extend(installer.stage.inputs.clone());
    for (name, nix_input) in environment
        .install
        .nix_inputs
        .iter()
        .chain(installer.stage.nix_inputs.iter())
    {
        let path = realise_nix_path(
            &nix_input.path,
            &format!(".#tmachine-inputs.{}", nix_input.attr),
        )
        .await
        .with_context(|| format!("realise nix input {name:?} ({})", nix_input.attr))?;
        raw_inputs.insert(name.clone(), path);
    }
    if playbooks.is_empty() && raw_inputs.is_empty() {
        return Ok(setup_disk);
    }

    let ansible_dir = std::env::current_dir()
        .context("read current directory")?
        .join("ansible");
    ensure!(
        ansible_dir.is_dir(),
        "Ansible directory {} does not exist",
        ansible_dir.display()
    );
    let ansible_src = add_store_path(Path::new("nix"), &ansible_dir, "tmachine-install-ansible")
        .await
        .context("stage Ansible tree in local Nix store")?;
    let staged_inputs = stage_inputs(Path::new("nix"), &raw_inputs).await?;

    let spec = InstallSpec {
        environment: environment.name.clone(),
        installer: installer.name.clone(),
        backing: path_to_utf8(&setup_disk, "setup disk")?,
        ansible_src: path_to_utf8(&ansible_src, "Ansible store path")?,
        playbooks: playbooks
            .iter()
            .map(|p| path_to_utf8(p, "install playbook"))
            .collect::<Result<Vec<_>>>()?,
        inputs: staged_inputs,
    };

    let mut spec_file = Builder::new()
        .prefix("tmachine-install-spec-")
        .suffix(".json")
        .tempfile()
        .context("create install spec file")?;
    serde_json::to_writer(&mut spec_file, &spec).context("serialize install spec")?;
    spec_file.flush().context("flush install spec")?;

    let repo_root = find_repo_root()?;
    let flake_uri = format!("git+file://{}", path_to_utf8(&repo_root, "repo root")?);
    let spec_path = path_to_utf8(spec_file.path(), "install spec path")?;
    let expr = format!(
        "(builtins.getFlake {}).legacyPackages.${{builtins.currentSystem}}.tmachine-install {}",
        nix_string_literal(&flake_uri),
        nix_string_literal(&spec_path),
    );

    let output = Command::new("nix")
        .current_dir(&repo_root)
        .arg("build")
        .arg("--impure")
        .arg("--no-link")
        .arg("--print-out-paths")
        .arg("--expr")
        .arg(&expr)
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .output()
        .await
        .context("run nix build for install layer")?;
    ensure!(
        output.status.success(),
        "nix build for install layer {}/{} exited with {}",
        environment.name,
        installer.name,
        output.status
    );
    first_output_line(output.stdout, "nix build")
}

async fn stage_inputs(
    nix_bin: &Path,
    inputs: &BTreeMap<String, PathBuf>,
) -> Result<BTreeMap<String, SpecInput>> {
    let mut staged = BTreeMap::new();
    for (name, path) in inputs {
        let entry = if path.starts_with("/nix/store/") {
            let canonical = std::fs::canonicalize(path).with_context(|| {
                format!("resolve Nix store input {name:?} from {}", path.display())
            })?;
            SpecInput::StorePath(path_to_utf8(&canonical, name)?)
        } else if path.exists() {
            let canonical = std::fs::canonicalize(path)
                .with_context(|| format!("resolve input {name:?} from {}", path.display()))?;
            let store_name = format!("tmachine-local-input-{}", sanitize_store_name(name));
            let store_path = add_store_path(nix_bin, &canonical, &store_name)
                .await
                .with_context(|| {
                    format!(
                        "stage input {name:?} ({}) in local Nix store",
                        path.display()
                    )
                })?;
            SpecInput::StorePath(path_to_utf8(&store_path, name)?)
        } else if looks_like_file_path(path) {
            bail!(
                "install input {name:?} references missing file {}",
                path.display()
            );
        } else {
            SpecInput::String(path_to_utf8(path, name)?)
        };
        staged.insert(name.clone(), entry);
    }
    Ok(staged)
}

async fn add_store_path(nix_bin: &Path, path: &Path, name: &str) -> Result<PathBuf> {
    let output = Command::new(nix_bin)
        .arg("store")
        .arg("add-path")
        .arg("--name")
        .arg(name)
        .arg(path)
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .output()
        .await
        .context("run nix store add-path")?;
    ensure!(
        output.status.success(),
        "nix store add-path {} exited with {}",
        path.display(),
        output.status
    );
    first_output_line(output.stdout, "nix store add-path")
}

fn looks_like_file_path(path: &Path) -> bool {
    path.to_str()
        .is_some_and(|s| s.starts_with("../") || s.starts_with("./") || s.starts_with('/'))
}

fn sanitize_store_name(name: &str) -> String {
    let sanitized: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '+' | '.' | '_' | '-') {
                ch
            } else {
                '-'
            }
        })
        .collect();
    if sanitized.is_empty() || sanitized.starts_with('.') {
        format!("input-{sanitized}")
    } else {
        sanitized
    }
}

fn nix_string_literal(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("\\$"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn path_to_utf8(path: &Path, label: &str) -> Result<String> {
    path.to_str()
        .map(str::to_string)
        .with_context(|| format!("{label} path {} is not valid UTF-8", path.display()))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tempfile::tempdir;

    use super::*;

    fn write_executable(path: &Path, body: &str) {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn sanitize_store_name_replaces_invalid_characters() {
        assert_eq!(sanitize_store_name("openshell_deb"), "openshell_deb");
        assert_eq!(sanitize_store_name("a/b c:d"), "a-b-c-d");
        assert_eq!(sanitize_store_name(".hidden"), "input-.hidden");
    }

    #[test]
    fn nix_string_literal_escapes_special_characters() {
        assert_eq!(nix_string_literal(r#"a\b"c${d}"#), r#""a\\b\"c\${d}""#);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stage_inputs_handles_files_and_strings() {
        let dir = tempdir().unwrap();
        let artifact = dir.path().join("openshell.deb");
        std::fs::write(&artifact, b"deb").unwrap();

        let nix_stub = dir.path().join("nix-stub");
        write_executable(
            &nix_stub,
            "#!/bin/sh\nset -eu\n# args: store add-path --name <name> <path>\nprintf '/nix/store/00000000000000000000000000000000-%s\\n' \"$4\"\n",
        );

        let mut inputs = BTreeMap::new();
        inputs.insert("openshell_deb".to_string(), artifact);
        inputs.insert("environment_driver".to_string(), PathBuf::from("docker"));

        let staged = stage_inputs(&nix_stub, &inputs).await.unwrap();
        assert_eq!(
            staged.get("openshell_deb"),
            Some(&SpecInput::StorePath(
                "/nix/store/00000000000000000000000000000000-tmachine-local-input-openshell_deb"
                    .to_string()
            ))
        );
        assert_eq!(
            staged.get("environment_driver"),
            Some(&SpecInput::String("docker".to_string()))
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stage_inputs_fails_fast_on_missing_file_path() {
        let dir = tempdir().unwrap();
        let nix_stub = dir.path().join("nix-stub");
        write_executable(&nix_stub, "#!/bin/sh\nexit 1\n");

        let mut inputs = BTreeMap::new();
        inputs.insert(
            "openshell_deb".to_string(),
            PathBuf::from("../../artifacts/packages/does-not-exist.deb"),
        );

        let err = stage_inputs(&nix_stub, &inputs).await.unwrap_err();
        assert!(
            err.to_string().contains("references missing file"),
            "unexpected error: {err:#}"
        );
    }
}
