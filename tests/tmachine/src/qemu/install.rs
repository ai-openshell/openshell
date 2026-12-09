// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use tempfile::{Builder, tempdir};
use tokio::process::Command;

use crate::config::{Environment, Installer, Stage};

use super::setup::{
    RootedPath, find_repo_root, first_output_line, pin_store_path, realise_nix_path_with,
    run_nix_capture_stdout, setup_rooted, verify_rooted_path,
};

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum SpecInput {
    StorePath {
        value: String,
    },
    LocalPath {
        value: String,
        name: String,
        #[serde(rename = "fileName", skip_serializing_if = "Option::is_none")]
        file_name: Option<String>,
    },
    String {
        value: String,
    },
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
    Ok(install_rooted(environment, installer).await?.into_path())
}

/// Build (or reuse from the local Nix store) the install layer for
/// `(environment, installer)` and keep the resulting boot disk pinned with an
/// operation-scoped GC root until the returned handle is dropped.
pub(super) async fn install_rooted(
    environment: &Environment,
    installer: &Installer,
) -> Result<RootedPath> {
    let setup_disk = setup_rooted(environment).await?;
    // The environment's own install playbooks run first: they set up what
    // the installer reads, such as gateway overrides.
    let playbooks = [
        &environment.install.playbooks[..],
        &installer.stage.playbooks[..],
    ]
    .concat();
    if playbooks.is_empty() {
        return Ok(setup_disk);
    }

    let mut held_roots = Vec::new();
    let staged_inputs = resolve_install_inputs_with(
        Path::new("nix"),
        &environment.install,
        &installer.stage,
        Path::new("/nix/store"),
        &mut held_roots,
    )
    .await?;

    let backing = path_to_utf8(setup_disk.path(), "setup disk")?;
    held_roots.push(setup_disk);

    let ansible_dir = std::env::current_dir()
        .context("read current directory")?
        .join("ansible");
    ensure!(
        ansible_dir.is_dir(),
        "Ansible directory {} does not exist",
        ansible_dir.display()
    );
    let ansible_dir = std::fs::canonicalize(&ansible_dir)
        .with_context(|| format!("resolve Ansible directory {}", ansible_dir.display()))?;

    let spec = InstallSpec {
        environment: environment.name.clone(),
        installer: installer.name.clone(),
        backing,
        ansible_src: path_to_utf8(&ansible_dir, "Ansible directory")?,
        playbooks: playbooks
            .iter()
            .map(|p| path_to_utf8(p, "install playbook"))
            .collect::<Result<Vec<_>>>()?,
        inputs: staged_inputs,
    };

    let repo_root = find_repo_root()?;
    let boot_disk = build_install_layer_with(Path::new("nix"), &repo_root, &spec).await?;
    // Keep setup disk and realised input GC roots alive until the install disk
    // itself is built and rooted (at which point its runtime closure pins the
    // backing setup disk and cloud image).
    drop(held_roots);
    Ok(boot_disk)
}

async fn build_install_layer_with(
    nix_bin: &Path,
    repo_root: &Path,
    spec: &InstallSpec,
) -> Result<RootedPath> {
    let mut spec_file = Builder::new()
        .prefix("tmachine-install-spec-")
        .suffix(".json")
        .tempfile()
        .context("create install spec file")?;
    serde_json::to_writer(&mut spec_file, spec).context("serialize install spec")?;
    spec_file.flush().context("flush install spec")?;

    let expr = install_build_expr(repo_root, spec_file.path())?;
    let boot_root_dir = tempdir().context("create install disk GC root directory")?;
    let boot_root_link = boot_root_dir.path().join("install-disk");

    let mut command = Command::new(nix_bin);
    command
        .current_dir(repo_root)
        .arg("build")
        .arg("--impure")
        .arg("-L")
        .arg("--out-link")
        .arg(&boot_root_link)
        .arg("--print-out-paths")
        .arg("--expr")
        .arg(&expr);
    let (status, stdout) =
        run_nix_capture_stdout(&mut command, true, "nix build for install layer").await?;
    ensure!(
        status.success(),
        "nix build for install layer {}/{} exited with {}",
        spec.environment,
        spec.installer,
        status
    );
    let built = first_output_line(stdout, "nix build")?;
    let label = format!("install layer {}/{}", spec.environment, spec.installer);
    verify_rooted_path(&built, &boot_root_link, &built, &label)?;
    let canonical = std::fs::canonicalize(&built)
        .with_context(|| format!("resolve built install disk {}", built.display()))?;
    Ok(RootedPath::new(canonical, boot_root_dir))
}

async fn resolve_install_inputs_with(
    nix_bin: &Path,
    env_install: &Stage,
    installer_stage: &Stage,
    store_prefix: &Path,
    held_roots: &mut Vec<RootedPath>,
) -> Result<BTreeMap<String, SpecInput>> {
    // Apply input precedence before preparing or validating any paths:
    // installer overrides environment, and lazy nix_inputs override ordinary
    // inputs so a shadowed local artifact path is never accessed.
    let mut merged_nix_inputs = env_install.nix_inputs.clone();
    merged_nix_inputs.extend(installer_stage.nix_inputs.clone());

    let mut merged_inputs = env_install.inputs.clone();
    merged_inputs.extend(installer_stage.inputs.clone());
    merged_inputs.retain(|name, _| !merged_nix_inputs.contains_key(name));

    let mut staged =
        prepare_inputs_with_store_prefix(nix_bin, &merged_inputs, store_prefix, held_roots).await?;
    for (name, nix_input) in merged_nix_inputs {
        let rooted = realise_nix_path_with(
            &nix_input.path,
            &format!(".#tmachine-inputs.{}", nix_input.attr),
            nix_bin,
        )
        .await
        .with_context(|| format!("realise nix input {name:?} ({})", nix_input.attr))?;
        let path_str = path_to_utf8(rooted.path(), &name)?;
        held_roots.push(rooted);
        staged.insert(name, SpecInput::StorePath { value: path_str });
    }
    Ok(staged)
}

async fn prepare_inputs_with_store_prefix(
    nix_bin: &Path,
    inputs: &BTreeMap<String, PathBuf>,
    store_prefix: &Path,
    held_roots: &mut Vec<RootedPath>,
) -> Result<BTreeMap<String, SpecInput>> {
    let mut staged = BTreeMap::new();
    for (name, path) in inputs {
        let entry = if path.starts_with(store_prefix) {
            let canonical = pin_store_input(nix_bin, path, store_prefix, held_roots)
                .await
                .with_context(|| format!("pin Nix store input {name:?} from {}", path.display()))?;
            SpecInput::StorePath {
                value: path_to_utf8(&canonical, name)?,
            }
        } else if path.exists() {
            let canonical = std::fs::canonicalize(path)
                .with_context(|| format!("resolve input {name:?} from {}", path.display()))?;
            if canonical.starts_with(store_prefix) {
                let pinned = pin_store_input(nix_bin, &canonical, store_prefix, held_roots)
                    .await
                    .with_context(|| {
                        format!(
                            "pin Nix store input {name:?} resolved from {} ({})",
                            path.display(),
                            canonical.display()
                        )
                    })?;
                SpecInput::StorePath {
                    value: path_to_utf8(&pinned, name)?,
                }
            } else {
                let file_name = if canonical.is_file() {
                    let raw_name = path
                        .file_name()
                        .or_else(|| canonical.file_name())
                        .with_context(|| {
                            format!(
                                "determine filename for input {name:?} from {}",
                                path.display()
                            )
                        })?;
                    Some(raw_name.to_str().map(str::to_string).with_context(|| {
                        format!(
                            "filename for input {name:?} ({}) is not valid UTF-8",
                            path.display()
                        )
                    })?)
                } else {
                    None
                };
                SpecInput::LocalPath {
                    value: path_to_utf8(&canonical, name)?,
                    name: format!("tmachine-local-input-{}", sanitize_store_name(name)),
                    file_name,
                }
            }
        } else if looks_like_file_path(path) {
            bail!(
                "install input {name:?} references missing file {}",
                path.display()
            );
        } else {
            SpecInput::String {
                value: path_to_utf8(path, name)?,
            }
        };
        staged.insert(name.clone(), entry);
    }
    Ok(staged)
}

/// Pin the containing Nix store object for `path` (which may be a top-level
/// store object or a file/directory nested inside a directory-valued output)
/// and return the full canonical path so the install spec preserves subpaths.
async fn pin_store_input(
    nix_bin: &Path,
    path: &Path,
    store_prefix: &Path,
    held_roots: &mut Vec<RootedPath>,
) -> Result<PathBuf> {
    let store_obj = store_object_path(path, store_prefix)?;
    let rooted = pin_store_path(nix_bin, &store_obj).await?;
    let pinned_obj = rooted.path().to_path_buf();
    held_roots.push(rooted);

    let canonical = std::fs::canonicalize(path)
        .with_context(|| format!("resolve Nix store input {}", path.display()))?;
    ensure!(
        canonical.starts_with(store_prefix),
        "Nix store input {} resolved outside {} to {}",
        path.display(),
        store_prefix.display(),
        canonical.display()
    );
    let canonical_obj = store_object_path(&canonical, store_prefix)?;
    if canonical_obj != pinned_obj {
        let target_root = pin_store_path(nix_bin, &canonical_obj).await?;
        held_roots.push(target_root);
    }
    Ok(canonical)
}

fn store_object_path(path: &Path, store_prefix: &Path) -> Result<PathBuf> {
    let rel = path.strip_prefix(store_prefix).with_context(|| {
        format!(
            "path {} is not inside Nix store {}",
            path.display(),
            store_prefix.display()
        )
    })?;
    let Some(Component::Normal(entry)) = rel.components().next() else {
        bail!(
            "path {} does not name a Nix store object under {}",
            path.display(),
            store_prefix.display()
        );
    };
    Ok(store_prefix.join(entry))
}

fn install_build_expr(repo_root: &Path, spec_path: &Path) -> Result<String> {
    let flake_uri = git_file_flake_uri(repo_root)?;
    let spec_path = path_to_utf8(spec_path, "install spec path")?;
    Ok(format!(
        "(builtins.getFlake {}).legacyPackages.${{builtins.currentSystem}}.tmachine-install {}",
        nix_string_literal(&flake_uri),
        nix_string_literal(&spec_path),
    ))
}

fn git_file_flake_uri(repo_root: &Path) -> Result<String> {
    let raw = path_to_utf8(repo_root, "repo root")?;
    ensure!(
        raw.starts_with('/'),
        "repo root {} is not an absolute path",
        repo_root.display()
    );
    Ok(format!(
        "git+file://{}?shallow=1",
        percent_encode_url_path(&raw)
    ))
}

fn percent_encode_url_path(path: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            encoded.push(HEX[(byte >> 4) as usize] as char);
            encoded.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    encoded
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

    #[test]
    fn git_file_flake_uri_percent_encodes_spaces_and_reserved_chars() {
        assert_eq!(
            git_file_flake_uri(Path::new("/tmp/OpenShell Dev")).unwrap(),
            "git+file:///tmp/OpenShell%20Dev?shallow=1"
        );
        assert_eq!(
            git_file_flake_uri(Path::new("/tmp/OpenShell Dev #1 %20?a=b")).unwrap(),
            "git+file:///tmp/OpenShell%20Dev%20%231%20%2520%3Fa%3Db?shallow=1"
        );
    }

    #[test]
    fn install_build_expr_encodes_worktree_path_with_spaces() {
        let expr = install_build_expr(
            Path::new("/Users/dev/OpenShell Dev"),
            Path::new("/tmp/spec.json"),
        )
        .unwrap();
        assert_eq!(
            expr,
            r#"(builtins.getFlake "git+file:///Users/dev/OpenShell%20Dev?shallow=1").legacyPackages.${builtins.currentSystem}.tmachine-install "/tmp/spec.json""#
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn prepare_inputs_handles_files_directories_and_strings() {
        let dir = tempdir().unwrap();
        let artifact = dir.path().join("openshell-driver-docker");
        std::fs::write(&artifact, b"bin").unwrap();
        let subdir = dir.path().join("fixtures");
        std::fs::create_dir_all(&subdir).unwrap();
        let local_link = dir.path().join("openshell.deb");
        std::os::unix::fs::symlink(&artifact, &local_link).unwrap();

        let nix_stub = dir.path().join("nix-stub");
        write_executable(&nix_stub, "#!/bin/sh\nexit 1\n");

        let mut inputs = BTreeMap::new();
        inputs.insert(
            "openshell_external_driver_binary".to_string(),
            artifact.clone(),
        );
        inputs.insert("linked_deb".to_string(), local_link);
        inputs.insert("fixture_dir".to_string(), subdir.clone());
        inputs.insert("environment_driver".to_string(), PathBuf::from("docker"));

        let mut held_roots = Vec::new();
        let staged = prepare_inputs_with_store_prefix(
            &nix_stub,
            &inputs,
            Path::new("/nix/store"),
            &mut held_roots,
        )
        .await
        .unwrap();
        assert!(held_roots.is_empty());
        let canonical_artifact = std::fs::canonicalize(&artifact)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(
            staged.get("openshell_external_driver_binary"),
            Some(&SpecInput::LocalPath {
                value: canonical_artifact.clone(),
                name: "tmachine-local-input-openshell_external_driver_binary".to_string(),
                file_name: Some("openshell-driver-docker".to_string()),
            })
        );
        assert_eq!(
            staged.get("linked_deb"),
            Some(&SpecInput::LocalPath {
                value: canonical_artifact,
                name: "tmachine-local-input-linked_deb".to_string(),
                file_name: Some("openshell.deb".to_string()),
            })
        );
        assert_eq!(
            staged.get("fixture_dir"),
            Some(&SpecInput::LocalPath {
                value: std::fs::canonicalize(&subdir)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string(),
                name: "tmachine-local-input-fixture_dir".to_string(),
                file_name: None,
            })
        );
        assert_eq!(
            staged.get("environment_driver"),
            Some(&SpecInput::String {
                value: "docker".to_string()
            })
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn prepare_inputs_pins_symlink_to_nix_store_without_recopying() {
        let dir = tempdir().unwrap();
        let store_prefix = dir.path().join("fake-nix-store");
        std::fs::create_dir_all(&store_prefix).unwrap();
        let canonical_prefix = std::fs::canonicalize(&store_prefix).unwrap();

        let store_obj = canonical_prefix.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-artifact.tar");
        std::fs::write(&store_obj, b"tar").unwrap();

        let local_link = dir.path().join("result-artifact.tar");
        std::os::unix::fs::symlink(&store_obj, &local_link).unwrap();

        let nix_stub = dir.path().join("nix-pin-stub");
        write_executable(
            &nix_stub,
            "#!/bin/sh\nset -eu\n# args: build --out-link <link> --print-out-paths <store_path>\nln -s \"$5\" \"$3\"\nprintf '%s\\n' \"$5\"\n",
        );

        let mut inputs = BTreeMap::new();
        inputs.insert("openshell_image".to_string(), local_link);

        let mut held_roots = Vec::new();
        let staged = prepare_inputs_with_store_prefix(
            &nix_stub,
            &inputs,
            &canonical_prefix,
            &mut held_roots,
        )
        .await
        .unwrap();

        assert_eq!(held_roots.len(), 1);
        assert_eq!(
            staged.get("openshell_image"),
            Some(&SpecInput::StorePath {
                value: store_obj.to_str().unwrap().to_string(),
            })
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn prepare_inputs_pins_containing_store_object_for_nested_file() {
        let dir = tempdir().unwrap();
        let store_prefix = dir.path().join("fake-nix-store");
        std::fs::create_dir_all(&store_prefix).unwrap();
        let canonical_prefix = std::fs::canonicalize(&store_prefix).unwrap();

        let store_dir = canonical_prefix.join("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-fixtures");
        let fixture = store_dir.join("sub").join("postgres-fixture.yaml");
        std::fs::create_dir_all(fixture.parent().unwrap()).unwrap();
        std::fs::write(&fixture, b"kind: ConfigMap\n").unwrap();

        let local_link = dir.path().join("linked-fixture.yaml");
        std::os::unix::fs::symlink(&fixture, &local_link).unwrap();

        let nix_stub = dir.path().join("nix-pin-stub");
        write_executable(
            &nix_stub,
            "#!/bin/sh\nset -eu\n# args: build --out-link <link> --print-out-paths <store_path>\nln -s \"$5\" \"$3\"\nprintf '%s\\n' \"$5\"\n",
        );

        let mut inputs = BTreeMap::new();
        inputs.insert("direct_fixture".to_string(), fixture.clone());
        inputs.insert("linked_fixture".to_string(), local_link);

        let mut held_roots = Vec::new();
        let staged = prepare_inputs_with_store_prefix(
            &nix_stub,
            &inputs,
            &canonical_prefix,
            &mut held_roots,
        )
        .await
        .unwrap();

        assert_eq!(held_roots.len(), 2);
        assert!(held_roots.iter().all(|root| root.path() == store_dir));
        let expected = SpecInput::StorePath {
            value: fixture.to_str().unwrap().to_string(),
        };
        assert_eq!(staged.get("direct_fixture"), Some(&expected));
        assert_eq!(staged.get("linked_fixture"), Some(&expected));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn resolve_install_inputs_applies_lazy_precedence_before_validating_local_paths() {
        use crate::config::NixInput;

        let dir = tempdir().unwrap();
        let store_prefix = dir.path().join("fake-nix-store");
        std::fs::create_dir_all(&store_prefix).unwrap();
        let canonical_prefix = std::fs::canonicalize(&store_prefix).unwrap();

        let env_lazy = canonical_prefix.join("cccccccccccccccccccccccccccccccc-env-lazy.tar");
        let inst_lazy = canonical_prefix.join("dddddddddddddddddddddddddddddddd-inst-lazy.tar");
        std::fs::write(&env_lazy, b"env").unwrap();
        std::fs::write(&inst_lazy, b"inst").unwrap();

        let nix_stub = dir.path().join("nix-stub");
        write_executable(
            &nix_stub,
            "#!/bin/sh\nset -eu\n# args: build --out-link <link> --print-out-paths <store_path>\nln -s \"$5\" \"$3\"\nprintf '%s\\n' \"$5\"\n",
        );

        let mut env_install = Stage::default();
        env_install.inputs.insert(
            "shadowed_artifact".to_string(),
            PathBuf::from("../../artifacts/does-not-exist.tar"),
        );
        env_install.nix_inputs.insert(
            "shadowed_artifact".to_string(),
            NixInput {
                attr: "env-lazy".to_string(),
                path: env_lazy.clone(),
            },
        );
        env_install.nix_inputs.insert(
            "overridden_lazy".to_string(),
            NixInput {
                attr: "env-lazy".to_string(),
                path: env_lazy.clone(),
            },
        );

        let mut installer_stage = Stage::default();
        installer_stage.inputs.insert(
            "overridden_lazy".to_string(),
            PathBuf::from("../../artifacts/also-missing.tar"),
        );
        installer_stage.nix_inputs.insert(
            "overridden_lazy".to_string(),
            NixInput {
                attr: "inst-lazy".to_string(),
                path: inst_lazy.clone(),
            },
        );

        let mut held_roots = Vec::new();
        let staged = resolve_install_inputs_with(
            &nix_stub,
            &env_install,
            &installer_stage,
            &canonical_prefix,
            &mut held_roots,
        )
        .await
        .unwrap();

        assert_eq!(held_roots.len(), 2);
        assert_eq!(
            staged.get("shadowed_artifact"),
            Some(&SpecInput::StorePath {
                value: env_lazy.to_str().unwrap().to_string(),
            })
        );
        assert_eq!(
            staged.get("overridden_lazy"),
            Some(&SpecInput::StorePath {
                value: inst_lazy.to_str().unwrap().to_string(),
            })
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn prepare_inputs_fails_fast_on_missing_file_path() {
        let dir = tempdir().unwrap();
        let nix_stub = dir.path().join("nix-stub");
        write_executable(&nix_stub, "#!/bin/sh\nexit 1\n");

        let mut inputs = BTreeMap::new();
        inputs.insert(
            "openshell_deb".to_string(),
            PathBuf::from("../../artifacts/packages/does-not-exist.deb"),
        );

        let mut held_roots = Vec::new();
        let err = prepare_inputs_with_store_prefix(
            &nix_stub,
            &inputs,
            Path::new("/nix/store"),
            &mut held_roots,
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("references missing file"),
            "unexpected error: {err:#}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn build_install_layer_pins_output_disk_until_dropped() {
        let dir = tempdir().unwrap();
        let repo = dir.path().join("OpenShell Dev");
        std::fs::create_dir_all(&repo).unwrap();
        let built_disk = dir
            .path()
            .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-tmachine-install-ubuntu-deb.qcow2");
        std::fs::write(&built_disk, b"install").unwrap();

        let captured_expr = dir.path().join("expr.txt");
        let nix_stub = dir.path().join("nix-build-stub");
        write_executable(
            &nix_stub,
            &format!(
                "#!/bin/sh\nset -eu\n# args: build --impure -L --out-link <link> --print-out-paths --expr <expr>\nprintf '%s' \"$8\" > '{}'\nln -s '{}' \"$5\"\nprintf '%s\\n' '{}'\n",
                captured_expr.display(),
                built_disk.display(),
                built_disk.display(),
            ),
        );

        let spec = InstallSpec {
            environment: "ubuntu-docker-rootful".to_string(),
            installer: "deb".to_string(),
            backing: "/nix/store/00000000000000000000000000000000-setup.qcow2".to_string(),
            ansible_src: "/tmp/ansible".to_string(),
            playbooks: vec!["ansible/playbooks/openshell-deb.yaml".to_string()],
            inputs: BTreeMap::new(),
        };

        let rooted = build_install_layer_with(&nix_stub, &repo, &spec)
            .await
            .unwrap();
        let canonical_disk = std::fs::canonicalize(&built_disk).unwrap();
        assert_eq!(rooted.path(), canonical_disk.as_path());

        let expr = std::fs::read_to_string(&captured_expr).unwrap();
        assert!(
            expr.contains("OpenShell%20Dev"),
            "expected percent-encoded worktree path in expr: {expr}"
        );

        let root_link = rooted.root_dir().join("install-disk");
        assert!(root_link.is_symlink());
        assert_eq!(std::fs::canonicalize(&root_link).unwrap(), canonical_disk);

        drop(rooted);
        assert!(!root_link.exists());
    }
}
