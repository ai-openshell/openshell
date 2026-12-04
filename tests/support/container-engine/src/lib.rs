// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The container engine behind a Docker or Podman gateway.
//!
//! Some suites check what the driver did in the engine: they build images the
//! gateway then runs, or inspect the containers it created. The environment
//! names the command that reaches the gateway's engine and image store in
//! `OPENSHELL_TEST_CONTAINER_ENGINE`:
//!
//! | Gateway | Value |
//! |---|---|
//! | Docker | `docker` |
//! | Rootless Podman, running as the test user | `podman` |
//! | Rootful Podman | `sudo -n podman` |
//!
//! The value is split on whitespace, so it can't hold arguments with spaces.
//! Under `openshell-test-runner`, every tmachine Docker and Podman base
//! environment publishes it (`tests/tmachine/ansible/playbooks/docker.yaml`,
//! `podman-rootful.yaml` and `podman-rootless.yaml`), and the `e2e:oci-image`
//! tasks set it. A missing variable fails the test; it never skips it.

mod tar;

use std::path::Path;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use testkit::{Context, Error, Result, ResultExt as _};
use tokio::process::Command;

pub const ENGINE_ENV: &str = "OPENSHELL_TEST_CONTAINER_ENGINE";
/// The label the Docker and Podman drivers put on a sandbox's containers.
pub const SANDBOX_NAME_LABEL: &str = "openshell.ai/sandbox-name";
/// The label with the ID of the sandbox a container belongs to.
pub const SANDBOX_ID_LABEL: &str = "openshell.ai/sandbox-id";
/// The label that tells a sandbox's workload (`sandbox`) and `supervisor`
/// containers apart.
pub const ISOLATION_ROLE_LABEL: &str = "openshell.ai/isolation-role";

/// The gateway's container engine.
#[derive(Clone, Debug)]
pub struct Engine {
    command: Vec<String>,
}

/// An image built for a test: its tag and the image ID it had when built.
#[derive(Clone, Debug)]
pub struct Image {
    pub tag: String,
    pub id: String,
}

impl Engine {
    /// Read [`ENGINE_ENV`].
    pub fn from_env() -> Result<Self> {
        let value = testkit::required_env(
            ENGINE_ENV,
            "the gateway's container engine, such as docker, podman or `sudo -n podman` (see the container-engine-support crate docs)",
        )?;
        Self::new(value.split_whitespace()).context(format!("read {ENGINE_ENV}"))
    }

    /// An engine run as `command`, e.g. `["sudo", "-n", "podman"]`.
    pub fn new<I, S>(command: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let command: Vec<String> = command.into_iter().map(Into::into).collect();
        testkit::ensure!(!command.is_empty(), "the container engine command is empty");
        Ok(Self { command })
    }

    /// Build `containerfile` as `tag`. The build context is empty.
    async fn build_image(&self, tag: &str, containerfile: &str) -> Result {
        let context = tempfile::tempdir().context("create build context")?;
        let file = context.path().join("Containerfile");
        std::fs::write(&file, containerfile).context("write Containerfile")?;
        self.output([
            "build",
            "--file",
            utf8(&file)?,
            "--tag",
            tag,
            utf8(context.path())?,
        ])
        .await
        .map(drop)
    }

    /// Build `containerfile` as `localhost/openshell-test-<name>:<run id>`
    /// and remove the image when the test ends. Cleanup runs last registered
    /// first, so sandboxes created from the image afterwards are deleted
    /// before it is removed.
    pub async fn build_test_image(
        &self,
        cx: &Context,
        name: &str,
        containerfile: &str,
    ) -> Result<Image> {
        let tag = format!("localhost/openshell-test-{name}:{}", cx.run_id());
        self.build_image(&tag, containerfile).await?;
        let (engine, built) = (self.clone(), tag.clone());
        cx.on_cleanup(format!("remove image {tag}"), async move || {
            engine.remove_image(&built).await
        });
        self.image(&tag).await
    }

    /// Image `tag` and the ID it has now.
    pub async fn image(&self, tag: &str) -> Result<Image> {
        let id = self
            .output(["image", "inspect", "--format", "{{.Id}}", tag])
            .await?;
        Ok(Image {
            tag: tag.to_string(),
            id,
        })
    }

    /// Remove image `tag`. Removal isn't forced: delete the sandboxes that
    /// use the image first, so an image still in use is reported rather than
    /// pulled from under the gateway.
    pub async fn remove_image(&self, tag: &str) -> Result {
        self.output(["image", "rm", tag]).await.map(drop)
    }

    /// The one container with isolation `role` (`sandbox` or `supervisor`)
    /// that the driver created for `sandbox`.
    pub async fn container_for_role(&self, sandbox: &str, role: &str) -> Result<String> {
        let ids = self
            .output([
                "ps",
                "--all",
                "--quiet",
                "--filter",
                &format!("label={SANDBOX_NAME_LABEL}={sandbox}"),
                "--filter",
                &format!("label={ISOLATION_ROLE_LABEL}={role}"),
            ])
            .await?;
        match ids.split_whitespace().collect::<Vec<_>>().as_slice() {
            [id] => Ok((*id).to_string()),
            ids => Err(Error::msg(format!(
                "expected one {role} container for sandbox {sandbox}, found {ids:?}"
            ))),
        }
    }

    /// `container inspect --format format` for one container.
    pub async fn inspect_container(&self, id: &str, format: &str) -> Result<String> {
        self.output(["container", "inspect", "--format", format, id])
            .await
    }

    /// `container inspect --format format` for one container, where `format`
    /// prints JSON, such as `{{json .Mounts}}`, parsed as `T`.
    pub async fn inspect_json<T: DeserializeOwned>(&self, id: &str, format: &str) -> Result<T> {
        let output = self.inspect_container(id, format).await?;
        serde_json::from_str(output.trim()).context(format!("parse {format} of {id}"))
    }

    /// The supervisor container the driver created for `sandbox`.
    pub async fn supervisor(&self, sandbox: &str) -> Result<String> {
        self.container_for_role(sandbox, "supervisor").await
    }

    /// A container's mounts.
    pub async fn mounts(&self, id: &str) -> Result<Vec<Mount>> {
        self.inspect_json(id, "{{json .Mounts}}").await
    }

    /// A container's command, `.Config.Cmd`.
    pub async fn command(&self, id: &str) -> Result<Vec<String>> {
        Ok(self
            .inspect_json::<Option<_>>(id, "{{json .Config.Cmd}}")
            .await?
            .unwrap_or_default())
    }

    /// A container's environment, `NAME=value` per entry.
    pub async fn env(&self, id: &str) -> Result<Vec<String>> {
        Ok(self
            .inspect_json::<Option<_>>(id, "{{json .Config.Env}}")
            .await?
            .unwrap_or_default())
    }

    /// The names of the Podman secrets a container gets.
    pub async fn secret_names(&self, id: &str) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        struct Secret {
            #[serde(rename = "Name")]
            name: String,
        }
        let secrets: Option<Vec<Secret>> =
            self.inspect_json(id, "{{json .Config.Secrets}}").await?;
        Ok(secrets
            .unwrap_or_default()
            .into_iter()
            .map(|secret| secret.name)
            .collect())
    }

    /// The IDs of every container, running or not, that the driver labeled
    /// with sandbox ID `sandbox_id`. Sandbox IDs are unique, so this finds
    /// only the containers of the sandbox the test created.
    pub async fn containers_for_sandbox_id(&self, sandbox_id: &str) -> Result<Vec<String>> {
        let ids = self
            .output([
                "ps",
                "--all",
                "--quiet",
                "--filter",
                &format!("label={SANDBOX_ID_LABEL}={sandbox_id}"),
            ])
            .await?;
        Ok(ids.split_whitespace().map(str::to_string).collect())
    }

    /// Whether container `id` is running.
    pub async fn is_running(&self, id: &str) -> Result<bool> {
        match self
            .inspect_container(id, "{{.State.Running}}")
            .await?
            .as_str()
        {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(Error::msg(format!(
                "container {id} has running state {other:?}; expected true or false"
            ))),
        }
    }

    /// Wait until container `id` is running (`running`) or stopped.
    pub async fn wait_running(&self, id: &str, running: bool, timeout: Duration) -> Result {
        let deadline = Instant::now() + timeout;
        loop {
            let last = match self.is_running(id).await {
                Ok(now) if now == running => return Ok(()),
                Ok(now) => format!("running={now}"),
                Err(err) => err.to_string(),
            };
            testkit::ensure!(
                Instant::now() < deadline,
                "container {id} did not reach running={running} within {timeout:?}; last state: {last}"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// Copy file `path` out of container `id` and return its contents.
    ///
    /// The engine writes the file to stdout as a tar archive. A copy to a host
    /// path would belong to the engine's user, which under rootful Podman the
    /// test can't read.
    pub async fn copy_from(&self, id: &str, path: &str) -> Result<Vec<u8>> {
        let output = self.run(["cp", &format!("{id}:{path}"), "-"]).await?;
        tar::first_file(&output.stdout).context(format!("read {path} copied from container {id}"))
    }

    /// The standard output and standard error container `id` has logged so
    /// far, kept apart.
    pub async fn logs(&self, id: &str) -> Result<ContainerLogs> {
        let output = self.run(["logs", id]).await?;
        Ok(ContainerLogs {
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    /// Create volume `openshell-test-<name>-<run id>` with `labels` and
    /// remove it when the test ends. Sandboxes created after it that mount it
    /// are deleted first, because cleanup runs last registered first.
    pub async fn create_test_volume(
        &self,
        cx: &Context,
        name: &str,
        labels: &[(&str, &str)],
    ) -> Result<String> {
        let volume = format!("openshell-test-{name}-{}", cx.run_id());
        let mut args = vec!["volume".to_string(), "create".to_string()];
        for (key, value) in labels {
            args.extend(["--label".to_string(), format!("{key}={value}")]);
        }
        args.push(volume.clone());
        self.output(args).await?;
        let (engine, created) = (self.clone(), volume.clone());
        cx.on_cleanup(format!("remove volume {volume}"), async move || {
            engine.output(["volume", "rm", &created]).await.map(drop)
        });
        Ok(volume)
    }

    /// Whether a secret named exactly `name` exists. Podman only: Docker
    /// lists secrets only in swarm mode.
    pub async fn secret_exists(&self, name: &str) -> Result<bool> {
        let names = self
            .output(["secret", "ls", "--format", "{{.Name}}"])
            .await?;
        Ok(names.lines().any(|line| line.trim() == name))
    }

    /// Run the engine with `args` and return its trimmed standard output.
    /// A non-zero exit is an error that includes the engine's output.
    pub async fn output<I, S>(&self, args: I) -> Result<String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let output = self.run(args).await?;
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    /// Run the engine with `args`. A non-zero exit is an error that includes
    /// the engine's output.
    async fn run<I, S>(&self, args: I) -> Result<std::process::Output>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let args: Vec<String> = args
            .into_iter()
            .map(|arg| arg.as_ref().to_string())
            .collect();
        let command = self
            .command
            .iter()
            .chain(&args)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        let output = Command::new(&self.command[0])
            .args(&self.command[1..])
            .args(&args)
            .kill_on_drop(true)
            .output()
            .await
            .context(format!("run {command}"))?;
        testkit::ensure!(
            output.status.success(),
            "{command} failed ({}):\n{}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(output)
    }
}

/// What a container logged, by stream.
#[derive(Clone, Debug, Default)]
pub struct ContainerLogs {
    pub stdout: String,
    pub stderr: String,
}

fn utf8(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error::msg(format!("{} is not UTF-8", path.display())))
}

/// A container mount, as `container inspect` reports it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Mount {
    #[serde(rename = "Source")]
    pub source: String,
    #[serde(rename = "Destination")]
    pub destination: String,
    #[serde(rename = "RW")]
    pub rw: bool,
}

/// The one mount at `destination`. Fails unless there is exactly one and it
/// is read-only.
pub fn one_read_only_at<'a>(mounts: &'a [Mount], destination: &str) -> Result<&'a Mount> {
    let at: Vec<_> = mounts
        .iter()
        .filter(|mount| mount.destination == destination)
        .collect();
    match at.as_slice() {
        [mount] if !mount.rw => Ok(mount),
        _ => Err(Error::msg(format!(
            "expected one read-only mount at {destination}: {mounts:#?}"
        ))),
    }
}

/// The values `command` passes for `flag` (`<flag> <value>`), in order.
pub fn flag_values<'a>(command: &'a [String], flag: &str) -> Vec<&'a str> {
    command
        .windows(2)
        .filter(|pair| pair[0] == flag)
        .map(|pair| pair[1].as_str())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mount(destination: &str, rw: bool) -> Mount {
        Mount {
            source: format!("/host{destination}"),
            destination: destination.to_string(),
            rw,
        }
    }

    #[test]
    fn finds_the_one_read_only_mount() {
        let mounts: Vec<Mount> = serde_json::from_str(
            r#"[{"Type":"bind","Source":"/a","Destination":"/ca","Mode":"","RW":false}]"#,
        )
        .unwrap();
        assert_eq!(one_read_only_at(&mounts, "/ca").unwrap().source, "/a");
        assert!(one_read_only_at(&mounts, "/other").is_err());
        assert!(one_read_only_at(&[mount("/ca", true)], "/ca").is_err());
        assert!(one_read_only_at(&[mount("/ca", false), mount("/ca", false)], "/ca").is_err());
    }

    #[test]
    fn reads_flag_values() {
        let command = ["run", "--ca", "/a", "--x", "--ca", "/b"].map(String::from);
        assert_eq!(flag_values(&command, "--ca"), ["/a", "/b"]);
    }
}
