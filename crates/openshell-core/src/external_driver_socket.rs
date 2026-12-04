// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Listener configuration and Unix socket helpers for out-of-process drivers.

use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::net::{UnixListener, UnixStream};
use tokio_stream::Stream;

/// Command-line transport selection for standalone Podman and Kubernetes drivers.
#[cfg(feature = "clap")]
pub mod standalone {
    use std::{net::SocketAddr, path::PathBuf};

    #[derive(Debug, clap::Args)]
    pub struct TransportArgs {
        /// Private Unix socket for the gateway connection.
        #[arg(long, env = "OPENSHELL_COMPUTE_DRIVER_SOCKET")]
        bind_socket: Option<PathBuf>,

        /// TCP listen address for local development (requires --allow-unauthenticated-tcp).
        #[arg(long, env = "OPENSHELL_COMPUTE_DRIVER_BIND")]
        bind_address: Option<SocketAddr>,

        /// Allow unauthenticated TCP on the explicit bind address.
        #[arg(long, env = "OPENSHELL_COMPUTE_DRIVER_ALLOW_UNAUTHENTICATED_TCP")]
        allow_unauthenticated_tcp: bool,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum ListenMode {
        Unix(PathBuf),
        Tcp(SocketAddr),
    }

    impl TransportArgs {
        pub fn listen_mode(self) -> miette::Result<ListenMode> {
            if let Some(path) = self.bind_socket {
                return Ok(ListenMode::Unix(path));
            }
            if !self.allow_unauthenticated_tcp {
                miette::bail!(
                    "use --bind-socket, or pass --allow-unauthenticated-tcp with --bind-address for local development"
                );
            }
            self.bind_address.map(ListenMode::Tcp).ok_or_else(|| {
                miette::miette!("--bind-address is required with --allow-unauthenticated-tcp")
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use clap::{CommandFactory, FromArgMatches};

        #[derive(Debug, clap::Parser)]
        struct Driver {
            #[command(flatten)]
            transport: TransportArgs,
        }

        fn mode(args: &[&str]) -> miette::Result<ListenMode> {
            let matches = Driver::command()
                .mut_args(|arg| arg.env(None::<&str>))
                .try_get_matches_from(std::iter::once("driver").chain(args.iter().copied()))
                .unwrap();
            Driver::from_arg_matches(&matches)
                .unwrap()
                .transport
                .listen_mode()
        }

        #[test]
        fn standalone_tcp_requires_opt_in_and_an_address() {
            let address = "127.0.0.1:50061";
            assert!(mode(&[]).is_err());
            assert!(mode(&["--bind-address", address]).is_err());
            assert!(mode(&["--allow-unauthenticated-tcp"]).is_err());
            assert_eq!(
                mode(&["--allow-unauthenticated-tcp", "--bind-address", address]).unwrap(),
                ListenMode::Tcp(address.parse().unwrap())
            );
        }

        #[test]
        fn standalone_socket_takes_precedence_over_tcp() {
            let path = "/tmp/driver.sock";
            assert_eq!(
                mode(&["--bind-socket", path]).unwrap(),
                ListenMode::Unix(path.into())
            );
            assert_eq!(
                mode(&[
                    "--bind-socket",
                    path,
                    "--bind-address",
                    "127.0.0.1:50061",
                    "--allow-unauthenticated-tcp"
                ])
                .unwrap(),
                ListenMode::Unix(path.into())
            );
        }
    }
}

/// Bind a private Unix socket and set its dedicated parent directory to mode `0700`.
pub fn bind_private(path: &Path) -> Result<UnixListener, String> {
    bind(path, ParentPermissions::SetPrivate)
}

/// Bind a `0600` Unix socket without changing permissions on an existing directory.
/// The parent must be owned by this user and must not be writable by its group or others.
pub fn bind_in_owned_directory(path: &Path) -> Result<UnixListener, String> {
    bind(path, ParentPermissions::Preserve)
}

#[derive(Clone, Copy)]
enum ParentPermissions {
    SetPrivate,
    Preserve,
}

fn bind(path: &Path, permissions: ParentPermissions) -> Result<UnixListener, String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("driver socket path '{}' has no parent", path.display()))?;
    let expected_uid = rustix::process::geteuid().as_raw();
    let mut builder = std::fs::DirBuilder::new();
    if matches!(permissions, ParentPermissions::Preserve) {
        builder.mode(0o700);
    }
    builder
        .recursive(true)
        .create(parent)
        .map_err(|err| format!("create socket directory {}: {err}", parent.display()))?;
    let parent_metadata = std::fs::symlink_metadata(parent)
        .map_err(|err| format!("stat socket directory {}: {err}", parent.display()))?;
    if parent_metadata.file_type().is_symlink() || !parent_metadata.file_type().is_dir() {
        return Err(format!(
            "driver socket parent '{}' must be a directory, not a symlink",
            parent.display()
        ));
    }
    if parent_metadata.uid() != expected_uid {
        return Err(format!(
            "driver socket parent '{}' is owned by uid {}, expected {}",
            parent.display(),
            parent_metadata.uid(),
            expected_uid
        ));
    }
    match permissions {
        ParentPermissions::SetPrivate => {
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                .map_err(|err| format!("chmod socket directory {}: {err}", parent.display()))?;
        }
        ParentPermissions::Preserve if parent_metadata.mode() & 0o022 != 0 => {
            return Err(format!(
                "driver socket parent '{}' is writable by its group or others; choose a dedicated directory",
                parent.display()
            ));
        }
        ParentPermissions::Preserve => {}
    }

    match std::fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.file_type().is_socket()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == expected_uid =>
        {
            std::fs::remove_file(path)
                .map_err(|err| format!("remove stale socket {}: {err}", path.display()))?;
        }
        Ok(_) => {
            return Err(format!(
                "driver socket path '{}' exists but is not an owned Unix socket",
                path.display()
            ));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("stat driver socket {}: {err}", path.display())),
    }

    let listener = UnixListener::bind(path)
        .map_err(|err| format!("bind driver socket {}: {err}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|err| format!("chmod driver socket {}: {err}", path.display()))?;
    Ok(listener)
}

/// Remove a socket created by [`bind_private`].
pub struct SocketCleanup(PathBuf);

impl SocketCleanup {
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self(path)
    }
}

impl Drop for SocketCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Incoming UDS connections restricted to the driver's effective UID and,
/// when set, to one peer process.
pub struct SameUidUnixIncoming {
    listener: UnixListener,
    expected_uid: u32,
    expected_peer_pid: Option<u32>,
}

impl SameUidUnixIncoming {
    #[must_use]
    pub fn new(listener: UnixListener) -> Self {
        Self {
            listener,
            expected_uid: rustix::process::geteuid().as_raw(),
            expected_peer_pid: None,
        }
    }

    /// Accept only connections from the process with this PID, as the VM
    /// driver does for the gateway that launched it.
    #[must_use]
    pub fn expecting_peer_pid(mut self, pid: u32) -> Self {
        self.expected_peer_pid = Some(pid);
        self
    }
}

fn peer_pid_matches(expected: Option<u32>, peer: Option<i32>) -> bool {
    expected.is_none_or(|expected| peer.and_then(|pid| u32::try_from(pid).ok()) == Some(expected))
}

impl Stream for SameUidUnixIncoming {
    type Item = io::Result<UnixStream>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            match this.listener.poll_accept(cx) {
                Poll::Ready(Ok((stream, _))) => match stream.peer_cred() {
                    Ok(credentials)
                        if credentials.uid() == this.expected_uid
                            && peer_pid_matches(this.expected_peer_pid, credentials.pid()) =>
                    {
                        return Poll::Ready(Some(Ok(stream)));
                    }
                    Ok(credentials) => tracing::warn!(
                        peer_uid = credentials.uid(),
                        peer_pid = credentials.pid(),
                        expected_uid = this.expected_uid,
                        expected_peer_pid = this.expected_peer_pid,
                        "rejected external driver socket client"
                    ),
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to authenticate driver socket client");
                    }
                },
                Poll::Ready(Err(err)) => return Poll::Ready(Some(Err(err))),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use tokio_stream::StreamExt;

    use super::*;

    fn private_tempdir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .expect("create private temporary directory")
    }

    #[tokio::test]
    async fn bind_preserves_existing_directory_permissions() {
        let dir = private_tempdir();
        let socket = dir.path().join("driver.sock");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();

        let _listener = bind_in_owned_directory(&socket).unwrap();

        assert_eq!(std::fs::metadata(dir.path()).unwrap().mode() & 0o777, 0o755);
        assert_eq!(std::fs::metadata(socket).unwrap().mode() & 0o777, 0o600);
    }

    #[tokio::test]
    async fn bind_refuses_shared_writable_parents_before_replacing_a_socket() {
        let dir = private_tempdir();
        let socket = dir.path().join("driver.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        let original_inode = std::fs::metadata(&socket).unwrap().ino();
        for mode in [0o770, 0o707, 0o1777] {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            let err = bind_in_owned_directory(&socket).unwrap_err();
            assert!(err.contains("writable by its group or others"));
            assert_eq!(std::fs::metadata(dir.path()).unwrap().mode() & 0o7777, mode);
            assert_eq!(std::fs::metadata(&socket).unwrap().ino(), original_inode);
        }
    }

    #[tokio::test]
    async fn bind_creates_private_socket_and_cleanup_removes_it() {
        let temp_dir = private_tempdir();
        let socket_dir = temp_dir.path().join("driver");
        let socket_path = socket_dir.join("compute.sock");

        let listener = bind_in_owned_directory(&socket_path).expect("bind private socket");

        let directory_mode = std::fs::metadata(&socket_dir)
            .expect("stat socket directory")
            .permissions()
            .mode()
            & 0o777;
        let socket_mode = std::fs::metadata(&socket_path)
            .expect("stat socket")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(directory_mode, 0o700);
        assert_eq!(socket_mode, 0o600);

        drop(listener);
        let cleanup = SocketCleanup::new(socket_path.clone());
        drop(cleanup);
        assert!(!socket_path.exists());
    }

    #[test]
    fn bind_private_rejects_symlinked_parent() {
        let temp_dir = private_tempdir();
        let actual_dir = temp_dir.path().join("actual");
        let linked_dir = temp_dir.path().join("linked");
        std::fs::create_dir(&actual_dir).expect("create socket directory");
        symlink(&actual_dir, &linked_dir).expect("create directory symlink");

        let err = bind_private(&linked_dir.join("compute.sock"))
            .expect_err("symlinked socket parent must be rejected");

        assert!(err.contains("must be a directory, not a symlink"));
    }

    #[test]
    fn bind_private_rejects_existing_non_socket() {
        let temp_dir = private_tempdir();
        let socket_path = temp_dir.path().join("compute.sock");
        std::fs::write(&socket_path, b"not a socket").expect("create conflicting file");

        let err = bind_private(&socket_path).expect_err("non-socket path must be rejected");

        assert!(err.contains("is not an owned Unix socket"));
        assert_eq!(
            std::fs::read(&socket_path).expect("read conflicting file"),
            b"not a socket"
        );
    }

    #[tokio::test]
    async fn bind_private_replaces_existing_owned_socket() {
        let temp_dir = private_tempdir();
        let socket_path = temp_dir.path().join("compute.sock");
        let stale_listener =
            std::os::unix::net::UnixListener::bind(&socket_path).expect("bind stale Unix socket");
        drop(stale_listener);

        let listener = bind_private(&socket_path).expect("replace owned Unix socket");

        assert!(
            std::fs::symlink_metadata(&socket_path)
                .expect("stat replacement socket")
                .file_type()
                .is_socket()
        );
        drop(listener);
    }

    #[tokio::test]
    async fn same_uid_incoming_accepts_current_user() {
        let temp_dir = private_tempdir();
        let socket_path = temp_dir.path().join("compute.sock");
        let listener = bind_private(&socket_path).expect("bind private socket");
        let mut incoming = SameUidUnixIncoming::new(listener);

        let client = UnixStream::connect(&socket_path)
            .await
            .expect("connect to private socket");
        let accepted = incoming
            .next()
            .await
            .expect("incoming stream ended")
            .expect("accept same-UID client");

        assert_eq!(
            accepted.peer_cred().expect("read client credentials").uid(),
            rustix::process::geteuid().as_raw()
        );
        drop(client);
    }

    #[tokio::test]
    async fn the_expected_peer_pid_is_accepted() {
        let temp_dir = private_tempdir();
        let socket_path = temp_dir.path().join("compute.sock");
        let listener = bind_private(&socket_path).expect("bind private socket");
        let mut incoming =
            SameUidUnixIncoming::new(listener).expecting_peer_pid(std::process::id());

        let client = UnixStream::connect(&socket_path)
            .await
            .expect("connect to private socket");
        incoming
            .next()
            .await
            .expect("incoming stream ended")
            .expect("accept the expected peer");
        drop(client);
    }

    #[tokio::test]
    async fn another_peer_pid_is_rejected() {
        let temp_dir = private_tempdir();
        let socket_path = temp_dir.path().join("compute.sock");
        let listener = bind_private(&socket_path).expect("bind private socket");
        let mut incoming =
            SameUidUnixIncoming::new(listener).expecting_peer_pid(std::process::id() + 1);

        let client = UnixStream::connect(&socket_path)
            .await
            .expect("connect to private socket");
        let accepted =
            tokio::time::timeout(std::time::Duration::from_millis(200), incoming.next()).await;
        assert!(accepted.is_err(), "a peer with another PID was accepted");
        drop(client);
    }

    #[test]
    fn peer_pid_matching() {
        assert!(peer_pid_matches(None, None));
        assert!(peer_pid_matches(Some(7), Some(7)));
        assert!(!peer_pid_matches(Some(7), Some(8)));
        assert!(!peer_pid_matches(Some(7), None));
    }
}
