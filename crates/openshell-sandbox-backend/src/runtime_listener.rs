// SPDX-License-Identifier: Apache-2.0

//! Shared host-side socket binding for runtime-initiated Sandbox Protocol
//! listeners (dedicated and multi-tenant routed).

#[cfg(unix)]
use std::collections::VecDeque;
#[cfg(unix)]
use std::ffi::OsString;
use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::fd::OwnedFd;
#[cfg(unix)]
use std::path::{Component, Path, PathBuf};

/// Bind a non-blocking TCP listener with `SO_REUSEADDR`.
pub fn bind_tcp(address: SocketAddr, backlog: i32) -> io::Result<tokio::net::TcpListener> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(backlog)?;
    tokio::net::TcpListener::from_std(socket.into())
}

/// Maximum number of trusted root-owned ancestor symlinks (for example
/// `/tmp -> private/tmp` or `/var -> private/var` on macOS, or `/var/run -> /run`
/// on Linux) followed while verifying a Unix control socket path.
#[cfg(unix)]
const MAX_TRUSTED_SYMLINK_HOPS: usize = 8;

/// Removes a bound Unix domain socket on drop iff the verified parent
/// directory still holds an entry with the same device and inode.
#[cfg(unix)]
#[derive(Debug)]
pub struct UnixSocketGuard {
    parent_fd: OwnedFd,
    file_name: OsString,
    dev: rustix::fs::Dev,
    inode: u64,
}

#[cfg(unix)]
impl Drop for UnixSocketGuard {
    fn drop(&mut self) {
        let matches = rustix::fs::statat(
            &self.parent_fd,
            &self.file_name,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .is_ok_and(|stat| {
            rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::Socket
                && stat.st_dev == self.dev
                && stat.st_ino == self.inode
        });
        if matches {
            let _ = rustix::fs::unlinkat(
                &self.parent_fd,
                &self.file_name,
                rustix::fs::AtFlags::empty(),
            );
        }
    }
}

/// Bind a Unix domain socket at `path` safely, refusing paths with replaceable
/// parent or ancestor directories, untrusted symlinks, live sockets,
/// foreign-owned inodes, or non-socket targets.
#[cfg(unix)]
pub fn bind_unix_socket(path: &Path) -> io::Result<(tokio::net::UnixListener, UnixSocketGuard)> {
    use rustix::fs::{AtFlags, FileType, Mode};

    let euid = rustix::process::geteuid().as_raw();
    let (abs_path, parent_components, file_name) = split_unix_socket_path(path)?;
    let parent_fd = open_verified_parent_dir(parent_components, euid)?;

    // Never replace a live socket, another user's inode, or a non-socket (including symlinks).
    match rustix::fs::statat(&parent_fd, &file_name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => {
            if FileType::from_raw_mode(stat.st_mode) != FileType::Socket || stat.st_uid != euid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to replace unowned control socket",
                ));
            }
            let probe = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
            probe.set_nonblocking(true)?;
            match probe.connect(&socket2::SockAddr::unix(&abs_path)?) {
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    let current =
                        rustix::fs::statat(&parent_fd, &file_name, AtFlags::SYMLINK_NOFOLLOW)?;
                    if current.st_dev != stat.st_dev || current.st_ino != stat.st_ino {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "control socket changed before stale cleanup",
                        ));
                    }
                    rustix::fs::unlinkat(&parent_fd, &file_name, AtFlags::empty())?;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "control socket is still active",
                    ));
                }
            }
        }
        Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(error.into()),
    }

    let listener = tokio::net::UnixListener::bind(&abs_path)?;
    let bound_stat = rustix::fs::statat(&parent_fd, &file_name, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(bound_stat.st_mode) != FileType::Socket || bound_stat.st_uid != euid
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "bound control socket was replaced before permissions were applied",
        ));
    }
    // Register the guard before chmod so a chmod failure still unlinks the socket
    // through the verified parent directory descriptor.
    let guard = UnixSocketGuard {
        parent_fd,
        file_name,
        dev: bound_stat.st_dev,
        inode: bound_stat.st_ino,
    };
    // Runtime and supervisor can have different UIDs (e.g. rootless containers).
    // TLS pins each sandbox generation; the socket carries only Sandbox Protocol.
    let socket_mode = Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH;
    match rustix::fs::chmodat(
        &guard.parent_fd,
        &guard.file_name,
        socket_mode,
        AtFlags::SYMLINK_NOFOLLOW,
    ) {
        Ok(()) => {}
        Err(rustix::io::Errno::OPNOTSUPP) => {
            rustix::fs::chmodat(
                &guard.parent_fd,
                &guard.file_name,
                socket_mode,
                AtFlags::empty(),
            )?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok((listener, guard))
}

#[cfg(unix)]
fn split_unix_socket_path(path: &Path) -> io::Result<(PathBuf, VecDeque<OsString>, OsString)> {
    use std::os::unix::ffi::OsStrExt as _;

    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() || raw.ends_with(b"/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unix control socket path must name a socket file",
        ));
    }
    if !matches!(path.components().next_back(), Some(Component::Normal(_))) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unix control socket path must end with a normal file name",
        ));
    }

    let abs_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut components = VecDeque::new();
    for component in abs_path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => components.push_back(name.to_os_string()),
            Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Unix control socket path must not contain parent '..' segments",
                ));
            }
            Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported Unix control socket path prefix",
                ));
            }
        }
    }
    let file_name = components.pop_back().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unix control socket path must have a file name",
        )
    })?;
    Ok((abs_path, components, file_name))
}

#[cfg(unix)]
fn open_verified_parent_dir(mut pending: VecDeque<OsString>, euid: u32) -> io::Result<OwnedFd> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    use rustix::fs::{AtFlags, FileType, Mode, OFlags};

    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let is_immutable_root = |stat: &rustix::fs::Stat| {
        let mode = Mode::from_raw_mode(stat.st_mode);
        stat.st_uid == 0 && !mode.intersects(Mode::WGRP | Mode::WOTH)
    };

    let mut current_fd = rustix::fs::open("/", dir_flags, Mode::empty())?;
    let mut current_stat = rustix::fs::fstat(&current_fd)?;
    let mut immutable_root_prefix = is_immutable_root(&current_stat);
    let mut symlink_hops = 0usize;

    while let Some(component) = pending.pop_front() {
        validate_ancestor_dir(&current_stat, euid)?;
        match rustix::fs::openat(&current_fd, &component, dir_flags, Mode::empty()) {
            Ok(next_fd) => {
                let next_stat = rustix::fs::fstat(&next_fd)?;
                immutable_root_prefix = immutable_root_prefix && is_immutable_root(&next_stat);
                current_fd = next_fd;
                current_stat = next_stat;
            }
            Err(error @ (rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR))
                if immutable_root_prefix && !pending.is_empty() =>
            {
                let link_stat =
                    rustix::fs::statat(&current_fd, &component, AtFlags::SYMLINK_NOFOLLOW)?;
                if FileType::from_raw_mode(link_stat.st_mode) != FileType::Symlink
                    || link_stat.st_uid != 0
                {
                    return Err(error.into());
                }
                symlink_hops += 1;
                if symlink_hops > MAX_TRUSTED_SYMLINK_HOPS {
                    return Err(rustix::io::Errno::LOOP.into());
                }
                let raw_target = rustix::fs::readlinkat(&current_fd, &component, Vec::new())?;
                let target_path = Path::new(OsStr::from_bytes(raw_target.as_bytes()));
                let mut target_components = Vec::new();
                for target_component in target_path.components() {
                    match target_component {
                        Component::RootDir | Component::CurDir => {}
                        Component::Normal(name) => target_components.push(name.to_os_string()),
                        Component::ParentDir | Component::Prefix(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "refusing to follow control socket ancestor symlink with '..'",
                            ));
                        }
                    }
                }
                if target_path.is_absolute() {
                    current_fd = rustix::fs::open("/", dir_flags, Mode::empty())?;
                    current_stat = rustix::fs::fstat(&current_fd)?;
                    immutable_root_prefix = is_immutable_root(&current_stat);
                }
                for name in target_components.into_iter().rev() {
                    pending.push_front(name);
                }
            }
            Err(error) => return Err(error.into()),
        }
    }

    validate_parent_dir(&current_stat, euid)?;
    Ok(current_fd)
}

#[cfg(unix)]
fn validate_ancestor_dir(stat: &rustix::fs::Stat, euid: u32) -> io::Result<()> {
    use rustix::fs::Mode;

    if stat.st_uid != 0 && stat.st_uid != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to bind control socket under a directory owned by another user",
        ));
    }
    let mode = Mode::from_raw_mode(stat.st_mode);
    if mode.intersects(Mode::WGRP | Mode::WOTH) && !mode.contains(Mode::SVTX) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to bind control socket under a writable non-sticky ancestor directory",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn validate_parent_dir(stat: &rustix::fs::Stat, euid: u32) -> io::Result<()> {
    use rustix::fs::Mode;

    if stat.st_uid != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to bind control socket in a directory owned by another user",
        ));
    }
    let mode = Mode::from_raw_mode(stat.st_mode);
    if mode.intersects(Mode::WGRP | Mode::WOTH) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to bind control socket in a group- or world-writable directory",
        ));
    }
    Ok(())
}

/// Non-blocking Linux host `AF_VSOCK` listener with optional peer-CID filter.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct VsockListener {
    listener: tokio::io::unix::AsyncFd<socket2::Socket>,
    allowed_cid: Option<u32>,
}

#[cfg(target_os = "linux")]
impl VsockListener {
    /// Bind on `port` (`0` lets the kernel pick an ephemeral port) and return
    /// the listener along with its bound port.
    pub fn bind(port: u32, allowed_cid: Option<u32>) -> io::Result<(Self, u32)> {
        let bind_port = if port == 0 {
            libc::VMADDR_PORT_ANY
        } else {
            port
        };
        let socket = socket2::Socket::new(socket2::Domain::VSOCK, socket2::Type::STREAM, None)?;
        socket.set_nonblocking(true)?;
        socket.bind(&socket2::SockAddr::vsock(libc::VMADDR_CID_ANY, bind_port))?;
        socket.listen(64)?;
        let bound_port = socket
            .local_addr()?
            .as_vsock_address()
            .map(|(_, bound)| bound)
            .ok_or_else(|| io::Error::other("bound vsock socket has no vsock address"))?;
        // SAFETY: `socket` owns a valid descriptor and is moved into `AsyncFd`.
        // The descriptor is never closed or replaced while registered.
        #[allow(unsafe_code)]
        let listener = unsafe { tokio::io::unix::AsyncFd::register(socket)? };
        Ok((
            Self {
                listener,
                allowed_cid,
            },
            bound_port,
        ))
    }

    pub async fn accept(&self) -> io::Result<tokio::net::UnixStream> {
        loop {
            let mut ready = self.listener.readable().await?;
            match ready.try_io(|fd| fd.get_ref().accept()) {
                Ok(Ok((socket, address))) => {
                    if let Some(expected_cid) = self.allowed_cid
                        && address.as_vsock_address().map(|(cid, _)| cid) != Some(expected_cid)
                    {
                        continue;
                    }
                    socket.set_nonblocking(true)?;
                    return tokio::net::UnixStream::from_std(std::os::unix::net::UnixStream::from(
                        socket,
                    ));
                }
                Ok(Err(error)) => return Err(error),
                Err(_) => {}
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn short_temp_dir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("os-rl-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .expect("create short temp dir")
    }

    fn mkdir_mode(path: &Path, mode: u32) {
        std::fs::create_dir(path).expect("create fixture dir");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .expect("set fixture dir mode");
    }

    #[tokio::test]
    async fn bind_unix_socket_rejects_replaceable_dirs_and_cleans_up_protected_sibling() {
        let root = short_temp_dir();

        // Replaceable immediate parents (group-writable, world-writable, sticky world-writable,
        // and /tmp directly) must fail before creating any socket entry.
        for (name, mode) in [("gw", 0o775), ("ww", 0o777), ("sw", 0o1777)] {
            let dir = root.path().join(name);
            mkdir_mode(&dir, mode);
            let sock = dir.join("c.sock");
            let err = bind_unix_socket(&sock).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{name}: {err}");
            assert!(
                std::fs::symlink_metadata(&sock).is_err(),
                "{name} must not create a socket"
            );
        }
        let tmp_sock = PathBuf::from(format!("/tmp/os-rl-{}.sock", uuid::Uuid::new_v4()));
        let err = bind_unix_socket(&tmp_sock).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(std::fs::symlink_metadata(&tmp_sock).is_err());

        // Replaceable non-sticky ancestors above an otherwise protected child directory must fail
        // before socket creation.
        for (name, mode) in [("anc-gw", 0o775), ("anc-ww", 0o777)] {
            let ancestor = root.path().join(name);
            mkdir_mode(&ancestor, mode);
            let child = ancestor.join("sub");
            mkdir_mode(&child, 0o700);
            let sock = child.join("c.sock");
            let err = bind_unix_socket(&sock).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{name}: {err}");
            assert!(
                std::fs::symlink_metadata(&sock).is_err(),
                "{name} must not create a socket"
            );
        }

        // Symlinked parent and symlinked ancestor directories must fail before socket creation.
        let protected = root.path().join("ok");
        mkdir_mode(&protected, 0o700);
        let link_parent = root.path().join("lp");
        std::os::unix::fs::symlink(&protected, &link_parent).unwrap();
        assert!(bind_unix_socket(&link_parent.join("c.sock")).is_err());
        assert!(std::fs::symlink_metadata(protected.join("c.sock")).is_err());

        let link_ancestor = root.path().join("la");
        std::os::unix::fs::symlink(root.path(), &link_ancestor).unwrap();
        assert!(bind_unix_socket(&link_ancestor.join("ok").join("c.sock")).is_err());
        assert!(std::fs::symlink_metadata(protected.join("c.sock")).is_err());

        // Protected sibling binds cleanly, applies 0o666 via the verified parent dir, rejects a
        // live rebind, and cleans up its socket on guard drop.
        let sock = protected.join("c.sock");
        let (listener, guard) = bind_unix_socket(&sock).expect("bind protected sibling");
        let mode = std::fs::symlink_metadata(&sock)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o666);
        assert_eq!(
            bind_unix_socket(&sock).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        drop(listener);
        drop(guard);
        assert!(std::fs::symlink_metadata(&sock).is_err());
    }

    #[tokio::test]
    async fn unix_socket_guard_does_not_unlink_replaced_entry() {
        let root = short_temp_dir();
        let dir = root.path().join("ok");
        mkdir_mode(&dir, 0o711);
        let sock = dir.join("c.sock");
        let (listener, guard) = bind_unix_socket(&sock).expect("bind protected socket");
        drop(listener);

        // Replace the socket entry atomically with a distinct inode.
        let replacement = dir.join("replacement");
        std::fs::write(&replacement, b"keep").unwrap();
        std::fs::rename(&replacement, &sock).unwrap();

        drop(guard);
        assert_eq!(std::fs::read(&sock).unwrap(), b"keep");
    }

    #[tokio::test]
    async fn bind_unix_socket_replaces_stale_owned_socket_and_rejects_regular_file() {
        let root = short_temp_dir();
        let dir = root.path().join("ok");
        mkdir_mode(&dir, 0o700);

        let file_path = dir.join("not-a-sock");
        std::fs::write(&file_path, b"data").unwrap();
        assert_eq!(
            bind_unix_socket(&file_path).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(std::fs::read(&file_path).unwrap(), b"data");

        let stale_path = dir.join("stale.sock");
        let stale_listener = std::os::unix::net::UnixListener::bind(&stale_path).unwrap();
        drop(stale_listener);
        let (_listener, guard) = bind_unix_socket(&stale_path).expect("rebind stale socket");
        drop(guard);
        assert!(std::fs::symlink_metadata(&stale_path).is_err());
    }
}
