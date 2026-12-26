// SPDX-License-Identifier: Apache-2.0

//! PID 1 of an `OpenShell` VM sandbox guest.
//!
//! Boots from the read-only runtime disk containing this binary and the static
//! `openshell-sandbox`. Reads the per-generation boot bundle from the raw
//! read-only config drive, mounts the immutable image + writable data disk with
//! overlayfs, stages boundary configuration and TLS identity on a private
//! tmpfs, pivots root, restricts block devices, and supervises
//! `openshell-sandbox` with a host-initiated vsock shutdown channel.
//!
//! A privileged guest does not pivot. The guest runtime keeps this read-only
//! runtime disk as its root and places every workload, as guest root, inside
//! its own namespaces rooted at the image overlay.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("openshell-sandboxd-vm-init is supported only on Linux VM guests");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CString;
    use std::fs;
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::{PermissionsExt as _, chown};
    use std::path::{Path, PathBuf};

    use nix::mount::{MntFlags, MsFlags, mount, umount2};
    use openshell_sandboxd_common::boot::{
        BootBundle, CONTROL_FLUSHED_REPLY, CONTROL_SHUTDOWN_REQUEST, GUEST_BOUNDARY_CONFIG_PATH,
        GUEST_CONTROL_VSOCK_PORT, GUEST_RUNTIME_ROLE, GUEST_SANDBOX_BINARY,
        GUEST_STOP_GRACE_SECONDS, GUEST_SUPERVISOR_CA_ROOT, GuestMode, MAX_BUNDLE_BYTES,
        PRIVILEGED_BOUNDARY_CONFIG_PATH, PRIVILEGED_RUNTIME_DIR,
    };

    const NEW_ROOT: &str = "/run/root";
    const IMAGE_MOUNT: &str = "/run/image";
    const DATA_MOUNT: &str = "/run/data";
    const OLD_ROOT: &str = ".openshell/oldroot";
    const STATE_DIR: &str = ".openshell/state";
    const RUNTIME_BIN_DIR: &str = "/opt/openshell/bin";

    type InitResult<T> = Result<T, String>;

    fn log(message: &str) {
        let mut stderr = std::io::stderr();
        let _ = writeln!(stderr, "openshell-sandboxd-vm-init: {message}");
    }

    pub fn main() {
        if let Err(error) = run() {
            log(&format!("FATAL: {error}"));
        }
        power_off();
    }

    fn power_off() -> ! {
        nix::unistd::sync();
        let _ = nix::sys::reboot::reboot(nix::sys::reboot::RebootMode::RB_AUTOBOOT);
        loop {
            std::thread::sleep(std::time::Duration::from_mins(1));
        }
    }

    pub struct BootArguments {
        pub config_drive: PathBuf,
        pub image_disk: PathBuf,
        pub data_disk: PathBuf,
    }

    impl BootArguments {
        pub fn parse(cmdline: &str) -> Self {
            let mut arguments = Self {
                config_drive: PathBuf::from("/dev/vdd"),
                image_disk: PathBuf::from("/dev/vdb"),
                data_disk: PathBuf::from("/dev/vdc"),
            };
            for word in cmdline.split_whitespace() {
                let Some((key, value)) = word.split_once('=') else {
                    continue;
                };
                if !value.starts_with("/dev/vd") || value.contains("..") {
                    continue;
                }
                match key {
                    "openshell.config" => arguments.config_drive = PathBuf::from(value),
                    "openshell.image" => arguments.image_disk = PathBuf::from(value),
                    "openshell.data" => arguments.data_disk = PathBuf::from(value),
                    _ => {}
                }
            }
            arguments
        }
    }

    fn mount_fs(
        source: &str,
        target: &str,
        fstype: &str,
        flags: MsFlags,
        data: Option<&str>,
    ) -> InitResult<()> {
        fs::create_dir_all(target).map_err(|error| format!("create {target}: {error}"))?;
        mount(Some(source), target, Some(fstype), flags, data)
            .map_err(|error| format!("mount {fstype} at {target}: {error}"))
    }

    fn run() -> InitResult<()> {
        if nix::unistd::getpid().as_raw() != 1 {
            return Err("must run as PID 1 of a VM guest".to_string());
        }
        let nosuid_nodev_noexec = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
        mount_fs("proc", "/proc", "proc", nosuid_nodev_noexec, None)?;
        mount_fs("sysfs", "/sys", "sysfs", nosuid_nodev_noexec, None)?;
        match mount_fs(
            "devtmpfs",
            "/dev",
            "devtmpfs",
            MsFlags::MS_NOSUID,
            Some("mode=0755"),
        ) {
            Err(error) if error.contains("EBUSY") => {}
            other => other?,
        }
        mount_fs(
            "tmpfs",
            "/run",
            "tmpfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some("mode=0755"),
        )?;

        let cmdline = fs::read_to_string("/proc/cmdline")
            .map_err(|error| format!("read cmdline: {error}"))?;
        let arguments = BootArguments::parse(&cmdline);
        let bundle = read_bundle(&arguments.config_drive)?;
        log(&format!(
            "booting sandbox {} generation {} (instance {})",
            bundle.sandbox_id, bundle.generation, bundle.instance_id
        ));

        assemble_root(&arguments)?;
        if bundle.privileged {
            mount_fs(
                "cgroup2",
                "/sys/fs/cgroup",
                "cgroup2",
                nosuid_nodev_noexec,
                None,
            )?;
            // The guest runtime allocates the agent's terminal from its own
            // /dev/ptmx, which resolves through a devpts mounted at /dev/pts.
            mount_fs(
                "devpts",
                "/dev/pts",
                "devpts",
                MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
                Some("newinstance,ptmxmode=0666,mode=0620"),
            )?;
        } else {
            mount_workload_system(nosuid_nodev_noexec)?;
        }
        stage_runtime(&bundle)?;
        configure_guest(&bundle)?;
        if !bundle.privileged {
            pivot()?;
        }
        lock_down_devices(&arguments)?;
        exec_sandbox(&bundle)
    }

    fn read_bundle(path: &Path) -> InitResult<BootBundle> {
        let mut file = fs::File::open(path)
            .map_err(|error| format!("open config drive {}: {error}", path.display()))?;
        let mut drive = Vec::with_capacity(64 * 1024);
        std::io::Read::by_ref(&mut file)
            .take((MAX_BUNDLE_BYTES + 16) as u64)
            .read_to_end(&mut drive)
            .map_err(|error| format!("read config drive: {error}"))?;
        BootBundle::decode_config_drive(&drive).map_err(|error| error.to_string())
    }

    fn assemble_root(arguments: &BootArguments) -> InitResult<()> {
        let image = arguments.image_disk.to_str().ok_or("image disk path")?;
        let data = arguments.data_disk.to_str().ok_or("data disk path")?;
        mount_fs(
            image,
            IMAGE_MOUNT,
            "ext4",
            MsFlags::MS_RDONLY | MsFlags::MS_NODEV,
            Some("noload"),
        )?;
        mount_fs(data, DATA_MOUNT, "ext4", MsFlags::MS_NODEV, None)?;
        for directory in ["upper", "work"] {
            fs::create_dir_all(Path::new(DATA_MOUNT).join(directory))
                .map_err(|error| format!("create writable layer: {error}"))?;
        }
        // xino keeps overlay inode numbers unique across the image and data
        // layers; the privileged guest's BPF LSM keys policy by (dev, ino).
        let options = format!(
            "lowerdir={IMAGE_MOUNT},upperdir={DATA_MOUNT}/upper,workdir={DATA_MOUNT}/work,xino=on"
        );
        mount_fs(
            "overlay",
            NEW_ROOT,
            "overlay",
            MsFlags::MS_NODEV,
            Some(&options),
        )?;
        for directory in ["run", "tmp"] {
            mount_fs(
                "tmpfs",
                &format!("{NEW_ROOT}/{directory}"),
                "tmpfs",
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                Some(if directory == "tmp" {
                    "mode=1777"
                } else {
                    "mode=0755"
                }),
            )?;
        }
        Ok(())
    }

    /// Runtime binaries and system filesystems for a guest that pivots into
    /// the image root. The privileged guest runtime mounts fresh ones inside
    /// each workload's namespaces instead.
    fn mount_workload_system(nosuid_nodev_noexec: MsFlags) -> InitResult<()> {
        let bin = format!("{NEW_ROOT}{RUNTIME_BIN_DIR}");
        fs::create_dir_all(&bin).map_err(|error| format!("create {bin}: {error}"))?;
        mount(
            Some(RUNTIME_BIN_DIR),
            bin.as_str(),
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .map_err(|error| format!("bind runtime binaries: {error}"))?;
        mount(
            None::<&str>,
            bin.as_str(),
            None::<&str>,
            MsFlags::MS_BIND
                | MsFlags::MS_REMOUNT
                | MsFlags::MS_RDONLY
                | MsFlags::MS_NODEV
                | MsFlags::MS_NOSUID,
            None::<&str>,
        )
        .map_err(|error| format!("make runtime binaries read-only: {error}"))?;

        mount_fs(
            "proc",
            &format!("{NEW_ROOT}/proc"),
            "proc",
            nosuid_nodev_noexec,
            None,
        )?;
        mount_fs(
            "sysfs",
            &format!("{NEW_ROOT}/sys"),
            "sysfs",
            nosuid_nodev_noexec,
            None,
        )?;
        mount_fs(
            "cgroup2",
            &format!("{NEW_ROOT}/sys/fs/cgroup"),
            "cgroup2",
            nosuid_nodev_noexec,
            None,
        )?;
        mount_fs(
            "devtmpfs",
            &format!("{NEW_ROOT}/dev"),
            "devtmpfs",
            MsFlags::MS_NOSUID,
            Some("mode=0755"),
        )?;
        for (link, target) in [
            ("fd", "/proc/self/fd"),
            ("stdin", "/proc/self/fd/0"),
            ("stdout", "/proc/self/fd/1"),
            ("stderr", "/proc/self/fd/2"),
        ] {
            let path = format!("{NEW_ROOT}/dev/{link}");
            if fs::symlink_metadata(&path).is_err() {
                std::os::unix::fs::symlink(target, &path)
                    .map_err(|err| format!("symlink {path} -> {target}: {err}"))?;
            }
        }
        mount_fs(
            "devpts",
            &format!("{NEW_ROOT}/dev/pts"),
            "devpts",
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            Some("newinstance,ptmxmode=0666,mode=0620"),
        )?;
        mount_fs(
            "tmpfs",
            &format!("{NEW_ROOT}/dev/shm"),
            "tmpfs",
            nosuid_nodev_noexec,
            Some("mode=1777"),
        )?;
        Ok(())
    }

    fn write_private(path: &Path, contents: &[u8], uid: u32, gid: u32) -> InitResult<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|error| format!("create {}: {error}", path.display()))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("chmod {}: {error}", path.display()))?;
        file.write_all(contents)
            .map_err(|error| format!("write {}: {error}", path.display()))?;
        chown(path, Some(uid), Some(gid))
            .map_err(|error| format!("chown {}: {error}", path.display()))
    }

    fn stage_runtime(bundle: &BootBundle) -> InitResult<()> {
        let guest = |path: &str| Path::new(NEW_ROOT).join(path.trim_start_matches('/'));
        if bundle.privileged {
            stage_privileged_runtime(bundle)?;
            let workdir = guest(&bundle.workdir);
            return fs::create_dir_all(&workdir)
                .map_err(|error| format!("create workdir: {error}"));
        }
        let state = Path::new(NEW_ROOT).join(STATE_DIR);
        mount_fs(
            "tmpfs",
            state.to_str().ok_or("state path")?,
            "tmpfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            Some("mode=0700,size=16m"),
        )?;
        chown(&state, Some(bundle.uid), Some(bundle.gid))
            .map_err(|error| format!("chown state directory: {error}"))?;
        let ca_root = Path::new(NEW_ROOT).join(GUEST_SUPERVISOR_CA_ROOT.trim_start_matches('/'));
        mount_fs(
            "tmpfs",
            ca_root.to_str().ok_or("CA root path")?,
            "tmpfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            Some(&format!(
                "mode=0755,uid={},gid={},size=1m",
                bundle.uid, bundle.gid
            )),
        )?;
        if bundle.mode == GuestMode::Sandbox {
            write_private(
                &guest(GUEST_BOUNDARY_CONFIG_PATH),
                bundle.join_credentials.as_bytes(),
                bundle.uid,
                bundle.gid,
            )?;
        }
        let workdir = guest(&bundle.workdir);
        if !workdir.exists() {
            fs::create_dir_all(&workdir).map_err(|error| format!("create workdir: {error}"))?;
        }
        Ok(())
    }

    /// Stage the Join credentials on the runtime root, which no workload can
    /// reach. A dedicated tmpfs gives the runtime state its own superblock.
    fn stage_privileged_runtime(bundle: &BootBundle) -> InitResult<()> {
        mount_fs(
            "tmpfs",
            PRIVILEGED_RUNTIME_DIR,
            "tmpfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some("mode=0700,size=16m"),
        )?;
        let config = Path::new(PRIVILEGED_BOUNDARY_CONFIG_PATH);
        let bootstrap = config.parent().ok_or("privileged bootstrap directory")?;
        fs::create_dir_all(bootstrap)
            .map_err(|error| format!("create bootstrap directory: {error}"))?;
        fs::set_permissions(bootstrap, fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("chmod bootstrap directory: {error}"))?;
        write_private(config, bundle.join_credentials.as_bytes(), 0, 0)
    }

    fn replace_file(path: &Path, contents: &str) -> InitResult<()> {
        if fs::symlink_metadata(path).is_ok() {
            fs::remove_file(path)
                .map_err(|error| format!("replace {}: {error}", path.display()))?;
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("create {}: {error}", parent.display()))?;
        }
        fs::write(path, contents).map_err(|error| format!("write {}: {error}", path.display()))
    }

    fn configure_guest(bundle: &BootBundle) -> InitResult<()> {
        let hostname = if bundle.hostname.is_empty()
            || bundle.hostname.len() > 63
            || !bundle
                .hostname
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            "openshell-sandbox".to_string()
        } else {
            bundle.hostname.clone()
        };
        nix::unistd::sethostname(&hostname).map_err(|error| format!("set hostname: {error}"))?;
        let etc = Path::new(NEW_ROOT).join("etc");
        replace_file(
            &etc.join("hosts"),
            &format!("127.0.0.1\tlocalhost\n::1\tlocalhost\n127.0.1.1\t{hostname}\n"),
        )?;
        replace_file(
            &etc.join("resolv.conf"),
            "nameserver 127.0.0.53\noptions timeout:2 attempts:2\n",
        )?;
        fs::write("/proc/sys/net/ipv4/ip_unprivileged_port_start", "0")
            .map_err(|error| format!("permit the unprivileged DNS relay: {error}"))?;
        loopback_up()
    }

    #[allow(
        unsafe_code,
        trivial_numeric_casts,
        clippy::cast_possible_wrap,
        clippy::cast_possible_truncation
    )]
    fn loopback_up() -> InitResult<()> {
        use std::os::fd::AsRawFd as _;
        let socket = nix::sys::socket::socket(
            nix::sys::socket::AddressFamily::Inet,
            nix::sys::socket::SockType::Datagram,
            nix::sys::socket::SockFlag::SOCK_CLOEXEC,
            None,
        )
        .map_err(|error| format!("open loopback control socket: {error}"))?;
        // SAFETY: zeroed ifreq is a valid value; the name is NUL-terminated.
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        request.ifr_name[0] = b'l' as libc::c_char;
        request.ifr_name[1] = b'o' as libc::c_char;
        // SAFETY: request is a valid ifreq for SIOCGIFFLAGS/SIOCSIFFLAGS.
        unsafe {
            if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut request) < 0 {
                return Err(format!(
                    "read loopback flags: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let up = libc::IFF_UP as libc::c_short;
            if request.ifr_ifru.ifru_flags & up == 0 {
                request.ifr_ifru.ifru_flags |= up;
                if libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS as _, &request) < 0 {
                    return Err(format!(
                        "enable loopback: {}",
                        std::io::Error::last_os_error()
                    ));
                }
            }
        }
        Ok(())
    }

    fn pivot() -> InitResult<()> {
        mount(
            None::<&str>,
            "/",
            None::<&str>,
            MsFlags::MS_REC | MsFlags::MS_PRIVATE,
            None::<&str>,
        )
        .map_err(|error| format!("make mounts private: {error}"))?;
        let old_root = Path::new(NEW_ROOT).join(OLD_ROOT);
        fs::create_dir_all(&old_root).map_err(|error| format!("create old root: {error}"))?;
        nix::unistd::chdir(NEW_ROOT).map_err(|error| format!("enter new root: {error}"))?;
        nix::unistd::pivot_root(".", OLD_ROOT).map_err(|error| format!("pivot root: {error}"))?;
        nix::unistd::chdir("/").map_err(|error| format!("enter /: {error}"))?;
        let old = format!("/{OLD_ROOT}");
        umount2(old.as_str(), MntFlags::MNT_DETACH)
            .map_err(|error| format!("detach runtime disk: {error}"))?;
        fs::remove_dir(&old).map_err(|error| format!("remove old root mount point: {error}"))
    }

    fn lock_down_devices(arguments: &BootArguments) -> InitResult<()> {
        fs::remove_file(&arguments.config_drive)
            .map_err(|error| format!("remove config drive device: {error}"))?;
        for disk in [
            &arguments.image_disk,
            &arguments.data_disk,
            Path::new("/dev/vda"),
        ] {
            if disk.exists() {
                fs::set_permissions(disk, fs::Permissions::from_mode(0o600))
                    .map_err(|error| format!("restrict {}: {error}", disk.display()))?;
            }
        }
        Ok(())
    }

    fn exec_sandbox(bundle: &BootBundle) -> InitResult<()> {
        let uid = bundle.uid.to_string();
        let gid = bundle.gid.to_string();
        let arguments: Vec<String> = match bundle.mode {
            GuestMode::Sandbox if bundle.privileged => vec![
                GUEST_SANDBOX_BINARY.to_string(),
                GUEST_RUNTIME_ROLE.to_string(),
                "--join-file".to_string(),
                PRIVILEGED_BOUNDARY_CONFIG_PATH.to_string(),
                "--workload-root".to_string(),
                NEW_ROOT.to_string(),
            ],
            GuestMode::Sandbox => vec![
                GUEST_SANDBOX_BINARY.to_string(),
                "launch-capability-free".to_string(),
                uid,
                gid,
                GUEST_BOUNDARY_CONFIG_PATH.to_string(),
                bundle.workdir.clone(),
            ],
            GuestMode::CapabilityProbe => vec![
                GUEST_SANDBOX_BINARY.to_string(),
                "capability-probe-launch".to_string(),
                uid,
                gid,
            ],
        };
        let mut environment = vec![
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            format!("HOME={}", bundle.workdir),
            format!("OPENSHELL_LOG_LEVEL={}", bundle.log_level),
            format!("OPENSHELL_SANDBOX_ID={}", bundle.sandbox_id),
        ];
        for (key, value) in &bundle.runtime_env {
            if !key.is_empty() && !key.contains('=') {
                environment.push(format!("{key}={value}"));
            }
        }
        let to_cstrings = |values: &[String]| -> InitResult<Vec<CString>> {
            values
                .iter()
                .map(|value| {
                    CString::new(value.as_str()).map_err(|_| "argument contains NUL".to_string())
                })
                .collect()
        };
        let arguments = to_cstrings(&arguments)?;
        let environment = to_cstrings(&environment)?;
        if bundle.mode == GuestMode::CapabilityProbe {
            if let Some(child) = unsafe_fork()? {
                let status = nix::sys::wait::waitpid(child, None)
                    .map_err(|error| format!("wait for capability probe: {error}"))?;
                log(&format!("capability probe finished: {status:?}"));
                return Ok(());
            }
            let error = nix::unistd::execve(&arguments[0], &arguments, &environment).unwrap_err();
            log(&format!("exec capability probe: {error}"));
            std::process::exit(127);
        }
        supervise_sandbox(&arguments, &environment)
    }

    static SHUTDOWN_REQUESTED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    static SANDBOX_EXITED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    fn flush_filesystems() {
        use std::os::fd::AsRawFd as _;
        if let Ok(root) = fs::File::open("/") {
            let _ = nix::unistd::syncfs(root.as_raw_fd());
        }
        nix::unistd::sync();
    }

    fn supervise_sandbox(arguments: &[CString], environment: &[CString]) -> InitResult<()> {
        let Some(child) = unsafe_fork()? else {
            let error = nix::unistd::execve(&arguments[0], arguments, environment).unwrap_err();
            log(&format!("exec openshell-sandbox: {error}"));
            std::process::exit(127);
        };
        let listener = control_listener()?;
        std::thread::spawn(move || serve_control(listener, child));
        loop {
            match nix::sys::wait::waitpid(None::<nix::unistd::Pid>, None) {
                Ok(status) => {
                    if status.pid() == Some(child) {
                        SANDBOX_EXITED.store(true, std::sync::atomic::Ordering::SeqCst);
                        if !SHUTDOWN_REQUESTED.load(std::sync::atomic::Ordering::SeqCst) {
                            log(&format!("openshell-sandbox exited: {status:?}"));
                            flush_filesystems();
                            return Ok(());
                        }
                    }
                }
                Err(nix::errno::Errno::ECHILD) => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(_) => {}
            }
        }
    }

    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    fn control_listener() -> InitResult<std::os::fd::OwnedFd> {
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        // SAFETY: socket returns a new descriptor or -1.
        let raw =
            unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(format!(
                "open control vsock: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: raw is a fresh descriptor owned exactly once.
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
        // SAFETY: zeroed sockaddr_vm is valid; fields are set below.
        let mut address: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        address.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        address.svm_port = GUEST_CONTROL_VSOCK_PORT;
        address.svm_cid = libc::VMADDR_CID_ANY;
        // SAFETY: address is a valid sockaddr_vm for its size.
        let bound = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                std::ptr::from_ref(&address).cast(),
                size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        // SAFETY: listen on a bound socket.
        if bound < 0 || unsafe { libc::listen(fd.as_raw_fd(), 4) } < 0 {
            return Err(format!(
                "listen on control vsock: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(fd)
    }

    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    fn serve_control(listener: std::os::fd::OwnedFd, child: nix::unistd::Pid) {
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        loop {
            // SAFETY: zeroed sockaddr_vm is valid output storage.
            let mut peer: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
            let mut length = size_of::<libc::sockaddr_vm>() as libc::socklen_t;
            // SAFETY: peer and length describe valid output storage.
            let raw = unsafe {
                libc::accept4(
                    listener.as_raw_fd(),
                    std::ptr::from_mut(&mut peer).cast(),
                    &raw mut length,
                    libc::SOCK_CLOEXEC,
                )
            };
            if raw < 0 {
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
            // SAFETY: raw is a fresh descriptor owned exactly once.
            let mut connection = unsafe { fs::File::from_raw_fd(raw) };
            if peer.svm_cid != libc::VMADDR_CID_HOST {
                continue;
            }
            let mut request = [0_u8; 16];
            let read = connection.read(&mut request).unwrap_or(0);
            if &request[..read] != CONTROL_SHUTDOWN_REQUEST {
                continue;
            }
            log("host requested shutdown; stopping the sandbox and flushing filesystems");
            SHUTDOWN_REQUESTED.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = nix::sys::signal::kill(child, nix::sys::signal::Signal::SIGTERM);
            let deadline = std::time::Instant::now()
                + std::time::Duration::from_secs(GUEST_STOP_GRACE_SECONDS);
            while !SANDBOX_EXITED.load(std::sync::atomic::Ordering::SeqCst)
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(-1),
                nix::sys::signal::Signal::SIGKILL,
            );
            flush_filesystems();
            let _ = connection.write_all(CONTROL_FLUSHED_REPLY);
            drop(connection);
            power_off();
        }
    }

    #[allow(unsafe_code)]
    fn unsafe_fork() -> InitResult<Option<nix::unistd::Pid>> {
        // SAFETY: init has not started any thread yet; the child only execs.
        match unsafe { nix::unistd::fork() } {
            Ok(nix::unistd::ForkResult::Parent { child }) => Ok(Some(child)),
            Ok(nix::unistd::ForkResult::Child) => Ok(None),
            Err(error) => Err(format!("fork: {error}")),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::path::PathBuf;

    use crate::linux::BootArguments;

    #[test]
    fn boot_arguments_accept_only_virtio_block_devices() {
        let arguments = BootArguments::parse(
            "console=ttyS0 openshell.config=/dev/vde openshell.image=/etc/passwd openshell.data=/dev/vd../x",
        );
        assert_eq!(arguments.config_drive, PathBuf::from("/dev/vde"));
        assert_eq!(arguments.image_disk, PathBuf::from("/dev/vdb"));
        assert_eq!(arguments.data_disk, PathBuf::from("/dev/vdc"));
    }
}
