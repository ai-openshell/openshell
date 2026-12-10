// SPDX-License-Identifier: Apache-2.0

//! Stream ordered Nix-built `.tar.zst` layers into a local sparse `ext4` rootfs.
//!
//! 1. Concatenate the layers with `bsdtar --format=pax -cf - @layer0 @layer1 ...`
//!    and pipe the stream directly into `mkfs.ext4 -I 256 -d -` (which applies
//!    last-wins overlays and `security.capability` natively).
//! 2. Tee the same tar stream to collect non-capability `SCHILY.xattr.*`
//!    attributes (e.g. `security.selinux`) and apply them in one batched
//!    `debugfs -w` pass.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use tar::{Archive, EntryType};

/// bsdtar and mkfs.ext4 (both libarchive) convert names through the locale
/// and fail on non-ASCII ones, such as CA certificate links, in the C locale
/// Nix builds run in.
const UTF8_LOCALE: &str = "C.UTF-8";

/// Default virtual size of the sparse ext4 setup disks.
pub const DEFAULT_DISK_SIZE: &str = "16G";

#[derive(Debug, Default)]
pub struct AssembleSummary {
    pub entries: usize,
    pub xattrs_applied: usize,
}

/// Normalize a tar entry path to a relative path without leading `./` or `/`
/// and without a trailing `/`. The root directory `.` / `./` / `/` becomes `""`.
fn norm_path(raw: &str) -> String {
    let mut p = raw.trim_start_matches('/');
    while let Some(rest) = p.strip_prefix("./") {
        p = rest;
    }
    p = p.trim_end_matches('/');
    if p == "." {
        String::new()
    } else {
        p.to_string()
    }
}

/// Format an ext4 path for a `debugfs` command line (double-quoted when needed).
fn debugfs_quote_path(abs_path: &str) -> String {
    if !abs_path.is_empty()
        && !abs_path.bytes().any(|b| {
            b <= 0x20 || b >= 0x7f || matches!(b, b'"' | b'\\' | b'\'' | b';' | b'#' | b'$')
        })
    {
        return abs_path.to_string();
    }
    let mut out = String::with_capacity(abs_path.len() + 2);
    out.push('"');
    for ch in abs_path.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Escape an xattr byte value for `debugfs`'s `ea_set` (`\xHH` hex escapes).
fn debugfs_escape_bytes(val: &[u8]) -> String {
    let mut out = String::with_capacity(val.len() * 2);
    for &b in val {
        if (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\' {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out
}

/// Copies every byte read from `inner` into `sink`, so the `tar` crate can walk
/// the stream that `mkfs.ext4` consumes.
struct Tee<R, W> {
    inner: R,
    sink: W,
}

impl<R: Read, W: Write> Read for Tee<R, W> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.sink.write_all(&buf[..n])?;
        Ok(n)
    }
}

/// Non-capability `SCHILY.xattr.*` records of an entry. `mkfs.ext4` applies
/// `security.capability` itself. Records the `tar` crate can't parse (binary
/// values containing `\n`, such as POSIX ACLs or `security.sehash`) are
/// skipped; SELinux labels never contain newlines.
fn entry_xattrs<R: Read>(entry: &mut tar::Entry<'_, R>) -> io::Result<BTreeMap<String, Vec<u8>>> {
    let mut xattrs = BTreeMap::new();
    if let Some(exts) = entry.pax_extensions()? {
        for ext in exts.flatten() {
            if let Ok(key) = ext.key()
                && let Some(attr) = key.strip_prefix("SCHILY.xattr.")
                && attr != "security.capability"
            {
                xattrs.insert(attr.to_string(), ext.value_bytes().to_vec());
            }
        }
    }
    Ok(xattrs)
}

/// A temporary file for a child's stderr. A pipe that is only read after the
/// child exits blocks the child once it fills (about 64 KiB of warnings).
fn stderr_file() -> Result<(Stdio, File)> {
    let file = tempfile::tempfile().context("create a temporary file for stderr")?;
    Ok((Stdio::from(file.try_clone()?), file))
}

fn read_stderr(mut file: File) -> String {
    let mut text = String::new();
    let _ = file.rewind();
    let _ = file.read_to_string(&mut text);
    text.trim().to_string()
}

/// Assemble an ordered stack of `.tar` / `.tar.zst` layer archives into a sparse
/// ext4 image at `output`.
///
/// Requires `bsdtar`, `mkfs.ext4`, and `debugfs` on `PATH`.
pub fn assemble_ext4(
    layers: &[PathBuf],
    output: &Path,
    size: &str,
    label: &str,
) -> Result<AssembleSummary> {
    ensure!(!layers.is_empty(), "at least one layer archive is required");

    let mut bsdtar_cmd = Command::new("bsdtar");
    bsdtar_cmd.env("LC_ALL", UTF8_LOCALE);
    bsdtar_cmd.args(["--format=pax", "-cf", "-"]);
    for layer in layers {
        let mut arg = OsString::from("@");
        arg.push(layer.as_os_str());
        bsdtar_cmd.arg(arg);
    }
    let (bsdtar_stderr, bsdtar_log) = stderr_file()?;
    let mut bsdtar = bsdtar_cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(bsdtar_stderr)
        .spawn()
        .context("spawn bsdtar to concatenate layers")?;

    let (mkfs_stderr, mkfs_log) = stderr_file()?;
    let mut mkfs = Command::new("mkfs.ext4")
        .env("LC_ALL", UTF8_LOCALE)
        .args(["-q", "-F", "-I", "256", "-L", label, "-d", "-"])
        .arg(output)
        .arg(size)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(mkfs_stderr)
        .spawn()
        .context("spawn mkfs.ext4")?;

    let bsdtar_stdout = bsdtar
        .stdout
        .take()
        .context("bsdtar stdout pipe was not created")?;
    let mkfs_stdin = mkfs
        .stdin
        .take()
        .context("mkfs.ext4 stdin pipe was not created")?;

    let mut summary = AssembleSummary::default();
    let mut collected_xattrs: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();

    let stream_result: Result<()> = (|| {
        let mut archive = Archive::new(Tee {
            inner: bsdtar_stdout,
            sink: BufWriter::with_capacity(512 * 1024, mkfs_stdin),
        });
        for entry in archive.entries().context("read layer stream")? {
            let mut entry = entry.context("read layer stream entry")?;
            let path = norm_path(&String::from_utf8_lossy(&entry.path_bytes()));
            let is_dir = entry.header().entry_type() == EntryType::Directory;
            let xattrs = entry_xattrs(&mut entry)?;
            // Later entries win: directories merge xattrs like mkfs.ext4 does,
            // anything else replaces the earlier inode's xattrs.
            if is_dir {
                if !xattrs.is_empty() {
                    collected_xattrs.entry(path).or_default().extend(xattrs);
                }
            } else if xattrs.is_empty() {
                collected_xattrs.remove(&path);
            } else {
                collected_xattrs.insert(path, xattrs);
            }
            summary.entries += 1;
        }

        // Forward the trailing EOF padding to mkfs.ext4 (tolerating EPIPE once
        // it has seen the end-of-archive blocks) and drain bsdtar without SIGPIPE.
        let Tee {
            inner: mut rest,
            sink: mut writer,
        } = archive.into_inner();
        let mut pad = [0u8; 64 * 1024];
        let mut mkfs_open = true;
        loop {
            let n = rest.read(&mut pad)?;
            if n == 0 {
                break;
            }
            if mkfs_open && let Err(e) = writer.write_all(&pad[..n]) {
                if e.kind() == io::ErrorKind::BrokenPipe {
                    mkfs_open = false;
                } else {
                    return Err(e.into());
                }
            }
        }
        if mkfs_open
            && let Err(e) = writer.flush()
            && e.kind() != io::ErrorKind::BrokenPipe
        {
            return Err(e.into());
        }
        Ok(())
    })();

    let mkfs_status = mkfs.wait().context("wait for mkfs.ext4")?;
    let bsdtar_status = bsdtar.wait().context("wait for bsdtar")?;

    if !mkfs_status.success() {
        bail!(
            "mkfs.ext4 failed ({mkfs_status}): {}",
            read_stderr(mkfs_log)
        );
    }
    stream_result?;
    if !bsdtar_status.success() {
        bail!(
            "bsdtar failed ({bsdtar_status}): {}",
            read_stderr(bsdtar_log)
        );
    }

    let total_xattrs: usize = collected_xattrs.values().map(BTreeMap::len).sum();
    if total_xattrs > 0 {
        let (dbg_stderr, dbg_log) = stderr_file()?;
        let mut dbg = Command::new("debugfs")
            .args(["-w", "-f", "/dev/stdin"])
            .arg(output)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(dbg_stderr)
            .spawn()
            .context("spawn debugfs to apply xattrs")?;

        let dbg_stdin = dbg
            .stdin
            .take()
            .context("debugfs stdin pipe was not created")?;
        let write_result: Result<()> = (|| {
            let mut w = BufWriter::with_capacity(512 * 1024, dbg_stdin);
            for (path, xmap) in &collected_xattrs {
                let abs_path = if path.is_empty() {
                    "/".to_string()
                } else {
                    format!("/{path}")
                };
                let q_path = debugfs_quote_path(&abs_path);
                for (key, raw) in xmap {
                    let mut val = raw.clone();
                    if key == "security.selinux" && !val.ends_with(&[0]) {
                        val.push(0);
                    }
                    let esc = debugfs_escape_bytes(&val);
                    writeln!(w, "ea_set {q_path} {key} \"{esc}\"")?;
                }
            }
            w.flush()?;
            Ok(())
        })();

        let dbg_status = dbg.wait().context("wait for debugfs")?;
        write_result?;
        if !dbg_status.success() {
            bail!("debugfs failed ({dbg_status}): {}", read_stderr(dbg_log));
        }
        summary.xattrs_applied = total_xattrs;
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use tempfile::tempdir;

    #[test]
    fn norm_path_strips_prefixes_and_root() {
        assert_eq!(norm_path("./"), "");
        assert_eq!(norm_path("."), "");
        assert_eq!(norm_path("/"), "");
        assert_eq!(norm_path("./etc/hosts"), "etc/hosts");
        assert_eq!(norm_path("/usr/bin/"), "usr/bin");
        assert_eq!(norm_path("././var/lib/foo/"), "var/lib/foo");
    }

    #[test]
    fn debugfs_quoting_and_escaping() {
        assert_eq!(debugfs_quote_path("/etc/hosts"), "/etc/hosts");
        assert_eq!(
            debugfs_quote_path("/etc/my file\"x"),
            "\"/etc/my file\\\"x\""
        );
        assert_eq!(
            debugfs_escape_bytes(b"system_u:object_r:etc_t:s0\0"),
            "system_u:object_r:etc_t:s0\\x00"
        );
    }

    #[test]
    fn entry_xattrs_skips_binary_records_and_capabilities() {
        let mut b = tar::Builder::new(Vec::new());
        b.append_pax_extensions([
            (
                "SCHILY.xattr.system.posix_acl_access",
                b"\x02\x00\x00\x00\n\x00\x05\x00".as_slice(),
            ),
            (
                "SCHILY.xattr.security.selinux",
                b"system_u:object_r:var_log_t:s0\0".as_slice(),
            ),
            ("SCHILY.xattr.security.capability", b"\x01\x00".as_slice()),
        ])
        .unwrap();
        let mut hdr = tar::Header::new_ustar();
        hdr.set_entry_type(EntryType::Directory);
        hdr.set_size(0);
        b.append_data(&mut hdr, "var/log", io::empty()).unwrap();
        let data = b.into_inner().unwrap();

        let mut archive = Archive::new(data.as_slice());
        let mut entry = archive.entries().unwrap().next().unwrap().unwrap();
        let xattrs = entry_xattrs(&mut entry).unwrap();
        assert_eq!(
            xattrs.keys().collect::<Vec<_>>(),
            ["security.selinux"],
            "only the parseable non-capability xattr is kept"
        );
        assert_eq!(
            xattrs["security.selinux"],
            b"system_u:object_r:var_log_t:s0\0"
        );
    }

    #[test]
    fn assemble_ext4_overlays_layers_and_restores_xattrs() {
        let dir = tempdir().unwrap();
        let base_tar = dir.path().join("base.tar");
        let upper_tar = dir.path().join("upper.tar");
        let ext4 = dir.path().join("rootfs.ext4");

        // Build base tar with an /etc dir, a file carrying security.selinux, and a file to override.
        {
            let mut b = tar::Builder::new(File::create(&base_tar).unwrap());

            let mut dir_hdr = tar::Header::new_ustar();
            dir_hdr.set_entry_type(EntryType::Directory);
            dir_hdr.set_mode(0o755);
            dir_hdr.set_size(0);
            b.append_pax_extensions([(
                "SCHILY.xattr.security.selinux",
                b"system_u:object_r:etc_t:s0\0".as_slice(),
            )])
            .unwrap();
            b.append_data(&mut dir_hdr, "etc", io::empty()).unwrap();

            let mut keep_hdr = tar::Header::new_ustar();
            keep_hdr.set_entry_type(EntryType::Regular);
            keep_hdr.set_mode(0o644);
            keep_hdr.set_size(4);
            b.append_pax_extensions([(
                "SCHILY.xattr.security.selinux",
                b"system_u:object_r:net_conf_t:s0\0".as_slice(),
            )])
            .unwrap();
            b.append_data(&mut keep_hdr, "etc/hosts", &b"old\n"[..])
                .unwrap();

            let mut cap_hdr = tar::Header::new_ustar();
            cap_hdr.set_entry_type(EntryType::Regular);
            cap_hdr.set_mode(0o755);
            cap_hdr.set_size(3);
            let vfs_cap_v2: [u8; 20] = [
                0x01, 0x00, 0x00, 0x02, 0x00, 0x20, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ];
            b.append_pax_extensions([
                ("SCHILY.xattr.security.capability", vfs_cap_v2.as_slice()),
                (
                    "SCHILY.xattr.security.selinux",
                    b"system_u:object_r:ping_exec_t:s0\0".as_slice(),
                ),
            ])
            .unwrap();
            b.append_data(&mut cap_hdr, "etc/ping", &b"bin"[..])
                .unwrap();

            b.finish().unwrap();
        }

        // Upper layer replaces /etc/hosts and adds /etc/newdir/custom with uid/gid 1000 and an xattr.
        {
            let mut b = tar::Builder::new(File::create(&upper_tar).unwrap());

            let mut hosts_hdr = tar::Header::new_ustar();
            hosts_hdr.set_entry_type(EntryType::Regular);
            hosts_hdr.set_mode(0o644);
            hosts_hdr.set_size(4);
            b.append_data(&mut hosts_hdr, "etc/hosts", &b"new\n"[..])
                .unwrap();

            let mut sub_hdr = tar::Header::new_ustar();
            sub_hdr.set_entry_type(EntryType::Directory);
            sub_hdr.set_mode(0o750);
            sub_hdr.set_uid(1000);
            sub_hdr.set_gid(1000);
            sub_hdr.set_size(0);
            b.append_pax_extensions([(
                "SCHILY.xattr.security.selinux",
                b"system_u:object_r:container_file_t:s0\0".as_slice(),
            )])
            .unwrap();
            b.append_data(&mut sub_hdr, "etc/newdir", io::empty())
                .unwrap();

            let mut f_hdr = tar::Header::new_ustar();
            f_hdr.set_entry_type(EntryType::Regular);
            f_hdr.set_mode(0o600);
            f_hdr.set_uid(1000);
            f_hdr.set_gid(1000);
            f_hdr.set_size(2);
            b.append_data(&mut f_hdr, "etc/newdir/secret", &b"ok"[..])
                .unwrap();

            b.finish().unwrap();
        }

        let summary = assemble_ext4(&[base_tar, upper_tar], &ext4, "16M", "testroot").unwrap();
        assert!(summary.entries >= 6);
        assert_eq!(summary.xattrs_applied, 3);

        let inspect = |cmd: &str| -> String {
            let out = Command::new("debugfs")
                .args(["-R", cmd])
                .arg(&ext4)
                .output()
                .unwrap();
            assert!(out.status.success(), "debugfs {cmd} failed");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };

        assert_eq!(inspect("cat /etc/hosts"), "new\n");
        assert_eq!(inspect("cat /etc/newdir/secret"), "ok");
        assert!(inspect("stat /etc/newdir/secret").contains("User:  1000   Group:  1000"));
        assert!(inspect("ea_get /etc security.selinux").contains("etc_t"));
        assert!(inspect("ea_get /etc/ping security.selinux").contains("ping_exec_t"));
        assert!(inspect("ea_list /etc/ping").contains("security.capability"));
        assert!(inspect("ea_get /etc/newdir security.selinux").contains("container_file_t"));
        // Overwritten file without an upper xattr should not keep the stale base xattr.
        assert!(!inspect("ea_list /etc/hosts").contains("security.selinux"));
    }
}
