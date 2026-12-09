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
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};

/// Bump whenever ext4 assembly semantics change to invalidate local setup caches.
pub const ASSEMBLER_VERSION: &str = "tmachine-assemble-v2";

/// Default virtual size of materialized sparse ext4 root disks.
pub const DEFAULT_DISK_SIZE: &str = "32G";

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

/// Parse a tar numeric size field (octal ASCII or GNU base-256).
fn parse_tar_size(field: &[u8]) -> Result<u64> {
    if field.first().is_some_and(|&b| b & 0x80 != 0) {
        let mut val = u64::from(field[0] & 0x7f);
        for &b in &field[1..] {
            val = (val << 8) | u64::from(b);
        }
        return Ok(val);
    }
    let trimmed = std::str::from_utf8(field)
        .context("tar size field is not UTF-8")?
        .trim_matches(|c: char| c == '\0' || c == ' ');
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8).with_context(|| format!("invalid octal tar size: {trimmed:?}"))
}

fn cstr_lossy(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

/// Parse length-prefixed PAX extended header records (`<len> <key>=<value>\n`).
/// Unlike `tar::PaxExtensions`, this handles binary xattr values containing `\n`.
fn parse_pax_records(
    buf: &[u8],
    path: &mut Option<String>,
    size: &mut Option<u64>,
    xattrs: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    let mut pos = 0;
    while pos < buf.len() {
        let Some(sp_rel) = buf[pos..].iter().position(|&b| b == b' ') else {
            bail!("malformed PAX record: missing length delimiter");
        };
        let len: usize = std::str::from_utf8(&buf[pos..pos + sp_rel])
            .context("non-UTF-8 PAX record length")?
            .parse()
            .context("invalid PAX record length")?;
        ensure!(
            len > sp_rel + 2 && pos + len <= buf.len() && buf[pos + len - 1] == b'\n',
            "malformed PAX record length {len}"
        );
        let kv = &buf[pos + sp_rel + 1..pos + len - 1];
        let Some(eq) = kv.iter().position(|&b| b == b'=') else {
            bail!("malformed PAX record: missing '='");
        };
        let key = &kv[..eq];
        let val = &kv[eq + 1..];
        if key == b"path" {
            *path = Some(String::from_utf8_lossy(val).into_owned());
        } else if key == b"size" {
            let s = std::str::from_utf8(val).context("non-UTF-8 PAX size")?;
            *size = Some(s.parse().context("invalid PAX size")?);
        } else if let Some(attr_bytes) = key.strip_prefix(b"SCHILY.xattr.")
            && let Ok(attr) = std::str::from_utf8(attr_bytes)
            && attr != "security.capability"
        {
            xattrs.insert(attr.to_string(), val.to_vec());
        }
        pos += len;
    }
    Ok(())
}

/// Read exactly `n` bytes from `reader`, copying every byte into `writer`.
fn read_exact_tee<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    buf: &mut [u8],
) -> io::Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated tar block",
            ));
        }
        writer.write_all(&buf[filled..filled + n])?;
        filled += n;
    }
    Ok(true)
}

/// Skip `n` bytes from `reader`, copying every byte into `writer`.
fn skip_tee<R: Read, W: Write>(reader: &mut R, writer: &mut W, mut n: u64) -> io::Result<()> {
    let mut scratch = [0u8; 64 * 1024];
    while n > 0 {
        let want = usize::try_from(n)
            .unwrap_or(scratch.len())
            .min(scratch.len());
        let got = reader.read(&mut scratch[..want])?;
        if got == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated tar payload",
            ));
        }
        writer.write_all(&scratch[..got])?;
        n -= got as u64;
    }
    Ok(())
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
    bsdtar_cmd.args(["--format=pax", "-cf", "-"]);
    for layer in layers {
        let mut arg = OsString::from("@");
        arg.push(layer.as_os_str());
        bsdtar_cmd.arg(arg);
    }
    let mut bsdtar = bsdtar_cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn bsdtar to concatenate layers")?;

    let mut mkfs = Command::new("mkfs.ext4")
        .args(["-q", "-F", "-I", "256", "-L", label, "-d", "-"])
        .arg(output)
        .arg(size)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn mkfs.ext4")?;

    let mut bsdtar_stdout = bsdtar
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
        let mut writer = BufWriter::with_capacity(512 * 1024, mkfs_stdin);
        let mut hdr = [0u8; 512];
        let mut pax_path: Option<String> = None;
        let mut pax_size: Option<u64> = None;
        let mut pax_xattrs: BTreeMap<String, Vec<u8>> = BTreeMap::new();

        while read_exact_tee(&mut bsdtar_stdout, &mut writer, &mut hdr)? {
            if hdr.iter().all(|&b| b == 0) {
                break;
            }
            let typeflag = hdr[156];
            let hdr_size = parse_tar_size(&hdr[124..136])?;
            let entry_size = pax_size.unwrap_or(hdr_size);
            let padded = (entry_size + 511) & !511;

            match typeflag {
                b'x' => {
                    let mut buf =
                        vec![0u8; usize::try_from(padded).context("PAX header too large")?];
                    read_exact_tee(&mut bsdtar_stdout, &mut writer, &mut buf)?;
                    parse_pax_records(
                        &buf[..usize::try_from(entry_size).unwrap()],
                        &mut pax_path,
                        &mut pax_size,
                        &mut pax_xattrs,
                    )?;
                }
                b'L' => {
                    let mut buf = vec![0u8; usize::try_from(padded).context("longname too large")?];
                    read_exact_tee(&mut bsdtar_stdout, &mut writer, &mut buf)?;
                    let raw = &buf[..usize::try_from(entry_size).unwrap()];
                    pax_path = Some(cstr_lossy(raw));
                }
                b'g' | b'K' => {
                    skip_tee(&mut bsdtar_stdout, &mut writer, padded)?;
                }
                _ => {
                    let raw_path = match pax_path.take() {
                        Some(p) => p,
                        None => {
                            let prefix = cstr_lossy(&hdr[345..500]);
                            let name = cstr_lossy(&hdr[0..100]);
                            if prefix.is_empty() {
                                name
                            } else {
                                format!("{prefix}/{name}")
                            }
                        }
                    };
                    let path = norm_path(&raw_path);
                    let entry_x = std::mem::take(&mut pax_xattrs);
                    pax_size = None;

                    if typeflag == b'5' {
                        if !entry_x.is_empty() {
                            collected_xattrs.entry(path).or_default().extend(entry_x);
                        }
                    } else if !entry_x.is_empty() {
                        collected_xattrs.insert(path, entry_x);
                    } else {
                        collected_xattrs.remove(&path);
                    }

                    skip_tee(&mut bsdtar_stdout, &mut writer, padded)?;
                    summary.entries += 1;
                }
            }
        }

        // Forward trailing EOF padding to mkfs.ext4 (tolerating EPIPE once mkfs.ext4
        // finishes after the zero blocks) while draining bsdtar cleanly without SIGPIPE.
        let mut pad = [0u8; 64 * 1024];
        let mut mkfs_open = true;
        loop {
            let n = bsdtar_stdout.read(&mut pad)?;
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

    let mkfs_out = mkfs.wait_with_output().context("wait for mkfs.ext4")?;
    let bsdtar_out = bsdtar.wait_with_output().context("wait for bsdtar")?;

    if !mkfs_out.status.success() {
        bail!(
            "mkfs.ext4 failed ({}): {}",
            mkfs_out.status,
            String::from_utf8_lossy(&mkfs_out.stderr).trim()
        );
    }
    stream_result?;
    if !bsdtar_out.status.success() {
        bail!(
            "bsdtar failed ({}): {}",
            bsdtar_out.status,
            String::from_utf8_lossy(&bsdtar_out.stderr).trim()
        );
    }

    let total_xattrs: usize = collected_xattrs.values().map(BTreeMap::len).sum();
    if total_xattrs > 0 {
        let mut dbg = Command::new("debugfs")
            .args(["-w", "-f", "/dev/stdin"])
            .arg(output)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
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

        let dbg_out = dbg.wait_with_output().context("wait for debugfs")?;
        write_result?;
        if !dbg_out.status.success() {
            bail!(
                "debugfs failed ({}): {}",
                dbg_out.status,
                String::from_utf8_lossy(&dbg_out.stderr).trim()
            );
        }
        summary.xattrs_applied = total_xattrs;
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use tar::EntryType;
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
    fn parse_pax_handles_binary_xattrs_containing_newlines() {
        let bin_val = b"\x02\x00\x00\x00\x08\x00\x05\x00\n\x00\x00\x00";
        let mut rec1 = b" SCHILY.xattr.system.posix_acl_access=".to_vec();
        rec1.extend_from_slice(bin_val);
        rec1.push(b'\n');
        let len1 = rec1.len() + 2; // 2-digit length
        let mut buf = format!("{len1}").into_bytes();
        buf.extend_from_slice(&rec1);

        let rec2 = b" SCHILY.xattr.security.selinux=system_u:object_r:var_log_t:s0\0\n";
        let len2 = rec2.len() + 2;
        buf.extend_from_slice(format!("{len2}").as_bytes());
        buf.extend_from_slice(rec2);

        let mut path = None;
        let mut size = None;
        let mut xattrs = BTreeMap::new();
        parse_pax_records(&buf, &mut path, &mut size, &mut xattrs).unwrap();
        assert_eq!(xattrs["system.posix_acl_access"], bin_val);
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
