// SPDX-License-Identifier: Apache-2.0

//! Assemble a local sparse `ext4` rootfs image from ordered OCI-style layer
//! tarballs (`.tar` or `.tar.zst`) without host unpacking or root privileges.
//!
//! Assembly runs in three phases:
//! 1. Index upper layers (`layers[1..]`) in memory, resolving OCI whiteouts
//!    (`.wh.<name>`, `.wh..wh..opq`), usrmerge canonicalization, and overrides.
//! 2. Stream layer 0 (the large distro rootfs) once directly into
//!    `mkfs.ext4 -I 256 -d -`, filtering hidden/overridden paths, preserving
//!    hardlink target `(mode, uid, gid)`, and appending upper-layer entries.
//! 3. Batch-restore extended attributes (`security.selinux`,
//!    `security.capability`, etc.) with a single `debugfs -w` pass, labeling
//!    new upper-layer entries offline from the distro's SELinux `file_contexts`
//!    policy when present.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use tar::{Archive, Builder, EntryType, Header};

/// Bump when the assembly format or behavior changes in a way that invalidates
/// previously materialized local `rootfs.ext4` disks.
pub const ASSEMBLER_VERSION: &str = "tmachine-assemble-ext4-v1";

/// Virtual sparse size for assembled ext4 rootfs disks.
pub const DEFAULT_DISK_SIZE: &str = "16G";

const SELINUX_FC_PATH: &str = "etc/selinux/targeted/contexts/files/file_contexts";
const SELINUX_HOMEDIRS_PATH: &str = "etc/selinux/targeted/contexts/files/file_contexts.homedirs";
const SELINUX_SUBS_PATH: &str = "etc/selinux/targeted/contexts/files/file_contexts.subs_dist";
const SELINUX_LOCAL_PATH: &str = "etc/selinux/targeted/contexts/files/file_contexts.local";

#[derive(Debug, Default)]
pub struct AssembleSummary {
    pub base_entries: usize,
    pub upper_entries: usize,
    pub xattrs_applied: usize,
}

struct UpperEntry {
    entry_type: EntryType,
    mode: u32,
    uid: u64,
    gid: u64,
    mtime: u64,
    dev_major: u32,
    dev_minor: u32,
    linkname: Option<String>,
    data: Vec<u8>,
    xattrs: BTreeMap<String, Vec<u8>>,
}

struct LayerStream {
    reader: LayerReader,
}

enum LayerReader {
    File(BufReader<File>),
    Zstd {
        stdout: BufReader<ChildStdout>,
        child: Child,
        path: PathBuf,
    },
}

impl Read for LayerStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.reader {
            LayerReader::File(r) => r.read(buf),
            LayerReader::Zstd { stdout, .. } => stdout.read(buf),
        }
    }
}

impl LayerStream {
    fn open(path: &Path) -> Result<Self> {
        let is_zst = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".zst") || n.ends_with(".zstd"));
        if is_zst {
            let mut child = Command::new("zstd")
                .arg("-dc")
                .arg(path)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(|| format!("spawn zstd to read layer {}", path.display()))?;
            let stdout = child
                .stdout
                .take()
                .context("zstd stdout pipe was not created")?;
            Ok(Self {
                reader: LayerReader::Zstd {
                    stdout: BufReader::with_capacity(256 * 1024, stdout),
                    child,
                    path: path.to_path_buf(),
                },
            })
        } else {
            let file = File::open(path)
                .with_context(|| format!("open layer archive {}", path.display()))?;
            Ok(Self {
                reader: LayerReader::File(BufReader::with_capacity(256 * 1024, file)),
            })
        }
    }

    fn finish(self) -> Result<()> {
        match self.reader {
            LayerReader::File(_) => Ok(()),
            LayerReader::Zstd {
                stdout,
                child,
                path,
            } => {
                drop(stdout);
                let output = child
                    .wait_with_output()
                    .with_context(|| format!("wait for zstd reading {}", path.display()))?;
                if !output.status.success() {
                    bail!(
                        "zstd failed reading {} ({}): {}",
                        path.display(),
                        output.status,
                        String::from_utf8_lossy(&output.stderr).trim()
                    );
                }
                Ok(())
            }
        }
    }
}

/// Normalize a tar member path to `""` (root) or `"a/b/c"` without leading or
/// trailing slashes.
pub(crate) fn norm_path(raw: &str) -> String {
    let mut p = raw.trim();
    while let Some(rest) = p.strip_prefix("./") {
        p = rest;
    }
    p = p.trim_start_matches('/').trim_end_matches('/');
    if p == "." {
        String::new()
    } else {
        p.to_string()
    }
}

fn usrmerge_prefix(head: &str) -> Option<&'static str> {
    match head {
        "bin" => Some("usr/bin"),
        "sbin" => Some("usr/sbin"),
        "lib" => Some("usr/lib"),
        "lib64" => Some("usr/lib64"),
        _ => None,
    }
}

/// Canonicalize `bin/`, `sbin/`, `lib/`, and `lib64/` paths in upper layers to
/// `usr/...` so `.deb`/`.rpm` payloads never clobber the base distro's top-level
/// usrmerge symlinks. Returns `None` for bare top-level directory entries that
/// must be skipped.
pub(crate) fn canonicalize_upper_path(path: &str, entry_type: EntryType) -> Option<String> {
    match path.split_once('/') {
        None => {
            if usrmerge_prefix(path).is_some() && entry_type == EntryType::Directory {
                None
            } else {
                Some(path.to_string())
            }
        }
        Some((head, rest)) => {
            if let Some(mapped) = usrmerge_prefix(head) {
                Some(format!("{mapped}/{rest}"))
            } else {
                Some(path.to_string())
            }
        }
    }
}

fn canonicalize_link_target(raw: &str) -> String {
    let norm = norm_path(raw);
    match norm.split_once('/') {
        Some((head, rest)) => {
            if let Some(mapped) = usrmerge_prefix(head) {
                format!("{mapped}/{rest}")
            } else {
                norm
            }
        }
        None => norm,
    }
}

fn extract_xattrs<R: Read>(entry: &mut tar::Entry<'_, R>) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut xattrs = BTreeMap::new();
    if let Some(exts) = entry.pax_extensions()? {
        for ext in exts {
            // `tar` 0.4 splits PAX extended headers on `b'\n'` instead of
            // stepping by the record length prefix, so binary xattrs that
            // contain byte `0x0a` (e.g. `system.posix_acl_*` referencing gid 10
            // `wheel` on Fedora's `/var/log/journal`) produce `Err` fragments
            // while sibling records such as `security.selinux` and
            // `security.capability` still parse cleanly.
            let Ok(ext) = ext else {
                continue;
            };
            let key_bytes = ext.key_bytes();
            if let Some(suffix) = key_bytes.strip_prefix(b"SCHILY.xattr.") {
                let key = String::from_utf8_lossy(suffix).into_owned();
                if key == "security.sehash" {
                    continue;
                }
                xattrs.insert(key, ext.value_bytes().to_vec());
            }
        }
    }
    Ok(xattrs)
}

fn selinux_ftype(entry_type: EntryType) -> &'static str {
    match entry_type {
        EntryType::Directory => "-d",
        EntryType::Symlink => "-l",
        EntryType::Regular => "--",
        EntryType::Char => "-c",
        EntryType::Block => "-b",
        EntryType::Fifo => "-p",
        _ => "--",
    }
}

/// Pure-Rust offline SELinux `file_contexts` matcher.
pub(crate) struct SelinuxLabeler {
    subs: Vec<(String, String)>,
    /// Stored in reverse precedence order so the first match wins (matching
    /// libselinux's last-match-wins across `file_contexts`, `homedirs`, `local`).
    rules: Vec<(Regex, Option<String>, String)>,
}

impl SelinuxLabeler {
    pub(crate) fn new(fc: &str, homedirs: &str, subs_dist: &str, local: &str) -> Self {
        let mut subs = Vec::new();
        for line in subs_dist.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            if let (Some(src), Some(dst), None) = (parts.next(), parts.next(), parts.next()) {
                subs.push((
                    src.trim_end_matches('/').to_string(),
                    dst.trim_end_matches('/').to_string(),
                ));
            }
        }

        let mut rules = Vec::new();
        for text in [fc, homedirs, local] {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let parts: Vec<&str> = line.split_whitespace().collect();
                let (pat, ftype, ctx) = match parts.as_slice() {
                    [pat, ctx] => (*pat, None, *ctx),
                    [pat, ftype, ctx] => (*pat, Some((*ftype).to_string()), *ctx),
                    _ => continue,
                };
                if let Ok(re) = Regex::new(&format!("^(?:{pat})$")) {
                    rules.push((re, ftype, ctx.to_string()));
                }
            }
        }
        rules.reverse();

        Self { subs, rules }
    }

    fn apply_subs(&self, abs_path: &str) -> String {
        for (src, dst) in &self.subs {
            if abs_path == src {
                return if dst.is_empty() {
                    "/".to_string()
                } else {
                    dst.clone()
                };
            }
            if let Some(rest) = abs_path.strip_prefix(src.as_str())
                && rest.starts_with('/')
            {
                return format!("{dst}{rest}");
            }
        }
        abs_path.to_string()
    }

    pub(crate) fn lookup(&self, rel_path: &str, ftype: &str) -> Option<Vec<u8>> {
        let raw_abs = if rel_path.is_empty() {
            "/".to_string()
        } else {
            format!("/{rel_path}")
        };
        let abs_path = self.apply_subs(&raw_abs);
        for (re, rule_ftype, ctx) in &self.rules {
            if let Some(expected) = rule_ftype
                && expected != ftype
            {
                continue;
            }
            if re.is_match(&abs_path) {
                if ctx == "<<none>>" {
                    return None;
                }
                let mut bytes = ctx.as_bytes().to_vec();
                bytes.push(0);
                return Some(bytes);
            }
        }
        None
    }
}

fn is_hidden_by_upper(
    path: &str,
    deleted_exact: &HashSet<String>,
    opaque_dirs: &HashSet<String>,
    replaced_with_nondir: &HashSet<String>,
) -> bool {
    if deleted_exact.contains(path) {
        return true;
    }
    let mut idx = 0;
    while let Some(pos) = path[idx..].find('/') {
        let anc = &path[..idx + pos];
        if deleted_exact.contains(anc)
            || opaque_dirs.contains(anc)
            || replaced_with_nondir.contains(anc)
        {
            return true;
        }
        idx += pos + 1;
    }
    if opaque_dirs.contains("") {
        return true;
    }
    false
}

fn remove_subtree(map: &mut BTreeMap<String, UpperEntry>, prefix_dir: &str) {
    if prefix_dir.is_empty() {
        map.clear();
        return;
    }
    let prefix = format!("{prefix_dir}/");
    map.retain(|k, _| !k.starts_with(&prefix));
}

fn remove_path_and_subtree(map: &mut BTreeMap<String, UpperEntry>, target: &str) {
    let prefix = format!("{target}/");
    map.retain(|k, _| k != target && !k.starts_with(&prefix));
}

#[derive(Clone, Copy)]
struct HeaderSpec {
    entry_type: EntryType,
    mode: u32,
    uid: u64,
    gid: u64,
    mtime: u64,
    size: u64,
    dev_major: u32,
    dev_minor: u32,
}

impl HeaderSpec {
    fn simple(entry_type: EntryType, mode: u32, uid: u64, gid: u64, mtime: u64) -> Self {
        Self {
            entry_type,
            mode,
            uid,
            gid,
            mtime,
            size: 0,
            dev_major: 0,
            dev_minor: 0,
        }
    }

    fn to_header(self) -> Result<Header> {
        let mut header = Header::new_gnu();
        header.set_entry_type(self.entry_type);
        header.set_mode(self.mode & 0o7777);
        header.set_uid(self.uid);
        header.set_gid(self.gid);
        header.set_mtime(self.mtime);
        header.set_size(if self.entry_type == EntryType::Regular {
            self.size
        } else {
            0
        });
        if matches!(self.entry_type, EntryType::Char | EntryType::Block) {
            header.set_device_major(self.dev_major)?;
            header.set_device_minor(self.dev_minor)?;
        }
        Ok(header)
    }
}

fn emit_upper_dir<W: Write>(
    builder: &mut Builder<W>,
    path: &str,
    entry: &UpperEntry,
) -> Result<()> {
    let mut header = HeaderSpec::simple(
        EntryType::Directory,
        entry.mode,
        entry.uid,
        entry.gid,
        entry.mtime,
    )
    .to_header()?;
    builder
        .append_data(&mut header, path, io::empty())
        .with_context(|| format!("write directory {path:?} to tar stream"))
}

fn ensure_parent_dirs<W: Write>(
    builder: &mut Builder<W>,
    path: &str,
    emitted_dirs: &mut HashSet<String>,
    emitted_upper: &mut HashSet<String>,
    upper_entries: &BTreeMap<String, UpperEntry>,
    collected_xattrs: &mut BTreeMap<String, BTreeMap<String, Vec<u8>>>,
) -> Result<()> {
    let mut idx = 0;
    while let Some(pos) = path[idx..].find('/') {
        let dir = &path[..idx + pos];
        if !emitted_dirs.contains(dir) {
            if let Some(upper) = upper_entries.get(dir)
                && upper.entry_type == EntryType::Directory
            {
                emit_upper_dir(builder, dir, upper)?;
                emitted_dirs.insert(dir.to_string());
                emitted_upper.insert(dir.to_string());
                if !upper.xattrs.is_empty() {
                    collected_xattrs.insert(dir.to_string(), upper.xattrs.clone());
                }
            } else {
                let mut header =
                    HeaderSpec::simple(EntryType::Directory, 0o755, 0, 0, 0).to_header()?;
                builder
                    .append_data(&mut header, dir, io::empty())
                    .with_context(|| format!("write synthetic directory {dir:?} to tar stream"))?;
                emitted_dirs.insert(dir.to_string());
            }
        }
        idx += pos + 1;
    }
    Ok(())
}

pub(crate) fn debugfs_escape_bytes(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw {
        if (0x20..=0x7E).contains(&b) && b != b'"' && b != b'\\' {
            out.push(b as char);
        } else {
            out.push_str(&format!("\\{b:03o}"));
        }
    }
    out
}

pub(crate) fn debugfs_quote_path(abs_path: &str) -> String {
    let esc = abs_path.replace('"', "\\\"");
    format!("\"{esc}\"")
}

fn selinux_policy_key(path: &str) -> Option<&'static str> {
    match path {
        SELINUX_FC_PATH => Some("fc"),
        SELINUX_HOMEDIRS_PATH => Some("homedirs"),
        SELINUX_SUBS_PATH => Some("subs"),
        SELINUX_LOCAL_PATH => Some("local"),
        _ => None,
    }
}

/// Assemble `output` as a sparse ext4 filesystem image from `layers` (ordered
/// bottom to top).
pub fn assemble_ext4(
    layers: &[PathBuf],
    output: &Path,
    size: &str,
    label: &str,
) -> Result<AssembleSummary> {
    ensure!(!layers.is_empty(), "assemble_ext4 needs at least one layer");

    // --- Phase 1: Index upper layers (1..N) in memory ---
    let mut upper_entries: BTreeMap<String, UpperEntry> = BTreeMap::new();
    let mut deleted_from_base: HashSet<String> = HashSet::new();
    let mut opaque_dirs_from_base: HashSet<String> = HashSet::new();
    let mut replaced_with_nondir: HashSet<String> = HashSet::new();

    for layer_path in &layers[1..] {
        let stream = LayerStream::open(layer_path)?;
        let mut archive = Archive::new(stream);
        for entry in archive
            .entries()
            .with_context(|| format!("read entries from layer {}", layer_path.display()))?
        {
            let mut entry =
                entry.with_context(|| format!("read tar entry in {}", layer_path.display()))?;
            let raw_path = entry
                .path()
                .with_context(|| format!("read member path in {}", layer_path.display()))?
                .to_string_lossy()
                .into_owned();
            let norm = norm_path(&raw_path);
            if norm.is_empty() {
                continue;
            }
            let entry_type = entry.header().entry_type();
            let Some(path) = canonicalize_upper_path(&norm, entry_type) else {
                continue;
            };

            let (parent, base) = match path.rsplit_once('/') {
                Some((p, b)) => (p, b),
                None => ("", path.as_str()),
            };

            if base == ".wh..wh..opq" {
                opaque_dirs_from_base.insert(parent.to_string());
                remove_subtree(&mut upper_entries, parent);
                continue;
            }
            if let Some(removed) = base.strip_prefix(".wh.") {
                let target = if parent.is_empty() {
                    removed.to_string()
                } else {
                    format!("{parent}/{removed}")
                };
                deleted_from_base.insert(target.clone());
                remove_path_and_subtree(&mut upper_entries, &target);
                continue;
            }

            let mode = entry.header().mode().unwrap_or(0o644);
            let uid = entry.header().uid().unwrap_or(0);
            let gid = entry.header().gid().unwrap_or(0);
            let mtime = entry.header().mtime().unwrap_or(0);
            let dev_major = entry.header().device_major().ok().flatten().unwrap_or(0);
            let dev_minor = entry.header().device_minor().ok().flatten().unwrap_or(0);
            let linkname = entry
                .link_name()
                .ok()
                .flatten()
                .map(|l| l.to_string_lossy().into_owned())
                .map(|l| {
                    if entry_type == EntryType::Link {
                        canonicalize_link_target(&l)
                    } else {
                        l
                    }
                });
            let xattrs = extract_xattrs(&mut entry)?;
            let mut data = Vec::new();
            if entry_type == EntryType::Regular {
                entry
                    .read_to_end(&mut data)
                    .with_context(|| format!("read payload for {path:?}"))?;
            }

            if let Some(prev) = upper_entries.get(&path)
                && prev.entry_type == EntryType::Directory
                && entry_type != EntryType::Directory
            {
                remove_subtree(&mut upper_entries, &path);
            }
            if entry_type != EntryType::Directory {
                replaced_with_nondir.insert(path.clone());
            } else {
                replaced_with_nondir.remove(&path);
            }

            upper_entries.insert(
                path,
                UpperEntry {
                    entry_type,
                    mode,
                    uid,
                    gid,
                    mtime,
                    dev_major,
                    dev_minor,
                    linkname,
                    data,
                    xattrs,
                },
            );
        }
        archive.into_inner().finish()?;
    }

    // --- Phase 2: Stream layer 0 + upper layers directly into mkfs.ext4 ---
    if output.exists() {
        std::fs::remove_file(output)
            .with_context(|| format!("remove existing output image {}", output.display()))?;
    }

    let mut mkfs = Command::new("mkfs.ext4")
        .args(["-q", "-F", "-L", label, "-I", "256", "-d", "-"])
        .arg(output)
        .arg(size)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn mkfs.ext4")?;

    let mkfs_stdin = mkfs
        .stdin
        .take()
        .context("mkfs.ext4 stdin pipe was not created")?;

    let mut collected_xattrs: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    let mut emitted_dirs: HashSet<String> = HashSet::from([String::new()]);
    let mut target_meta: HashMap<String, (u32, u64, u64)> = HashMap::new();
    let mut selinux_files: HashMap<&'static str, String> = HashMap::new();
    let mut emitted_upper: HashSet<String> = HashSet::new();
    let mut summary = AssembleSummary::default();

    let stream_result: Result<()> = (|| {
        let mut builder = Builder::new(BufWriter::with_capacity(1024 * 1024, mkfs_stdin));

        // Stream layer 0 once.
        let base_stream = LayerStream::open(&layers[0])?;
        let mut base_archive = Archive::new(base_stream);
        for entry in base_archive
            .entries()
            .with_context(|| format!("read entries from base layer {}", layers[0].display()))?
        {
            let mut entry =
                entry.with_context(|| format!("read tar entry in {}", layers[0].display()))?;
            let raw_path = entry
                .path()
                .with_context(|| format!("read member path in {}", layers[0].display()))?
                .to_string_lossy()
                .into_owned();
            let path = norm_path(&raw_path);
            let entry_type = entry.header().entry_type();

            if path.is_empty() {
                let rx = extract_xattrs(&mut entry)?;
                if !rx.is_empty() {
                    collected_xattrs.insert(String::new(), rx);
                }
                continue;
            }

            // Capture SELinux policy files even if overridden later.
            let mut captured_fc: Option<Vec<u8>> = None;
            if entry_type == EntryType::Regular
                && let Some(key) = selinux_policy_key(&path)
            {
                let mut raw = Vec::new();
                entry
                    .read_to_end(&mut raw)
                    .with_context(|| format!("read SELinux policy file {path:?}"))?;
                selinux_files.insert(key, String::from_utf8_lossy(&raw).into_owned());
                captured_fc = Some(raw);
            }

            if is_hidden_by_upper(
                &path,
                &deleted_from_base,
                &opaque_dirs_from_base,
                &replaced_with_nondir,
            ) {
                continue;
            }

            if let Some(upper) = upper_entries.get(&path) {
                if entry_type == EntryType::Directory && upper.entry_type == EntryType::Directory {
                    ensure_parent_dirs(
                        &mut builder,
                        &path,
                        &mut emitted_dirs,
                        &mut emitted_upper,
                        &upper_entries,
                        &mut collected_xattrs,
                    )?;
                    if !emitted_dirs.contains(&path) {
                        emit_upper_dir(&mut builder, &path, upper)?;
                        emitted_dirs.insert(path.clone());
                    }
                    emitted_upper.insert(path.clone());
                    let mut merged = extract_xattrs(&mut entry)?;
                    for (k, v) in &upper.xattrs {
                        merged.insert(k.clone(), v.clone());
                    }
                    if !merged.is_empty() {
                        collected_xattrs.insert(path, merged);
                    }
                    summary.upper_entries += 1;
                }
                continue;
            }

            ensure_parent_dirs(
                &mut builder,
                &path,
                &mut emitted_dirs,
                &mut emitted_upper,
                &upper_entries,
                &mut collected_xattrs,
            )?;

            let mode = entry.header().mode().unwrap_or(0o644);
            let uid = entry.header().uid().unwrap_or(0);
            let gid = entry.header().gid().unwrap_or(0);
            let mtime = entry.header().mtime().unwrap_or(0);
            let size = entry.header().size().unwrap_or(0);
            let dev_major = entry.header().device_major().ok().flatten().unwrap_or(0);
            let dev_minor = entry.header().device_minor().ok().flatten().unwrap_or(0);
            let linkname = entry
                .link_name()
                .ok()
                .flatten()
                .map(|l| l.to_string_lossy().into_owned());
            let xattrs = extract_xattrs(&mut entry)?;

            match entry_type {
                EntryType::Directory => {
                    if emitted_dirs.contains(&path) {
                        continue;
                    }
                    let mut header =
                        HeaderSpec::simple(EntryType::Directory, mode, uid, gid, mtime)
                            .to_header()?;
                    builder.append_data(&mut header, &path, io::empty())?;
                    emitted_dirs.insert(path.clone());
                    if !xattrs.is_empty() {
                        collected_xattrs.insert(path, xattrs);
                    }
                    summary.base_entries += 1;
                }
                EntryType::Link => {
                    let Some(raw_target) = linkname else {
                        continue;
                    };
                    let target = norm_path(&raw_target);
                    let Some(&(t_mode, t_uid, t_gid)) = target_meta.get(&target) else {
                        // Target was deleted or overridden; skip dangling hardlink.
                        continue;
                    };
                    // Copy target's (mode, uid, gid) so mke2fs -d does not clobber the inode.
                    let mut header =
                        HeaderSpec::simple(EntryType::Link, t_mode, t_uid, t_gid, mtime)
                            .to_header()?;
                    builder.append_link(&mut header, &path, &target)?;
                    summary.base_entries += 1;
                }
                EntryType::Symlink => {
                    let Some(target) = linkname else {
                        continue;
                    };
                    let mut header = HeaderSpec::simple(EntryType::Symlink, mode, uid, gid, mtime)
                        .to_header()?;
                    builder.append_link(&mut header, &path, &target)?;
                    target_meta.insert(path.clone(), (mode, uid, gid));
                    if !xattrs.is_empty() {
                        collected_xattrs.insert(path, xattrs);
                    }
                    summary.base_entries += 1;
                }
                EntryType::Regular => {
                    if let Some(raw) = captured_fc {
                        let mut header = HeaderSpec {
                            size: raw.len() as u64,
                            ..HeaderSpec::simple(EntryType::Regular, mode, uid, gid, mtime)
                        }
                        .to_header()?;
                        builder.append_data(&mut header, &path, raw.as_slice())?;
                    } else {
                        let mut header = HeaderSpec {
                            size,
                            ..HeaderSpec::simple(EntryType::Regular, mode, uid, gid, mtime)
                        }
                        .to_header()?;
                        builder.append_data(&mut header, &path, &mut entry)?;
                    }
                    target_meta.insert(path.clone(), (mode, uid, gid));
                    if !xattrs.is_empty() {
                        collected_xattrs.insert(path, xattrs);
                    }
                    summary.base_entries += 1;
                }
                EntryType::Fifo | EntryType::Char | EntryType::Block => {
                    let mut header = HeaderSpec {
                        dev_major,
                        dev_minor,
                        ..HeaderSpec::simple(entry_type, mode, uid, gid, mtime)
                    }
                    .to_header()?;
                    builder.append_data(&mut header, &path, io::empty())?;
                    target_meta.insert(path.clone(), (mode, uid, gid));
                    if !xattrs.is_empty() {
                        collected_xattrs.insert(path, xattrs);
                    }
                    summary.base_entries += 1;
                }
                _ => {}
            }
        }
        base_archive.into_inner().finish()?;

        // Apply any SELinux policy overrides supplied by upper layers.
        for (path, entry) in &upper_entries {
            if entry.entry_type == EntryType::Regular
                && let Some(key) = selinux_policy_key(path)
            {
                selinux_files.insert(key, String::from_utf8_lossy(&entry.data).into_owned());
            }
        }

        let labeler = selinux_files.get("fc").map(|fc| {
            SelinuxLabeler::new(
                fc,
                selinux_files.get("homedirs").map_or("", String::as_str),
                selinux_files.get("subs").map_or("", String::as_str),
                selinux_files.get("local").map_or("", String::as_str),
            )
        });

        // Emit remaining upper entries in sorted path order (parents before children).
        for (path, upper) in &upper_entries {
            if emitted_upper.contains(path) {
                continue;
            }
            ensure_parent_dirs(
                &mut builder,
                path,
                &mut emitted_dirs,
                &mut emitted_upper,
                &upper_entries,
                &mut collected_xattrs,
            )?;

            if let Some(ref lbl) = labeler {
                let mut idx = 0;
                while let Some(pos) = path[idx..].find('/') {
                    let anc = &path[..idx + pos];
                    let needs_label = collected_xattrs
                        .get(anc)
                        .is_none_or(|m| !m.contains_key("security.selinux"));
                    if needs_label && let Some(ctx) = lbl.lookup(anc, "-d") {
                        collected_xattrs
                            .entry(anc.to_string())
                            .or_default()
                            .insert("security.selinux".to_string(), ctx);
                    }
                    idx += pos + 1;
                }
            }

            match upper.entry_type {
                EntryType::Directory => {
                    if emitted_dirs.contains(path) {
                        continue;
                    }
                    emit_upper_dir(&mut builder, path, upper)?;
                    emitted_dirs.insert(path.clone());
                }
                EntryType::Link => {
                    let Some(ref raw_target) = upper.linkname else {
                        continue;
                    };
                    let target = norm_path(raw_target);
                    let Some(&(t_mode, t_uid, t_gid)) = target_meta.get(&target) else {
                        continue;
                    };
                    let mut header =
                        HeaderSpec::simple(EntryType::Link, t_mode, t_uid, t_gid, upper.mtime)
                            .to_header()?;
                    builder.append_link(&mut header, path, &target)?;
                    summary.upper_entries += 1;
                    continue;
                }
                EntryType::Symlink => {
                    let Some(ref target) = upper.linkname else {
                        continue;
                    };
                    let mut header = HeaderSpec::simple(
                        EntryType::Symlink,
                        upper.mode,
                        upper.uid,
                        upper.gid,
                        upper.mtime,
                    )
                    .to_header()?;
                    builder.append_link(&mut header, path, target)?;
                    target_meta.insert(path.clone(), (upper.mode, upper.uid, upper.gid));
                }
                EntryType::Regular => {
                    let mut header = HeaderSpec {
                        size: upper.data.len() as u64,
                        ..HeaderSpec::simple(
                            EntryType::Regular,
                            upper.mode,
                            upper.uid,
                            upper.gid,
                            upper.mtime,
                        )
                    }
                    .to_header()?;
                    builder.append_data(&mut header, path, upper.data.as_slice())?;
                    target_meta.insert(path.clone(), (upper.mode, upper.uid, upper.gid));
                }
                EntryType::Fifo | EntryType::Char | EntryType::Block => {
                    let mut header = HeaderSpec {
                        dev_major: upper.dev_major,
                        dev_minor: upper.dev_minor,
                        ..HeaderSpec::simple(
                            upper.entry_type,
                            upper.mode,
                            upper.uid,
                            upper.gid,
                            upper.mtime,
                        )
                    }
                    .to_header()?;
                    builder.append_data(&mut header, path, io::empty())?;
                    target_meta.insert(path.clone(), (upper.mode, upper.uid, upper.gid));
                }
                _ => continue,
            }

            let mut entry_x = upper.xattrs.clone();
            if let Some(ref lbl) = labeler
                && !entry_x.contains_key("security.selinux")
                && let Some(ctx) = lbl.lookup(path, selinux_ftype(upper.entry_type))
            {
                entry_x.insert("security.selinux".to_string(), ctx);
            }
            if !entry_x.is_empty() {
                collected_xattrs.insert(path.clone(), entry_x);
            }
            summary.upper_entries += 1;
        }

        let mut writer = builder.into_inner()?;
        writer.flush()?;
        Ok(())
    })();

    let mkfs_out = mkfs.wait_with_output().context("wait for mkfs.ext4")?;
    stream_result?;
    if !mkfs_out.status.success() {
        bail!(
            "mkfs.ext4 failed ({}): {}",
            mkfs_out.status,
            String::from_utf8_lossy(&mkfs_out.stderr).trim()
        );
    }

    // --- Phase 3: Batch-restore xattrs via debugfs -w ---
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
    fn usrmerge_canonicalization_preserves_symlinks_and_rewrites_children() {
        assert_eq!(
            canonicalize_upper_path("lib", EntryType::Directory),
            None,
            "bare usrmerge dir should be skipped"
        );
        assert_eq!(
            canonicalize_upper_path("lib", EntryType::Symlink),
            Some("lib".to_string())
        );
        assert_eq!(
            canonicalize_upper_path("lib/systemd/system/docker.service", EntryType::Regular),
            Some("usr/lib/systemd/system/docker.service".to_string())
        );
        assert_eq!(
            canonicalize_upper_path("sbin/modprobe", EntryType::Regular),
            Some("usr/sbin/modprobe".to_string())
        );
        assert_eq!(
            canonicalize_upper_path("etc/hosts", EntryType::Regular),
            Some("etc/hosts".to_string())
        );
    }

    #[test]
    fn selinux_labeler_applies_subs_precedence_and_ftype() {
        let fc = r#"
/.*                         system_u:object_r:default_t:s0
/usr/bin/.*            --   system_u:object_r:bin_t:s0
/etc/systemd/system(/.*)?   system_u:object_r:systemd_unit_file_t:s0
/var/tmp/.*                 <<none>>
"#;
        let homedirs = "/home/[^/]+/\\.config(/.*)? system_u:object_r:config_home_t:s0\n";
        let subs = "/bin /usr/bin\n";
        let local = "/etc/systemd/system/custom\\.service -- system_u:object_r:init_t:s0\n";

        let labeler = SelinuxLabeler::new(fc, homedirs, subs, local);

        assert_eq!(
            labeler.lookup("bin/foo", "--"),
            Some(b"system_u:object_r:bin_t:s0\0".to_vec())
        );
        assert_eq!(
            labeler.lookup("usr/bin/foo", "-d"),
            Some(b"system_u:object_r:default_t:s0\0".to_vec())
        );
        assert_eq!(
            labeler.lookup("etc/systemd/system/custom.service", "--"),
            Some(b"system_u:object_r:init_t:s0\0".to_vec())
        );
        assert_eq!(
            labeler.lookup("home/tmachine/.config/systemd", "-d"),
            Some(b"system_u:object_r:config_home_t:s0\0".to_vec())
        );
        assert_eq!(labeler.lookup("var/tmp/ignored", "--"), None);
    }

    #[test]
    fn debugfs_escaping_quotes_control_bytes_and_nul() {
        let raw = b"system_u:object_r:bin_t:s0\0";
        assert_eq!(debugfs_escape_bytes(raw), "system_u:object_r:bin_t:s0\\000");
        assert_eq!(debugfs_escape_bytes(b"a\"b\\c"), "a\\042b\\134c");
        assert_eq!(debugfs_quote_path("/etc/foo\"bar"), "\"/etc/foo\\\"bar\"");
    }

    #[test]
    fn extract_xattrs_tolerates_embedded_newline_in_binary_pax_xattr() {
        let mut buf = Vec::new();
        {
            let mut tb = Builder::new(&mut buf);
            tb.append_pax_extensions([
                (
                    "SCHILY.xattr.system.posix_acl_default",
                    &b"\x02\x00\x00\x00\n\x00\x00\x00"[..],
                ),
                (
                    "SCHILY.xattr.security.selinux",
                    &b"system_u:object_r:var_log_t:s0\0"[..],
                ),
                ("SCHILY.xattr.security.sehash", &b"ignored"[..]),
            ])
            .unwrap();
            let mut h = Header::new_gnu();
            h.set_entry_type(EntryType::Directory);
            h.set_mode(0o755);
            h.set_size(0);
            tb.append_data(&mut h, "var/log/journal", io::empty())
                .unwrap();
            tb.finish().unwrap();
        }
        let mut ar = Archive::new(buf.as_slice());
        let mut entry = ar.entries().unwrap().next().unwrap().unwrap();
        let xattrs = extract_xattrs(&mut entry).unwrap();
        assert_eq!(
            xattrs.get("security.selinux").map(Vec::as_slice),
            Some(&b"system_u:object_r:var_log_t:s0\0"[..])
        );
        assert!(!xattrs.contains_key("security.sehash"));
    }

    fn mke2fs_supports_tar_stdin() -> bool {
        let Ok(out) = Command::new("mkfs.ext4").arg("-V").output() else {
            return false;
        };
        let text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // `mkfs.ext4 -d -` (tar stream on stdin) requires e2fsprogs >= 1.47.1.
        for line in text.lines() {
            if let Some(rest) = line.trim().strip_prefix("mke2fs ")
                && let Some(ver) = rest.split_whitespace().next()
            {
                let mut parts = ver.split('.').filter_map(|p| p.parse::<u32>().ok());
                if let (Some(maj), Some(min)) = (parts.next(), parts.next()) {
                    let patch = parts.next().unwrap_or(0);
                    return (maj, min, patch) >= (1, 47, 1);
                }
            }
        }
        false
    }

    #[test]
    fn assemble_ext4_merges_whiteouts_usrmerge_hardlinks_and_selinux() {
        // Skip only if e2fsprogs >= 1.47.1 (`mkfs.ext4 -d -` + `debugfs`) is
        // unavailable in the host PATH (e.g. macOS or Ubuntu 24.04 outside Nix).
        if !mke2fs_supports_tar_stdin() || Command::new("debugfs").arg("-V").output().is_err() {
            return;
        }

        let dir = tempdir().unwrap();
        let base_tar = dir.path().join("base.tar");
        let upper_tar = dir.path().join("upper.tar");
        let out_ext4 = dir.path().join("rootfs.ext4");

        // Layer 0: base with usrmerge symlink, hardlink pair, opaque target dir,
        // and minimal SELinux file_contexts.
        {
            let f = File::create(&base_tar).unwrap();
            let mut tb = Builder::new(f);

            let mut h = Header::new_gnu();
            h.set_entry_type(EntryType::Directory);
            h.set_mode(0o755);
            h.set_size(0);
            tb.append_data(&mut h, "usr", io::empty()).unwrap();
            tb.append_data(&mut h, "usr/lib", io::empty()).unwrap();
            tb.append_data(&mut h, "etc", io::empty()).unwrap();
            tb.append_data(&mut h, "etc/nm", io::empty()).unwrap();

            let mut sym = Header::new_gnu();
            sym.set_entry_type(EntryType::Symlink);
            sym.set_mode(0o777);
            sym.set_size(0);
            tb.append_link(&mut sym, "lib", "usr/lib").unwrap();

            let mut old_file = Header::new_gnu();
            old_file.set_entry_type(EntryType::Regular);
            old_file.set_mode(0o644);
            old_file.set_size(3);
            tb.append_data(&mut old_file, "etc/nm/old.conf", &b"old"[..])
                .unwrap();

            let mut del_file = Header::new_gnu();
            del_file.set_entry_type(EntryType::Regular);
            del_file.set_mode(0o644);
            del_file.set_size(3);
            tb.append_data(&mut del_file, "etc/remove-me", &b"bye"[..])
                .unwrap();

            // Hardlink target with mode 0755, followed by hardlink with mode 0600 in header.
            let mut target = Header::new_gnu();
            target.set_entry_type(EntryType::Regular);
            target.set_mode(0o755);
            target.set_size(4);
            tb.append_data(&mut target, "usr/bin/orig", &b"bin!"[..])
                .unwrap();

            let mut hlink = Header::new_gnu();
            hlink.set_entry_type(EntryType::Link);
            hlink.set_mode(0o600);
            hlink.set_size(0);
            tb.append_link(&mut hlink, "usr/bin/alias", "usr/bin/orig")
                .unwrap();

            let fc =
                b"/.* system_u:object_r:default_t:s0\n/usr/lib/.* -- system_u:object_r:lib_t:s0\n";
            let mut fch = Header::new_gnu();
            fch.set_entry_type(EntryType::Regular);
            fch.set_mode(0o644);
            fch.set_size(fc.len() as u64);
            tb.append_data(&mut fch, SELINUX_FC_PATH, &fc[..]).unwrap();

            tb.finish().unwrap();
        }

        // Layer 1: whiteout, opaque dir, usrmerge child, non-root file, FIFO.
        {
            let f = File::create(&upper_tar).unwrap();
            let mut tb = Builder::new(f);

            let mut opq = Header::new_gnu();
            opq.set_entry_type(EntryType::Regular);
            opq.set_mode(0o644);
            opq.set_size(0);
            tb.append_data(&mut opq, "etc/nm/.wh..wh..opq", io::empty())
                .unwrap();

            let mut wh = Header::new_gnu();
            wh.set_entry_type(EntryType::Regular);
            wh.set_mode(0o644);
            wh.set_size(0);
            tb.append_data(&mut wh, "etc/.wh.remove-me", io::empty())
                .unwrap();

            let mut new_lib = Header::new_gnu();
            new_lib.set_entry_type(EntryType::Regular);
            new_lib.set_mode(0o644);
            new_lib.set_size(5);
            tb.append_data(&mut new_lib, "lib/hello.so", &b"hello"[..])
                .unwrap();

            let mut user_file = Header::new_gnu();
            user_file.set_entry_type(EntryType::Regular);
            user_file.set_mode(0o600);
            user_file.set_uid(1000);
            user_file.set_gid(1000);
            user_file.set_size(3);
            tb.append_data(&mut user_file, "etc/user.env", &b"A=1"[..])
                .unwrap();

            let mut fifo = Header::new_gnu();
            fifo.set_entry_type(EntryType::Fifo);
            fifo.set_mode(0o644);
            fifo.set_size(0);
            tb.append_data(&mut fifo, "etc/pipe", io::empty()).unwrap();

            tb.finish().unwrap();
        }

        let summary = assemble_ext4(&[base_tar, upper_tar], &out_ext4, "16M", "test-root").unwrap();
        assert!(summary.base_entries > 0);
        assert!(summary.upper_entries > 0);
        assert!(summary.xattrs_applied > 0);

        let inspect = |cmd: &str| -> String {
            let out = Command::new("debugfs")
                .args(["-R", cmd])
                .arg(&out_ext4)
                .output()
                .unwrap();
            assert!(out.status.success(), "debugfs -R {cmd:?} failed");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };

        // Whiteout & opaque dir removed lower entries.
        assert!(inspect("stat /etc/remove-me").is_empty());
        assert!(inspect("stat /etc/nm/old.conf").is_empty());

        // Usrmerge canonicalized lib/hello.so -> /usr/lib/hello.so and kept /lib symlink.
        assert!(inspect("stat /lib").contains("Type: symlink"));
        assert!(inspect("stat /usr/lib/hello.so").contains("Type: regular"));
        assert!(inspect("ea_get /usr/lib/hello.so security.selinux").contains("lib_t"));

        // Hardlink preserved target's 0755 mode.
        assert!(inspect("stat /usr/bin/orig").contains("Mode:  0755"));

        // Non-root uid/gid & FIFO preserved.
        let user_stat = inspect("stat /etc/user.env");
        assert!(user_stat.contains("User:  1000"));
        assert!(user_stat.contains("Group:  1000"));
        assert!(user_stat.contains("Mode:  0600"));
        assert!(inspect("stat /etc/pipe").contains("Type: FIFO"));
    }
}
