// SPDX-License-Identifier: Apache-2.0

//! Immutable, digest-addressed guest image cache.
//!
//! An OCI image reference is resolved to its manifest digest, its layers are
//! downloaded (`oci-client` verifies every blob digest), applied in order into
//! a scratch tree with whiteout semantics, and turned into a read-only ext4
//! disk keyed by the manifest digest. Every instance using the image attaches
//! the same disk read-only; each sandbox writes only to its private disk.
//!
//! Concurrent preparations of one image share a single download; image
//! preparation has its own concurrency bound so a burst of cold images does
//! not stall launches of cached ones.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::future::{BoxFuture, FutureExt as _, Shared};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tracing::{info, warn};

use crate::config::ImageConfig;
use crate::ext4::{Ext4Tools, Ownership, OwnershipMap, image_size_mib};
use crate::registry_auth::RegistryAuthResolver;

/// Prefix of local OCI image-layout references (`oci-layout:/dir[:tag]`),
/// used for air-gapped nodes and tests.
pub const OCI_LAYOUT_PREFIX: &str = "oci-layout:";
/// How long a tag stays resolved to one digest before it is resolved again.
pub const TAG_RESOLUTION_TTL: Duration = Duration::from_mins(5);
const DEFAULT_MAX_IMAGE_BYTES: u64 = 16 << 30;
const MAX_SYMLINK_HOPS: usize = 40;

/// A prepared image on this node.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PreparedImage {
    /// Manifest digest (`sha256:<hex>`).
    pub digest: String,
    pub disk: PathBuf,
    pub content_bytes: u64,
    /// `/etc/passwd` and `/etc/group` of the image, for identity resolution.
    #[serde(default)]
    pub passwd: String,
    #[serde(default)]
    pub group: String,
}

#[derive(Debug, thiserror::Error, Clone)]
pub enum ImageError {
    #[error("invalid image reference: {0}")]
    Reference(String),
    #[error("image registry: {0}")]
    Registry(String),
    #[error("image layer: {0}")]
    Layer(String),
    #[error("image exceeds the node's size limit")]
    TooLarge,
    #[error("image disk: {0}")]
    Disk(String),
}

type PrepareFuture = Shared<BoxFuture<'static, Result<Arc<PreparedImage>, ImageError>>>;

pub struct ImageCache {
    root: PathBuf,
    insecure_registries: Vec<String>,
    auth: RegistryAuthResolver,
    max_image_bytes: u64,
    preparations: Arc<Semaphore>,
    inflight: Mutex<HashMap<String, PrepareFuture>>,
    prepared: Mutex<HashMap<String, Arc<PreparedImage>>>,
    resolved: Mutex<HashMap<String, (String, Instant)>>,
}

impl ImageCache {
    /// Open the cache under `root`, loading images prepared before a restart.
    pub fn open(
        root: PathBuf,
        config: ImageConfig,
        max_concurrent_preparations: usize,
    ) -> std::io::Result<Arc<Self>> {
        std::fs::create_dir_all(root.join("images"))?;
        std::fs::create_dir_all(root.join("scratch"))?;
        // Scratch trees of interrupted preparations are never reused.
        for entry in std::fs::read_dir(root.join("scratch"))? {
            let _ = std::fs::remove_dir_all(entry?.path());
        }
        let mut prepared = HashMap::new();
        for entry in std::fs::read_dir(root.join("images"))? {
            let meta = entry?.path().join("image.json");
            match std::fs::read(&meta)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<PreparedImage>(&bytes).ok())
            {
                Some(image) if image.disk.exists() => {
                    prepared.insert(image.digest.clone(), Arc::new(image));
                }
                _ => warn!(path = %meta.display(), "ignoring incomplete cached image"),
            }
        }
        let auth = RegistryAuthResolver::new(&config);
        Ok(Arc::new(Self {
            root,
            insecure_registries: config.insecure_registries,
            auth,
            max_image_bytes: config.max_image_bytes.unwrap_or(DEFAULT_MAX_IMAGE_BYTES),
            preparations: Arc::new(Semaphore::new(max_concurrent_preparations.max(1))),
            inflight: Mutex::new(HashMap::new()),
            prepared: Mutex::new(prepared),
            resolved: Mutex::new(HashMap::new()),
        }))
    }

    /// Digests of every prepared image.
    pub fn cached_digests(&self) -> Vec<String> {
        let mut digests = lock(&self.prepared).keys().cloned().collect::<Vec<_>>();
        digests.sort();
        digests
    }

    /// References known to resolve to a cached digest.
    pub fn cached_references(&self) -> BTreeMap<String, String> {
        let prepared = lock(&self.prepared);
        lock(&self.resolved)
            .iter()
            .filter(|(_, (digest, at))| {
                prepared.contains_key(digest) && at.elapsed() < TAG_RESOLUTION_TTL
            })
            .map(|(reference, (digest, _))| (reference.clone(), digest.clone()))
            .collect()
    }

    pub fn active_preparations(&self) -> usize {
        lock(&self.inflight).len()
    }

    /// A prepared image by digest.
    pub fn get(&self, digest: &str) -> Option<Arc<PreparedImage>> {
        lock(&self.prepared).get(digest).cloned()
    }

    /// Ensure `reference` is prepared; returns the image and whether it was
    /// already cached.
    pub async fn prepare(
        self: &Arc<Self>,
        reference: &str,
    ) -> Result<(Arc<PreparedImage>, bool), ImageError> {
        if let Some(digest) = self.cached_digest_for(reference)
            && let Some(image) = self.get(&digest)
        {
            return Ok((image, true));
        }
        let future = {
            let mut inflight = lock(&self.inflight);
            inflight.get(reference).cloned().unwrap_or_else(|| {
                let cache = self.clone();
                let owned = reference.to_string();
                let future = async move {
                    let result = cache.prepare_uncoalesced(&owned).await;
                    lock(&cache.inflight).remove(&owned);
                    result
                }
                .boxed()
                .shared();
                inflight.insert(reference.to_string(), future.clone());
                future
            })
        };
        future.await.map(|image| (image, false))
    }

    fn cached_digest_for(&self, reference: &str) -> Option<String> {
        if let Some(digest) = pinned_digest(reference) {
            return Some(digest);
        }
        lock(&self.resolved)
            .get(reference)
            .filter(|(_, at)| at.elapsed() < TAG_RESOLUTION_TTL)
            .map(|(digest, _)| digest.clone())
    }

    async fn prepare_uncoalesced(
        self: &Arc<Self>,
        reference: &str,
    ) -> Result<Arc<PreparedImage>, ImageError> {
        let _permit = self
            .preparations
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ImageError::Disk("image preparation limiter closed".into()))?;
        let source = ImageSource::open(reference, &self.insecure_registries, &self.auth).await?;
        let digest = source.digest().to_string();
        lock(&self.resolved).insert(reference.to_string(), (digest.clone(), Instant::now()));
        if let Some(image) = self.get(&digest) {
            return Ok(image);
        }
        let started = Instant::now();
        let scratch = self
            .root
            .join("scratch")
            .join(uuid::Uuid::new_v4().simple().to_string());
        let rootfs = scratch.join("rootfs");
        std::fs::create_dir_all(&rootfs).map_err(|error| ImageError::Disk(error.to_string()))?;
        let result = self.build(&source, &digest, &scratch, &rootfs).await;
        let _ = std::fs::remove_dir_all(&scratch);
        let image = Arc::new(result?);
        lock(&self.prepared).insert(digest.clone(), image.clone());
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        info!(
            reference,
            digest,
            bytes = image.content_bytes,
            elapsed_ms,
            "prepared guest image"
        );
        Ok(image)
    }

    async fn build(
        &self,
        source: &ImageSource,
        digest: &str,
        scratch: &Path,
        rootfs: &Path,
    ) -> Result<PreparedImage, ImageError> {
        let mut tree = LayerTree::new(rootfs.to_path_buf(), self.max_image_bytes);
        for (index, layer) in source.layers().iter().enumerate() {
            let blob = scratch.join(format!("layer-{index}"));
            source.fetch_layer(layer, &blob).await?;
            let media_type = layer.media_type.clone();
            let applied = tokio::task::spawn_blocking({
                let blob = blob.clone();
                let mut tree =
                    std::mem::replace(&mut tree, LayerTree::new(rootfs.to_path_buf(), 0));
                move || tree.apply_layer(&blob, &media_type).map(|()| tree)
            })
            .await
            .map_err(|error| ImageError::Layer(error.to_string()))??;
            tree = applied;
            let _ = std::fs::remove_file(&blob);
        }
        let directory = self.root.join("images").join(digest.replace(':', "-"));
        std::fs::create_dir_all(&directory).map_err(|error| ImageError::Disk(error.to_string()))?;
        let disk = directory.join("rootfs.ext4");
        let partial = directory.join("rootfs.ext4.partial");
        let content_bytes = tree.bytes;
        let passwd = std::fs::read_to_string(rootfs.join("etc/passwd")).unwrap_or_default();
        let group = std::fs::read_to_string(rootfs.join("etc/group")).unwrap_or_default();
        let ownership = tree.ownership;
        let rootfs = rootfs.to_path_buf();
        let label = "osnd-image".to_string();
        let partial_for_build = partial.clone();
        tokio::task::spawn_blocking(move || {
            Ext4Tools::default().build_image(
                &rootfs,
                &partial_for_build,
                image_size_mib(content_bytes),
                &label,
                &ownership,
            )
        })
        .await
        .map_err(|error| ImageError::Disk(error.to_string()))?
        .map_err(|error| ImageError::Disk(error.to_string()))?;
        std::fs::rename(&partial, &disk).map_err(|error| ImageError::Disk(error.to_string()))?;
        let image = PreparedImage {
            digest: digest.to_string(),
            disk,
            content_bytes,
            passwd,
            group,
        };
        crate::state::write_atomic(
            &directory.join("image.json"),
            &serde_json::to_vec_pretty(&image)
                .map_err(|error| ImageError::Disk(error.to_string()))?,
        )
        .map_err(|error| ImageError::Disk(error.to_string()))?;
        Ok(image)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The digest a digest-pinned reference names, if any.
#[must_use]
pub fn pinned_digest(reference: &str) -> Option<String> {
    let (_, digest) = reference.rsplit_once('@')?;
    (digest.starts_with("sha256:") && digest.len() == 71).then(|| digest.to_string())
}

/// One layer to apply.
#[derive(Clone, Debug)]
pub struct LayerDescriptor {
    pub digest: String,
    pub media_type: String,
    pub size: i64,
}

enum ImageSource {
    Registry {
        client: oci_client::Client,
        reference: oci_client::Reference,
        digest: String,
        layers: Vec<LayerDescriptor>,
    },
    Layout {
        directory: PathBuf,
        digest: String,
        layers: Vec<LayerDescriptor>,
    },
}

#[derive(Deserialize)]
struct LayoutIndex {
    manifests: Vec<LayoutDescriptor>,
}

#[derive(Deserialize)]
struct LayoutDescriptor {
    digest: String,
    #[serde(default, rename = "mediaType")]
    media_type: String,
    #[serde(default)]
    size: i64,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct LayoutManifest {
    #[serde(default)]
    layers: Vec<LayoutDescriptor>,
    #[serde(default)]
    manifests: Vec<LayoutDescriptor>,
}

impl ImageSource {
    async fn open(
        reference: &str,
        insecure_registries: &[String],
        auth_resolver: &RegistryAuthResolver,
    ) -> Result<Self, ImageError> {
        if let Some(layout) = reference.strip_prefix(OCI_LAYOUT_PREFIX) {
            return Self::open_layout(layout);
        }
        let parsed: oci_client::Reference = reference
            .parse()
            .map_err(|error: oci_client::ParseError| ImageError::Reference(error.to_string()))?;
        let auth = auth_resolver.resolve(&parsed).await;
        let client = oci_client::Client::new(oci_client::client::ClientConfig {
            protocol: if insecure_registries.is_empty() {
                oci_client::client::ClientProtocol::Https
            } else {
                oci_client::client::ClientProtocol::HttpsExcept(insecure_registries.to_vec())
            },
            ..Default::default()
        });
        let (manifest, digest) = client
            .pull_image_manifest(&parsed, &auth)
            .await
            .map_err(|error| ImageError::Registry(error.to_string()))?;
        if let Some(pinned) = pinned_digest(reference)
            && pinned != digest
        {
            // A pinned index digest resolves to a platform manifest; record
            // the pinned digest so the cache key matches the reference.
            return Ok(Self::Registry {
                client,
                reference: parsed,
                digest: pinned,
                layers: layers_of(&manifest),
            });
        }
        Ok(Self::Registry {
            client,
            reference: parsed,
            digest,
            layers: layers_of(&manifest),
        })
    }

    fn open_layout(spec: &str) -> Result<Self, ImageError> {
        let (directory, tag) = match spec.rsplit_once(':') {
            Some((directory, tag)) if !tag.contains('/') => (PathBuf::from(directory), Some(tag)),
            _ => (PathBuf::from(spec), None),
        };
        let read_json = |path: &Path| -> Result<Vec<u8>, ImageError> {
            std::fs::read(path)
                .map_err(|error| ImageError::Registry(format!("{}: {error}", path.display())))
        };
        let index: LayoutIndex = serde_json::from_slice(&read_json(&directory.join("index.json"))?)
            .map_err(|error| ImageError::Registry(format!("index.json: {error}")))?;
        let selected = index
            .manifests
            .iter()
            .find(|entry| {
                tag.is_none_or(|tag| {
                    entry
                        .annotations
                        .get("org.opencontainers.image.ref.name")
                        .is_some_and(|name| name == tag || name.ends_with(&format!(":{tag}")))
                })
            })
            .ok_or_else(|| ImageError::Reference(format!("no manifest for {spec}")))?;
        let mut digest = selected.digest.clone();
        let mut manifest: LayoutManifest =
            serde_json::from_slice(&read_verified_blob(&directory, &digest)?)
                .map_err(|error| ImageError::Registry(format!("manifest: {error}")))?;
        // Follow one level of image index to the platform manifest.
        if manifest.layers.is_empty() && !manifest.manifests.is_empty() {
            let platform = manifest
                .manifests
                .first()
                .map(|entry| entry.digest.clone())
                .unwrap_or_default();
            digest = platform;
            manifest = serde_json::from_slice(&read_verified_blob(&directory, &digest)?)
                .map_err(|error| ImageError::Registry(format!("manifest: {error}")))?;
        }
        Ok(Self::Layout {
            directory,
            digest,
            layers: manifest
                .layers
                .into_iter()
                .map(|layer| LayerDescriptor {
                    digest: layer.digest,
                    media_type: layer.media_type,
                    size: layer.size,
                })
                .collect(),
        })
    }

    fn digest(&self) -> &str {
        match self {
            Self::Registry { digest, .. } | Self::Layout { digest, .. } => digest,
        }
    }

    fn layers(&self) -> &[LayerDescriptor] {
        match self {
            Self::Registry { layers, .. } | Self::Layout { layers, .. } => layers,
        }
    }

    async fn fetch_layer(
        &self,
        layer: &LayerDescriptor,
        destination: &Path,
    ) -> Result<(), ImageError> {
        match self {
            Self::Registry {
                client, reference, ..
            } => {
                let file = tokio::fs::File::create(destination)
                    .await
                    .map_err(|error| ImageError::Disk(error.to_string()))?;
                let descriptor = oci_client::manifest::OciDescriptor {
                    media_type: layer.media_type.clone(),
                    digest: layer.digest.clone(),
                    size: layer.size,
                    ..Default::default()
                };
                // oci-client verifies the blob against the descriptor digest.
                client
                    .pull_blob(reference, &descriptor, file)
                    .await
                    .map_err(|error| ImageError::Registry(error.to_string()))
            }
            Self::Layout { directory, .. } => {
                let source = blob_path(directory, &layer.digest)?;
                let expected = layer.digest.clone();
                let destination = destination.to_path_buf();
                tokio::task::spawn_blocking(move || {
                    let bytes = std::fs::read(&source)
                        .map_err(|error| ImageError::Layer(error.to_string()))?;
                    verify_digest(&bytes, &expected)?;
                    std::fs::write(&destination, bytes)
                        .map_err(|error| ImageError::Disk(error.to_string()))
                })
                .await
                .map_err(|error| ImageError::Layer(error.to_string()))?
            }
        }
    }
}

fn layers_of(manifest: &oci_client::manifest::OciImageManifest) -> Vec<LayerDescriptor> {
    manifest
        .layers
        .iter()
        .map(|layer| LayerDescriptor {
            digest: layer.digest.clone(),
            media_type: layer.media_type.clone(),
            size: layer.size,
        })
        .collect()
}

fn blob_path(directory: &Path, digest: &str) -> Result<PathBuf, ImageError> {
    let (algorithm, hex) = digest
        .split_once(':')
        .ok_or_else(|| ImageError::Layer("malformed digest".into()))?;
    if algorithm != "sha256" || hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(ImageError::Layer("unsupported digest".into()));
    }
    Ok(directory.join("blobs").join(algorithm).join(hex))
}

fn read_verified_blob(directory: &Path, digest: &str) -> Result<Vec<u8>, ImageError> {
    let bytes = std::fs::read(blob_path(directory, digest)?)
        .map_err(|error| ImageError::Registry(error.to_string()))?;
    verify_digest(&bytes, digest)?;
    Ok(bytes)
}

fn verify_digest(bytes: &[u8], digest: &str) -> Result<(), ImageError> {
    let actual =
        openshell_crypto::sha256(bytes).map_err(|error| ImageError::Layer(error.to_string()))?;
    if format!("sha256:{}", hex::encode(actual)) != digest {
        return Err(ImageError::Layer(format!("blob does not match {digest}")));
    }
    Ok(())
}

/// A scratch tree that OCI layers are applied to, with the metadata each
/// entry must carry in the final image.
pub struct LayerTree {
    root: PathBuf,
    pub ownership: OwnershipMap,
    pub bytes: u64,
    max_bytes: u64,
}

impl LayerTree {
    #[must_use]
    pub fn new(root: PathBuf, max_bytes: u64) -> Self {
        let mut ownership = OwnershipMap::new();
        ownership.insert(
            "/".into(),
            Ownership {
                uid: 0,
                gid: 0,
                mode: 0o040_755,
            },
        );
        Self {
            root,
            ownership,
            bytes: 0,
            max_bytes,
        }
    }

    /// Apply one layer blob of `media_type`.
    pub fn apply_layer(&mut self, blob: &Path, media_type: &str) -> Result<(), ImageError> {
        let file =
            std::fs::File::open(blob).map_err(|error| ImageError::Layer(error.to_string()))?;
        let reader: Box<dyn Read> = if media_type.ends_with("gzip") || media_type.ends_with("+gzip")
        {
            Box::new(flate2::read::GzDecoder::new(file))
        } else if media_type.ends_with("zstd") {
            Box::new(
                zstd::stream::read::Decoder::new(file)
                    .map_err(|error| ImageError::Layer(error.to_string()))?,
            )
        } else if media_type.ends_with("tar") {
            Box::new(file)
        } else {
            // Docker archives label layers inconsistently; sniff gzip.
            let mut magic = [0_u8; 2];
            let mut probe =
                std::fs::File::open(blob).map_err(|error| ImageError::Layer(error.to_string()))?;
            let gzip = probe.read_exact(&mut magic).is_ok() && magic == [0x1f, 0x8b];
            if gzip {
                Box::new(flate2::read::GzDecoder::new(file))
            } else {
                Box::new(file)
            }
        };
        self.apply_tar(reader)
    }

    /// Apply one uncompressed layer tar stream.
    pub fn apply_tar(&mut self, reader: impl Read) -> Result<(), ImageError> {
        use std::os::unix::fs::PermissionsExt as _;

        let mut archive = tar::Archive::new(reader);
        let entries = archive
            .entries()
            .map_err(|error| ImageError::Layer(error.to_string()))?;
        for entry in entries {
            let mut entry = entry.map_err(|error| ImageError::Layer(error.to_string()))?;
            let raw_path = entry
                .path()
                .map_err(|error| ImageError::Layer(error.to_string()))?
                .into_owned();
            let Some(relative) = normalize(&raw_path) else {
                continue;
            };
            let name = relative
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            let parent = relative.parent().map(Path::to_path_buf).unwrap_or_default();
            if name == ".wh..wh..opq" {
                self.clear_directory(&parent)?;
                continue;
            }
            if let Some(hidden) = name.strip_prefix(".wh.") {
                self.remove(&parent.join(hidden))?;
                continue;
            }
            let header = entry.header();
            let uid = u32::try_from(header.uid().unwrap_or(0)).unwrap_or(0);
            let gid = u32::try_from(header.gid().unwrap_or(0)).unwrap_or(0);
            let permissions = header.mode().unwrap_or(0o644) & 0o7777;
            let entry_type = header.entry_type();
            let host = self.host_path(&relative)?;
            let key = image_key(&relative);
            match entry_type {
                tar::EntryType::Directory => {
                    if host.exists() && !host.is_dir() {
                        std::fs::remove_file(&host).map_err(io_layer)?;
                    }
                    std::fs::create_dir_all(&host).map_err(io_layer)?;
                    self.ownership.insert(
                        key,
                        Ownership {
                            uid,
                            gid,
                            mode: 0o040_000 | permissions,
                        },
                    );
                }
                tar::EntryType::Regular | tar::EntryType::Continuous => {
                    Self::replace(&host)?;
                    let size = header.size().unwrap_or(0);
                    self.bytes = self.bytes.saturating_add(size);
                    if self.max_bytes > 0 && self.bytes > self.max_bytes {
                        return Err(ImageError::TooLarge);
                    }
                    let mut output = std::fs::File::create(&host).map_err(io_layer)?;
                    std::io::copy(&mut entry, &mut output).map_err(io_layer)?;
                    let owner_bits = if permissions & 0o111 != 0 {
                        0o755
                    } else {
                        0o644
                    };
                    std::fs::set_permissions(&host, std::fs::Permissions::from_mode(owner_bits))
                        .map_err(io_layer)?;
                    self.ownership.insert(
                        key,
                        Ownership {
                            uid,
                            gid,
                            mode: 0o100_000 | permissions,
                        },
                    );
                }
                tar::EntryType::Symlink => {
                    // The entry, not its header, carries GNU and PAX long
                    // link names; the header field is cut at 100 bytes.
                    let target = entry
                        .link_name()
                        .map_err(io_layer)?
                        .ok_or_else(|| ImageError::Layer("symlink without target".into()))?
                        .into_owned();
                    Self::replace(&host)?;
                    std::os::unix::fs::symlink(&target, &host).map_err(io_layer)?;
                    self.ownership.insert(
                        key,
                        Ownership {
                            uid,
                            gid,
                            mode: 0o120_777,
                        },
                    );
                }
                tar::EntryType::Link => {
                    let target = entry
                        .link_name()
                        .map_err(io_layer)?
                        .ok_or_else(|| ImageError::Layer("hard link without target".into()))?
                        .into_owned();
                    let Some(target_relative) = normalize(&target) else {
                        continue;
                    };
                    let target_host = self.host_path(&target_relative)?;
                    Self::replace(&host)?;
                    std::fs::hard_link(&target_host, &host).map_err(io_layer)?;
                    if let Some(owner) = self.ownership.get(&image_key(&target_relative)).copied() {
                        self.ownership.insert(key, owner);
                    }
                }
                // Device nodes and FIFOs: the guest uses devtmpfs, and an
                // unprivileged builder cannot create them.
                _ => {}
            }
        }
        Ok(())
    }

    /// Resolve `relative` inside the tree, following symlinks in parent
    /// components as the guest would, without ever leaving the tree. The
    /// final component is not followed: the entry itself is what a layer
    /// creates or replaces.
    fn host_path(&self, relative: &Path) -> Result<PathBuf, ImageError> {
        fn parts(path: &Path) -> Vec<OsString> {
            path.components()
                .filter_map(|component| match component {
                    Component::Normal(part) => Some(part.to_os_string()),
                    Component::ParentDir => Some(OsString::from("..")),
                    _ => None,
                })
                .collect()
        }
        let mut resolved: Vec<OsString> = Vec::new();
        let mut pending: Vec<OsString> = parts(relative).into_iter().rev().collect();
        let mut hops = 0;
        while let Some(part) = pending.pop() {
            if part == ".." {
                resolved.pop();
                continue;
            }
            let mut candidate = resolved.clone();
            candidate.push(part);
            let host = candidate
                .iter()
                .fold(self.root.clone(), |path, part| path.join(part));
            if !pending.is_empty()
                && let Ok(metadata) = std::fs::symlink_metadata(&host)
                && metadata.file_type().is_symlink()
            {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(ImageError::Layer("too many symlinks".into()));
                }
                let target = std::fs::read_link(&host).map_err(io_layer)?;
                if target.is_absolute() {
                    resolved.clear();
                }
                pending.extend(parts(&target).into_iter().rev());
                continue;
            }
            resolved = candidate;
        }
        let host = resolved
            .iter()
            .fold(self.root.clone(), |path, part| path.join(part));
        if let Some(parent) = host.parent() {
            std::fs::create_dir_all(parent).map_err(io_layer)?;
        }
        Ok(host)
    }

    fn replace(host: &Path) -> Result<(), ImageError> {
        match std::fs::symlink_metadata(host) {
            Ok(metadata) if metadata.is_dir() => std::fs::remove_dir_all(host).map_err(io_layer),
            Ok(_) => std::fs::remove_file(host).map_err(io_layer),
            Err(_) => Ok(()),
        }
    }

    fn remove(&mut self, relative: &Path) -> Result<(), ImageError> {
        let host = self.host_path(relative)?;
        Self::replace(&host)?;
        let key = image_key(relative);
        let prefix = format!("{key}/");
        self.ownership
            .retain(|path, _| path != &key && !path.starts_with(&prefix));
        Ok(())
    }

    fn clear_directory(&mut self, relative: &Path) -> Result<(), ImageError> {
        let host = self.host_path(relative)?;
        if let Ok(entries) = std::fs::read_dir(&host) {
            for entry in entries {
                let entry = entry.map_err(io_layer)?;
                Self::replace(&entry.path())?;
            }
        }
        let key = image_key(relative);
        let prefix = if key == "/" {
            "/".to_string()
        } else {
            format!("{key}/")
        };
        self.ownership
            .retain(|path, _| path == &key || !path.starts_with(&prefix) || path == "/");
        Ok(())
    }
}

fn io_layer(error: std::io::Error) -> ImageError {
    ImageError::Layer(error.to_string())
}

/// Normalize a tar path to a relative path inside the image; `None` for the
/// root itself or paths that would escape it.
fn normalize(path: &Path) -> Option<PathBuf> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    (!normalized.as_os_str().is_empty()).then_some(normalized)
}

fn image_key(relative: &Path) -> String {
    format!("/{}", relative.display())
}

/// Workload identity resolved from an image's account databases.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedIdentity {
    pub uid: u32,
    pub gid: u32,
    pub source: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum IdentityError {
    #[error("user {0:?} does not exist in the image")]
    UnknownUser(String),
    #[error("group {0:?} does not exist in the image")]
    UnknownGroup(String),
    #[error("the capability-free workload cannot run as UID or GID 0")]
    Root,
}

/// Resolve identity selectors against `/etc/passwd` and `/etc/group`.
/// Without selectors the image's `sandbox` account is used, then 1000:1000,
/// matching the existing `OpenShell` VM driver.
pub fn resolve_identity(
    passwd: &str,
    group: &str,
    user: &str,
    group_selector: &str,
) -> Result<ResolvedIdentity, IdentityError> {
    let accounts = passwd
        .lines()
        .filter_map(|line| {
            let fields = line.split(':').collect::<Vec<_>>();
            (fields.len() >= 4).then(|| {
                (
                    fields[0].to_string(),
                    fields[2].parse::<u32>().ok(),
                    fields[3].parse::<u32>().ok(),
                )
            })
        })
        .filter_map(|(name, uid, gid)| Some((name, uid?, gid?)))
        .collect::<Vec<_>>();
    let groups = group
        .lines()
        .filter_map(|line| {
            let fields = line.split(':').collect::<Vec<_>>();
            (fields.len() >= 3).then(|| (fields[0].to_string(), fields[2].parse::<u32>().ok()))
        })
        .filter_map(|(name, gid)| Some((name, gid?)))
        .collect::<Vec<_>>();
    let (uid, mut gid, source) = if user.is_empty() {
        accounts
            .iter()
            .find(|(name, _, _)| name == "sandbox")
            .map_or((1000, 1000, "default"), |(_, uid, gid)| {
                (*uid, *gid, "image-sandbox-account")
            })
    } else if let Ok(uid) = user.parse::<u32>() {
        let gid = accounts
            .iter()
            .find(|(_, account_uid, _)| *account_uid == uid)
            .map_or(uid, |(_, _, gid)| *gid);
        (uid, gid, "selector")
    } else {
        let (_, uid, gid) = accounts
            .iter()
            .find(|(name, _, _)| name == user)
            .ok_or_else(|| IdentityError::UnknownUser(user.to_string()))?;
        (*uid, *gid, "selector")
    };
    if !group_selector.is_empty() {
        gid = if let Ok(gid) = group_selector.parse::<u32>() {
            gid
        } else {
            groups
                .iter()
                .find(|(name, _)| name == group_selector)
                .map(|(_, gid)| *gid)
                .ok_or_else(|| IdentityError::UnknownGroup(group_selector.to_string()))?
        };
    }
    if uid == 0 || gid == 0 {
        return Err(IdentityError::Root);
    }
    Ok(ResolvedIdentity {
        uid,
        gid,
        source: format!("node-image:{source}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layer(entries: &[(&str, tar::EntryType, &[u8], Option<&str>)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, entry_type, contents, link) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*entry_type);
            header.set_mode(if *entry_type == tar::EntryType::Directory {
                0o755
            } else {
                0o640
            });
            header.set_uid(0);
            header.set_gid(7);
            header.set_size(contents.len() as u64);
            if let Some(link) = link {
                header.set_link_name(link).unwrap();
            }
            if path.contains("..") {
                // Hostile layers carry paths the tar builder refuses to
                // write; set the raw header name directly.
                let name = &mut header.as_old_mut().name;
                name.fill(0);
                name[..path.len()].copy_from_slice(path.as_bytes());
                header.set_cksum();
                builder.append(&header, *contents).unwrap();
                continue;
            }
            builder.append_data(&mut header, path, *contents).unwrap();
        }
        builder.into_inner().unwrap()
    }

    #[test]
    fn layers_apply_with_whiteouts_opaque_directories_and_ownership() {
        let directory = tempfile::tempdir().unwrap();
        let mut tree = LayerTree::new(directory.path().to_path_buf(), 0);
        tree.apply_tar(
            &layer(&[
                ("etc/", tar::EntryType::Directory, b"", None),
                (
                    "etc/passwd",
                    tar::EntryType::Regular,
                    b"root:x:0:0::/root:/bin/sh\n",
                    None,
                ),
                ("etc/removed", tar::EntryType::Regular, b"gone", None),
                ("opaque/", tar::EntryType::Directory, b"", None),
                ("opaque/old", tar::EntryType::Regular, b"old", None),
            ])[..],
        )
        .unwrap();
        tree.apply_tar(
            &layer(&[
                ("etc/.wh.removed", tar::EntryType::Regular, b"", None),
                ("opaque/.wh..wh..opq", tar::EntryType::Regular, b"", None),
                ("opaque/new", tar::EntryType::Regular, b"new", None),
                ("link", tar::EntryType::Symlink, b"", Some("etc/passwd")),
            ])[..],
        )
        .unwrap();
        let root = directory.path();
        assert!(root.join("etc/passwd").exists());
        assert!(!root.join("etc/removed").exists());
        assert!(!root.join("opaque/old").exists());
        assert!(root.join("opaque/new").exists());
        assert!(!tree.ownership.contains_key("/etc/removed"));
        assert!(!tree.ownership.contains_key("/opaque/old"));
        assert_eq!(
            tree.ownership["/etc/passwd"],
            Ownership {
                uid: 0,
                gid: 7,
                mode: 0o100_640
            }
        );
        assert_eq!(tree.ownership["/link"].mode, 0o120_777);
    }

    #[test]
    fn links_keep_targets_longer_than_the_tar_header_field() {
        let long = format!(
            "opt/{}/lib/site-packages/module.py",
            "pkg-1.0-py_0".repeat(12)
        );
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        builder
            .append_data(&mut header, &long, &b"code"[..])
            .unwrap();
        for (name, kind) in [
            ("hard", tar::EntryType::Link),
            ("soft", tar::EntryType::Symlink),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_size(0);
            builder
                .append_link(&mut header, name, format!("/{long}"))
                .unwrap();
        }
        let directory = tempfile::tempdir().unwrap();
        let mut tree = LayerTree::new(directory.path().to_path_buf(), 0);
        tree.apply_tar(&builder.into_inner().unwrap()[..]).unwrap();
        let root = directory.path();
        assert_eq!(std::fs::read(root.join("hard")).unwrap(), b"code");
        assert_eq!(
            std::fs::read_link(root.join("soft")).unwrap(),
            Path::new(&format!("/{long}"))
        );
    }

    #[test]
    fn layers_cannot_write_outside_the_tree_through_symlinks_or_dot_dot() {
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let mut tree = LayerTree::new(root.clone(), 0);
        tree.apply_tar(
            &layer(&[
                ("escape", tar::EntryType::Symlink, b"", Some("/../../")),
                ("relative", tar::EntryType::Symlink, b"", Some("../../../")),
                ("../outside", tar::EntryType::Regular, b"x", None),
            ])[..],
        )
        .unwrap();
        tree.apply_tar(
            &layer(&[
                ("escape/file", tar::EntryType::Regular, b"x", None),
                ("relative/file2", tar::EntryType::Regular, b"x", None),
            ])[..],
        )
        .unwrap();
        assert!(!outer.path().join("outside").exists());
        assert!(!outer.path().join("file").exists());
        assert!(!outer.path().join("file2").exists());
        assert!(root.join("file").exists());
        assert!(root.join("file2").exists());
    }

    #[test]
    fn identities_resolve_from_image_accounts_and_never_root() {
        let passwd = "root:x:0:0::/root:/bin/sh\nsandbox:x:1500:1600::/sandbox:/bin/sh\napp:x:2000:2001::/:/bin/sh\n";
        let group = "root:x:0:\nstaff:x:50:\n";
        assert_eq!(resolve_identity(passwd, group, "", "").unwrap().uid, 1500);
        assert_eq!(resolve_identity(passwd, group, "", "").unwrap().gid, 1600);
        assert_eq!(
            resolve_identity("", "", "", "").unwrap(),
            ResolvedIdentity {
                uid: 1000,
                gid: 1000,
                source: "node-image:default".into()
            }
        );
        let app = resolve_identity(passwd, group, "app", "staff").unwrap();
        assert_eq!((app.uid, app.gid), (2000, 50));
        assert_eq!(
            resolve_identity(passwd, group, "4242", "").unwrap().gid,
            4242
        );
        assert_eq!(
            resolve_identity(passwd, group, "root", ""),
            Err(IdentityError::Root)
        );
        assert_eq!(
            resolve_identity(passwd, group, "app", "root"),
            Err(IdentityError::Root)
        );
        assert!(matches!(
            resolve_identity(passwd, group, "nobody", ""),
            Err(IdentityError::UnknownUser(_))
        ));
    }

    #[test]
    fn pinned_digests_are_recognized() {
        let digest = format!("sha256:{}", "a".repeat(64));
        assert_eq!(pinned_digest(&format!("registry/x@{digest}")), Some(digest));
        assert_eq!(pinned_digest("registry/x:latest"), None);
    }
}
