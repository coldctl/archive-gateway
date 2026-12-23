//! Read-only object-store adapters. Only completed manifest objects can be read.
use crate::storage::{ArchiveStorage, Materialized, StoredObject};
use anyhow::{Result, anyhow, ensure};
use futures_util::StreamExt;
use object_store::{GetOptions, ObjectStore, path::Path as ObjectPath};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, VecDeque},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteConfig {
    pub provider: Provider,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub limits: Limits,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Provider {
    Gcs(crate::gcs::GcsConfig),
    S3 {
        bucket: String,
        region: String,
        #[serde(default)]
        endpoint: Option<String>,
        #[serde(default)]
        role_auth: bool,
        #[serde(default = "default_access_key_env")]
        access_key_env: String,
        #[serde(default = "default_secret_key_env")]
        secret_key_env: String,
        #[serde(default)]
        session_token_env: Option<String>,
        #[serde(default)]
        allow_http: bool,
    },
    Azure {
        account: String,
        container: String,
        #[serde(default)]
        endpoint: Option<String>,
        #[serde(default)]
        managed_identity: bool,
        #[serde(default)]
        managed_identity_client_id: Option<String>,
        #[serde(default = "default_account_key_env")]
        account_key_env: String,
        #[serde(default)]
        allow_http: bool,
    },
}
#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub download_concurrency: usize,
    pub max_object_bytes: u64,
    pub max_staging_bytes: u64,
    pub max_manifest_bytes: u64,
    pub max_manifests: usize,
    pub max_objects: usize,
    pub timeout_seconds: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            download_concurrency: 4,
            max_object_bytes: 128 * 1024 * 1024,
            max_staging_bytes: 2 * 1024 * 1024 * 1024,
            max_manifest_bytes: 8 * 1024 * 1024,
            max_manifests: 10_000,
            max_objects: 100_000,
            timeout_seconds: 120,
        }
    }
}
fn key_valid(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 1024
        && key
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..")
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b))
}
fn env_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 128
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "invalid credential environment reference"
    );
    Ok(())
}
fn credential(name: &str) -> Result<String> {
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow!("storage credential environment variable missing or empty"))
}
fn endpoint_valid(
    endpoint: &Option<String>,
    allow_http: bool,
    account: Option<&str>,
) -> Result<()> {
    if let Some(endpoint) = endpoint {
        let url = url::Url::parse(endpoint).map_err(|_| anyhow!("invalid storage endpoint"))?;
        let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        ensure!(
            url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && (url.path() == "/"
                    || (loopback && account.is_some_and(|a| url.path() == format!("/{a}"))))
                && (url.scheme() == "https" || (url.scheme() == "http" && allow_http && loopback))
                && (!allow_http || loopback),
            "invalid storage endpoint; HTTP is restricted to explicit loopback emulators"
        );
    } else {
        ensure!(!allow_http, "HTTP requires a loopback endpoint");
    }
    Ok(())
}
fn remote_error(_: impl std::fmt::Debug) -> anyhow::Error {
    anyhow!(
        "remote storage request failed; check credentials, permissions, endpoint and archive availability (details redacted)"
    )
}
impl RemoteConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.prefix.is_empty() || (self.prefix.len() <= 500 && key_valid(&self.prefix)),
            "invalid storage prefix"
        );
        let l = &self.limits;
        ensure!(
            (1..=8).contains(&l.download_concurrency)
                && l.max_object_bytes > 0
                && l.max_object_bytes <= 128 * 1024 * 1024
                && l.max_staging_bytes >= l.max_object_bytes
                && l.max_staging_bytes <= 1024 * 1024 * 1024 * 1024
                && (1..=16 * 1024 * 1024).contains(&l.max_manifest_bytes)
                && (1..=100_000).contains(&l.max_manifests)
                && (1..=1_000_000).contains(&l.max_objects)
                && (1..=600).contains(&l.timeout_seconds),
            "invalid remote storage limits"
        );
        match &self.provider {
            Provider::Gcs(config) => config.validate()?,
            Provider::S3 {
                bucket,
                region,
                endpoint,
                role_auth,
                access_key_env,
                secret_key_env,
                session_token_env,
                allow_http,
            } => {
                ensure!(
                    (3..=63).contains(&bucket.len())
                        && bucket.bytes().all(|b| b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || b"-.".contains(&b))
                        && !region.is_empty()
                        && region
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                    "invalid S3 namespace"
                );
                ensure!(
                    !role_auth
                        || (endpoint.is_none() && !allow_http && session_token_env.is_none()),
                    "role authentication requires the standard HTTPS endpoint and no static session token"
                );
                for name in [access_key_env, secret_key_env]
                    .into_iter()
                    .chain(session_token_env.iter())
                {
                    env_name(name)?;
                }
                endpoint_valid(endpoint, *allow_http, None)?;
            }
            Provider::Azure {
                account,
                container,
                endpoint,
                managed_identity,
                managed_identity_client_id,
                account_key_env,
                allow_http,
            } => {
                ensure!(
                    (3..=24).contains(&account.len())
                        && account
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                        && (3..=63).contains(&container.len())
                        && container
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                        && !container.starts_with('-')
                        && !container.ends_with('-')
                        && !container.contains("--"),
                    "invalid Azure namespace"
                );
                ensure!(
                    !managed_identity || (endpoint.is_none() && !allow_http),
                    "managed identity requires the standard HTTPS endpoint"
                );
                if let Some(id) = managed_identity_client_id {
                    ensure!(
                        *managed_identity && uuid::Uuid::parse_str(id).is_ok(),
                        "invalid managed identity client ID"
                    );
                }
                env_name(account_key_env)?;
                endpoint_valid(endpoint, *allow_http, Some(account))?;
            }
        }
        Ok(())
    }
    pub fn identity(&self) -> Result<String> {
        let mut provider = serde_json::to_value(&self.provider)?;
        let fields = provider.as_object_mut().unwrap();
        for name in [
            "credentials_env",
            "access_key_env",
            "secret_key_env",
            "session_token_env",
            "account_key_env",
            "allow_http",
            "role_auth",
            "managed_identity",
            "managed_identity_client_id",
        ] {
            fields.remove(name);
        }
        Ok(format!(
            "remote:{}",
            serde_json::to_string(&(provider, &self.prefix))?
        ))
    }
    fn key(&self, key: &str) -> Result<ObjectPath> {
        ensure!(key_valid(key), "invalid remote object key");
        let full = if self.prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{}/{key}", self.prefix)
        };
        ensure!(full.len() <= 1024, "remote object key too long");
        ObjectPath::parse(full).map_err(|_| anyhow!("invalid remote object key"))
    }
    /// A validated object store client for this configuration, with the
    /// Gateway's timeouts, retries and credential rules. Lets embedding builds
    /// write to storage of their own (for example audit anchors).
    pub fn object_store(&self) -> Result<Box<dyn ObjectStore>> {
        self.build()
    }
    fn build(&self) -> Result<Box<dyn ObjectStore>> {
        self.validate()?;
        let client = |http| {
            object_store::ClientOptions::new()
                .with_allow_http(http)
                .with_timeout(Duration::from_secs(self.limits.timeout_seconds))
                .with_connect_timeout(Duration::from_secs(10))
        };
        let retry = || object_store::RetryConfig {
            max_retries: 3,
            retry_timeout: Duration::from_secs(30),
            ..Default::default()
        };
        match &self.provider {
            Provider::Gcs(config) => Ok(Box::new(config.build(self.limits.timeout_seconds)?)),
            Provider::S3 {
                bucket,
                region,
                endpoint,
                role_auth,
                access_key_env,
                secret_key_env,
                session_token_env,
                allow_http,
            } => {
                if *role_auth {
                    match (
                        std::env::var("AWS_WEB_IDENTITY_TOKEN_FILE"),
                        std::env::var("AWS_ROLE_ARN"),
                    ) {
                        (
                            Err(std::env::VarError::NotPresent),
                            Err(std::env::VarError::NotPresent),
                        ) => {}
                        (Ok(file), Ok(role)) if !file.is_empty() && !role.is_empty() => {}
                        _ => {
                            return Err(anyhow!(
                                "AWS web identity requires both a token file and role ARN"
                            ));
                        }
                    }
                }
                let mut b = object_store::aws::AmazonS3Builder::new()
                    .with_bucket_name(bucket)
                    .with_region(region)
                    .with_virtual_hosted_style_request(false)
                    .with_client_options(client(*allow_http))
                    .with_retry(retry());
                if let Some(e) = endpoint {
                    b = b.with_endpoint(e);
                }
                if !role_auth {
                    b = b
                        .with_access_key_id(credential(access_key_env)?)
                        .with_secret_access_key(credential(secret_key_env)?);
                    if let Some(e) = session_token_env {
                        b = b.with_token(credential(e)?);
                    }
                }
                Ok(Box::new(b.build().map_err(remote_error)?))
            }
            Provider::Azure {
                account,
                container,
                endpoint,
                managed_identity,
                managed_identity_client_id,
                account_key_env,
                allow_http,
            } => {
                let mut b = object_store::azure::MicrosoftAzureBuilder::new()
                    .with_account(account)
                    .with_container_name(container)
                    .with_client_options(client(*allow_http))
                    .with_retry(retry());
                if let Some(e) = endpoint {
                    b = b.with_endpoint(e.clone());
                }
                if *managed_identity {
                    if let Some(id) = managed_identity_client_id {
                        b = b.with_client_id(id);
                    }
                } else {
                    b = b.with_access_key(credential(account_key_env)?);
                }
                Ok(Box::new(b.build().map_err(remote_error)?))
            }
        }
    }
}

struct Budget {
    used: AtomicU64,
    max: u64,
    directory: tempfile::TempDir,
}
pub(crate) struct Lease {
    budget: Arc<Budget>,
    bytes: u64,
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::SeqCst);
    }
}
pub(crate) struct CachedObject {
    key: String,
    hash: String,
    etag: String,
    file: tempfile::NamedTempFile,
    _lease: Lease,
}
pub struct RemoteStorage {
    pub trust: Option<crate::trust::Trust>,
    runtime: Option<tokio::runtime::Runtime>,
    store: Mutex<Option<Arc<dyn ObjectStore>>>,
    cache: Mutex<VecDeque<Arc<CachedObject>>>,
    flights: [Mutex<()>; 32],
    config: RemoteConfig,
    budget: Arc<Budget>,
}
impl RemoteStorage {
    #[cfg(test)]
    pub(crate) fn clear_cache(&self) {
        self.cache.lock().unwrap().clear();
    }
    #[cfg(test)]
    pub(crate) fn staged_bytes(&self) -> u64 {
        self.budget.used.load(Ordering::SeqCst)
    }
    pub fn new(config: RemoteConfig, state: &Path) -> Result<Self> {
        config.validate()?;
        std::fs::create_dir_all(state)?;
        let directory = tempfile::Builder::new()
            .prefix("remote-")
            .tempdir_in(state)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self {
            trust: None,
            runtime: Some(
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()?,
            ),
            store: Mutex::new(None),
            cache: Mutex::new(VecDeque::new()),
            flights: std::array::from_fn(|_| Mutex::new(())),
            budget: Arc::new(Budget {
                used: AtomicU64::new(0),
                max: config.limits.max_staging_bytes,
                directory,
            }),
            config,
        })
    }
    fn reserve(&self, bytes: u64) -> Result<Lease> {
        self.budget.used.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |used| used.checked_add(bytes).filter(|next| *next <= self.budget.max))
            .map_err(|_| anyhow!("remote staging budget exhausted; narrow the query or retry when downloads finish"))?;
        Ok(Lease {
            budget: self.budget.clone(),
            bytes,
        })
    }
    fn run<T: Send>(&self, work: impl FnOnce() -> Result<T> + Send) -> Result<T> {
        std::thread::scope(|scope| {
            scope
                .spawn(work)
                .join()
                .map_err(|_| anyhow!("remote storage worker failed"))?
        })
    }
    fn store(&self) -> Result<Arc<dyn ObjectStore>> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| anyhow!("storage client lock failed"))?;
        if store.is_none() {
            *store = Some(Arc::from(self.config.build()?));
        }
        Ok(store.as_ref().unwrap().clone())
    }
}
impl Drop for RemoteStorage {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

#[derive(Deserialize)]
struct Manifest {
    format_version: u32,
    job_id: String,
    rows: i64,
    objects: Vec<ManifestEntry>,
}
#[derive(Deserialize)]
struct ManifestEntry {
    object: Receipt,
    rows: i64,
}
#[derive(Deserialize)]
struct Receipt {
    key: String,
    bytes: u64,
    sha256: String,
    /// Present when the agent's destination reported a version identity (R10b).
    #[serde(default)]
    version: Option<String>,
}
/// A recorded version must be a plausible provider identifier. `null` is what
/// S3 reports for unversioned writes and never identifies one immutable version.
fn version_valid(version: &str) -> bool {
    !version.is_empty()
        && version != "null"
        && version.len() <= 1024
        && version.bytes().all(|b| b.is_ascii_graphic())
}
pub(crate) fn parse_manifest(
    bytes: &[u8],
    relative: &str,
    limits: &Limits,
) -> Result<Vec<StoredObject>> {
    let manifest: Manifest =
        serde_json::from_slice(bytes).map_err(|_| anyhow!("invalid archive manifest"))?;
    ensure!(
        (2..=6).contains(&manifest.format_version)
            && uuid::Uuid::parse_str(&manifest.job_id).is_ok()
            && relative == format!("{}/manifest.json", manifest.job_id)
            && manifest.rows >= 0
            && manifest.objects.len() <= limits.max_objects,
        "invalid or unsupported archive manifest"
    );
    let mut keys = BTreeSet::new();
    let mut rows = 0i64;
    let mut result = vec![];
    for entry in manifest.objects {
        let receipt = entry.object;
        ensure!(
            key_valid(&receipt.key)
                && receipt.key.starts_with(&format!("{}/", manifest.job_id))
                && receipt.key.split('/').count() == 2
                && receipt.key.ends_with(".parquet")
                && receipt.bytes > 0
                && receipt.bytes <= limits.max_object_bytes
                && entry.rows >= 0
                && receipt.sha256.len() == 64
                && receipt
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && receipt.version.as_deref().is_none_or(version_valid)
                && keys.insert(receipt.key.clone()),
            "invalid archive object receipt"
        );
        rows = rows
            .checked_add(entry.rows)
            .ok_or_else(|| anyhow!("manifest row overflow"))?;
        result.push(StoredObject {
            provenance: None,
            key: receipt.key,
            size: receipt.bytes,
            modified: match &receipt.version {
                Some(version) => format!(
                    "sha256:{}:rows:{}:version:{version}",
                    receipt.sha256, entry.rows
                ),
                None => format!("sha256:{}:rows:{}", receipt.sha256, entry.rows),
            },
            sha256: Some(receipt.sha256),
            rows: Some(entry.rows),
            version: receipt.version,
        });
    }
    ensure!(rows == manifest.rows, "manifest row total mismatch");
    Ok(result)
}
impl ArchiveStorage for RemoteStorage {
    fn check_selection(&self, bytes: u64) -> Result<()> {
        ensure!(
            bytes <= self.config.limits.max_staging_bytes,
            "selected objects exceed remote staging budget; narrow the query"
        );
        Ok(())
    }
    fn preparation_timeout(&self) -> Option<Duration> {
        Some(Duration::from_secs(self.config.limits.timeout_seconds))
    }

    fn requires_mapping(&self) -> bool {
        true
    }
    fn resolve(&self, _: &str) -> Result<PathBuf> {
        anyhow::bail!("remote reads require a registered manifest receipt")
    }
    fn discover(&self) -> Result<Vec<StoredObject>> {
        self.run(|| {
            self.runtime.as_ref().unwrap().block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(self.config.limits.timeout_seconds),
                    async {
                        let store = self.store()?;
                        let prefix = (!self.config.prefix.is_empty())
                            .then(|| ObjectPath::from(self.config.prefix.clone()));
                        let mut listing = store.list(prefix.as_ref());
                        let mut manifests = vec![];
                        let mut listed = 0usize;
                        while let Some(meta) = listing.next().await {
                            let meta = meta.map_err(remote_error)?;
                            listed += 1;
                            ensure!(
                                listed
                                    <= self.config.limits.max_objects
                                        + self.config.limits.max_manifests,
                                "remote discovery listing limit exceeded"
                            );
                            let full = meta.location.to_string();
                            let relative = if self.config.prefix.is_empty() {
                                full.as_str()
                            } else {
                                full.strip_prefix(&format!("{}/", self.config.prefix))
                                    .ok_or_else(|| anyhow!("listing escaped configured prefix"))?
                            };
                            if relative.ends_with("/manifest.json") {
                                if self.trust.is_some()
                                    && meta.size > self.config.limits.max_manifest_bytes
                                {
                                    tracing::warn!("oversized signed manifest rejected");
                                    continue;
                                }
                                ensure!(
                                    meta.size <= self.config.limits.max_manifest_bytes
                                        && manifests.len() < self.config.limits.max_manifests,
                                    "manifest discovery limit exceeded"
                                );
                                manifests.push((relative.to_owned(), meta));
                            }
                        }
                        let mut objects = vec![];
                        let mut keys = BTreeSet::new();
                        for (relative, meta) in manifests {
                            let fetched = async {
                                let response = store
                                    .get_opts(
                                        &meta.location,
                                        GetOptions {
                                            if_match: meta.e_tag,
                                            ..Default::default()
                                        },
                                    )
                                    .await
                                    .map_err(remote_error)?;
                                ensure!(
                                    response.meta.size == meta.size,
                                    "manifest changed during discovery"
                                );
                                let mut stream = response.into_stream();
                                let mut bytes = Vec::new();
                                while let Some(chunk) = stream.next().await {
                                    let chunk = chunk.map_err(remote_error)?;
                                    ensure!(
                                        (bytes.len() as u64) + (chunk.len() as u64)
                                            <= self.config.limits.max_manifest_bytes,
                                        "manifest exceeds size limit"
                                    );
                                    bytes.extend_from_slice(&chunk);
                                }
                                ensure!(
                                    bytes.len() as u64 == meta.size,
                                    "manifest length mismatch"
                                );
                                Ok::<_, anyhow::Error>(bytes)
                            }
                            .await;
                            let bytes = match fetched {
                                Ok(bytes) => bytes,
                                Err(_) if self.trust.is_some() => {
                                    tracing::warn!("signed archive unavailable during refresh");
                                    continue;
                                }
                                Err(error) => return Err(error),
                            };
                            let provenance = match &self.trust {
                                Some(trust) => match trust.verify(&bytes) {
                                    Ok(p) => Some(p),
                                    Err(_) => {
                                        tracing::warn!("untrusted archive rejected");
                                        continue;
                                    }
                                },
                                None => None,
                            };
                            let parsed =
                                match parse_manifest(&bytes, &relative, &self.config.limits) {
                                    Ok(objects) => objects,
                                    Err(_) if self.trust.is_some() => {
                                        tracing::warn!("invalid signed archive rejected");
                                        continue;
                                    }
                                    Err(error) => return Err(error),
                                };
                            for mut object in parsed {
                                object.provenance = provenance.clone();
                                ensure!(
                                    objects.len() < self.config.limits.max_objects
                                        && keys.insert(object.key.clone()),
                                    "duplicate object or discovery limit exceeded"
                                );
                                objects.push(object);
                            }
                        }
                        objects.sort_by(|a, b| a.key.cmp(&b.key));
                        Ok(objects)
                    },
                )
                .await
                .map_err(|_| anyhow!("remote discovery timed out"))?
            })
        })
    }
    fn materialize_many(&self, objects: &[&StoredObject]) -> Result<Vec<Materialized>> {
        if objects.is_empty() {
            return Ok(vec![]);
        }
        let started = std::time::Instant::now();
        let chunk_size = objects
            .len()
            .div_ceil(self.config.limits.download_concurrency);
        std::thread::scope(|scope| {
            let workers: Vec<_> = objects
                .chunks(chunk_size)
                .map(|chunk| {
                    scope.spawn(move || {
                        chunk
                            .iter()
                            .map(|object| {
                                ensure!(
                                    started.elapsed()
                                        < Duration::from_secs(self.config.limits.timeout_seconds),
                                    "remote query preparation timed out"
                                );
                                self.materialize(object)
                            })
                            .collect::<Result<Vec<_>>>()
                    })
                })
                .collect();
            let mut result = Vec::with_capacity(objects.len());
            for worker in workers {
                result.extend(
                    worker
                        .join()
                        .map_err(|_| anyhow!("remote preparation worker failed"))??,
                );
            }
            ensure!(
                started.elapsed() < Duration::from_secs(self.config.limits.timeout_seconds),
                "remote query preparation timed out"
            );
            Ok(result)
        })
    }
    fn materialize(&self, object: &StoredObject) -> Result<Materialized> {
        ensure!(
            object.size > 0 && object.size <= self.config.limits.max_object_bytes,
            "remote object exceeds size limit"
        );
        let hash = object
            .sha256
            .as_ref()
            .ok_or_else(|| anyhow!("remote object has no manifest checksum"))?;
        // Striped single-flight locks bound bookkeeping independently of object count.
        let stripe = object
            .key
            .bytes()
            .fold(0usize, |n, b| n.wrapping_mul(31).wrapping_add(b as usize))
            % self.flights.len();
        let _flight = self.flights[stripe]
            .lock()
            .map_err(|_| anyhow!("cache lock failed"))?;
        let cached = {
            let cache = self
                .cache
                .lock()
                .map_err(|_| anyhow!("cache lock failed"))?;
            cache
                .iter()
                .find(|c| c.key == object.key && c.hash == *hash && c._lease.bytes == object.size)
                .cloned()
        };
        if let Some(cached) = cached {
            let meta = self.run(|| {
                self.runtime.as_ref().unwrap().block_on(async {
                    tokio::time::timeout(
                        Duration::from_secs(self.config.limits.timeout_seconds),
                        self.store()?.get_opts(
                            &self.config.key(&object.key)?,
                            GetOptions {
                                head: true,
                                version: object.version.clone(),
                                ..Default::default()
                            },
                        ),
                    )
                    .await
                    .map_err(|_| anyhow!("remote version check timed out"))?
                    .map_err(remote_error)
                    .map(|response| response.meta)
                })
            })?;
            if meta.e_tag.as_ref() == Some(&cached.etag) && meta.size == object.size {
                // Local cache state is private; also detect accidental local corruption.
                let mut file = std::fs::File::open(cached.file.path())?;
                ensure!(
                    file.metadata()?.len() == object.size,
                    "cached object size mismatch"
                );
                let mut digest = Sha256::new();
                let mut buffer = [0u8; 65536];
                let mut bytes = 0u64;
                loop {
                    let count = file.read(&mut buffer)?;
                    if count == 0 {
                        break;
                    }
                    bytes += count as u64;
                    ensure!(bytes <= object.size, "cached object exceeds manifest size");
                    digest.update(&buffer[..count]);
                }
                ensure!(
                    bytes == object.size && format!("{:x}", digest.finalize()) == *hash,
                    "cached object checksum mismatch"
                );
                let mut cache = self
                    .cache
                    .lock()
                    .map_err(|_| anyhow!("cache lock failed"))?;
                cache.retain(|c| !Arc::ptr_eq(c, &cached));
                while cache.len() >= 256 {
                    cache.pop_front();
                }
                cache.push_back(cached.clone());
                return Ok(Materialized {
                    path: cached.file.path().to_owned(),
                    _temporary: None,
                    _lease: None,
                    _cached: Some(cached),
                });
            }
            self.cache
                .lock()
                .map_err(|_| anyhow!("cache lock failed"))?
                .retain(|c| !Arc::ptr_eq(c, &cached));
        }
        let lease = {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| anyhow!("cache lock failed"))?;
            // Evict only idle entries. Active responses continue to own their leases.
            while self
                .budget
                .used
                .load(Ordering::SeqCst)
                .saturating_add(object.size)
                > self.budget.max
            {
                if let Some(i) = cache.iter().position(|c| Arc::strong_count(c) == 1) {
                    cache.remove(i);
                } else {
                    break;
                }
            }
            self.reserve(object.size)?
        };
        let mut temporary = tempfile::Builder::new()
            .prefix("object-")
            .suffix(".parquet")
            .tempfile_in(self.budget.directory.path())?;
        let etag = self.run(|| {
            self.runtime.as_ref().unwrap().block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(self.config.limits.timeout_seconds),
                    async {
                        // Read the version the agent verified, not whatever is at the key now.
                        let response = self
                            .store()?
                            .get_opts(
                                &self.config.key(&object.key)?,
                                GetOptions {
                                    version: object.version.clone(),
                                    ..Default::default()
                                },
                            )
                            .await
                            .map_err(remote_error)?;
                        ensure!(
                            response.meta.size == object.size,
                            "remote object size mismatch"
                        );
                        ensure!(
                            object.version.is_none()
                                || response.meta.version.is_none()
                                || response.meta.version == object.version,
                            "remote object version mismatch"
                        );
                        let etag = response.meta.e_tag.clone();
                        let mut stream = response.into_stream();
                        let mut count = 0u64;
                        let mut digest = Sha256::new();
                        while let Some(chunk) = stream.next().await {
                            let chunk = chunk.map_err(remote_error)?;
                            count = count
                                .checked_add(chunk.len() as u64)
                                .ok_or_else(|| anyhow!("object size overflow"))?;
                            ensure!(count <= object.size, "remote object exceeds manifest size");
                            digest.update(&chunk);
                            temporary.write_all(&chunk)?;
                        }
                        ensure!(
                            count == object.size && &format!("{:x}", digest.finalize()) == hash,
                            "remote object checksum mismatch"
                        );
                        temporary.flush()?;
                        Ok(etag)
                    },
                )
                .await
                .map_err(|_| anyhow!("remote download timed out"))?
            })
        })?;
        if let Some(etag) = etag {
            let cached = Arc::new(CachedObject {
                key: object.key.clone(),
                hash: hash.clone(),
                etag,
                file: temporary,
                _lease: lease,
            });
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| anyhow!("cache lock failed"))?;
            while cache.len() >= 256 {
                cache.pop_front();
            }
            cache.push_back(cached.clone());
            return Ok(Materialized {
                path: cached.file.path().to_owned(),
                _temporary: None,
                _lease: None,
                _cached: Some(cached),
            });
        }
        Ok(Materialized {
            _cached: None,
            path: temporary.path().to_owned(),
            _temporary: Some(temporary),
            _lease: Some(lease),
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;
    fn memory() -> RemoteStorage {
        let mut config = config(true);
        config.limits.max_object_bytes = 128;
        config.limits.max_staging_bytes = 128;
        let storage = RemoteStorage::new(config, &std::env::temp_dir()).unwrap();
        *storage.store.lock().unwrap() = Some(Arc::new(object_store::memory::InMemory::new()));
        storage
    }
    fn put_memory(storage: &RemoteStorage, key: &str, bytes: Vec<u8>) -> StoredObject {
        let object = StoredObject {
            provenance: None,
            key: key.into(),
            size: bytes.len() as u64,
            modified: String::new(),
            sha256: Some(format!("{:x}", Sha256::digest(&bytes))),
            rows: Some(1),
            version: None,
        };
        storage
            .run(|| {
                storage.runtime.as_ref().unwrap().block_on(async {
                    storage
                        .store()?
                        .put(&storage.config.key(key)?, bytes.into())
                        .await?;
                    Ok(())
                })
            })
            .unwrap();
        object
    }
    #[test]
    fn trusted_remote_discovery_isolates_tampered_and_misplaced_manifests() {
        let mut storage = memory();
        let dataset = uuid::Uuid::new_v4().to_string();
        for index in 0..3 {
            let job = uuid::Uuid::new_v4().to_string();
            let key = format!("{job}/batch-00000001.parquet");
            let receipt = put_memory(&storage, &key, vec![1; 32]);
            let (trust, bytes) = crate::trust::tests::signed(json!({
                "format_version":2, "job_id":job, "plan":{"policy":{"id":dataset}},
                "rows":1, "objects":[{"object":{"key":key,"bytes":32,"sha256":receipt.sha256},"rows":1}]
            }));
            storage.trust = Some(trust);
            let mut manifest: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            if index == 1 {
                manifest["rows"] = 9.into();
            }
            let location = if index == 2 {
                format!("{}/manifest.json", uuid::Uuid::new_v4())
            } else {
                format!("{job}/manifest.json")
            };
            put_memory(&storage, &location, serde_json::to_vec(&manifest).unwrap());
        }
        let objects = storage.discover().unwrap();
        assert_eq!(objects.len(), 1);
        let provenance = objects[0].provenance.as_ref().unwrap();
        assert_eq!(provenance.tenant, "administrator-owned");
        assert_eq!(provenance.dataset, dataset);
        let materialized = storage.materialize(&objects[0]).unwrap();
        assert_eq!(std::fs::read(&materialized.path).unwrap(), vec![1; 32]);
    }
    #[test]
    fn parallel_preparation_preserves_order_and_rejects_corruption() {
        let storage = memory();
        let objects: Vec<_> = (0..3)
            .map(|n| put_memory(&storage, &format!("{n}.parquet"), vec![n; 32]))
            .collect();
        let references: Vec<_> = objects.iter().collect();
        let materialized = storage.materialize_many(&references).unwrap();
        for (n, item) in materialized.iter().enumerate() {
            assert_eq!(std::fs::read(&item.path).unwrap(), vec![n as u8; 32]);
        }
        std::fs::write(&materialized[1].path, vec![9; 32]).unwrap();
        assert!(storage.materialize_many(&references).is_err());
        drop(materialized);
        storage.clear_cache();
        assert_eq!(storage.staged_bytes(), 0);
    }
    #[test]
    fn cache_reuses_verified_files_and_detects_remote_and_local_corruption() {
        let storage = memory();
        let object = put_memory(&storage, "a.parquet", vec![1; 64]);
        let first = storage.materialize(&object).unwrap();
        let second = storage.materialize(&object).unwrap();
        assert_eq!(first.path, second.path);
        assert_eq!(storage.staged_bytes(), 64);
        std::fs::write(&first.path, vec![2; 64]).unwrap();
        assert!(
            storage
                .materialize(&object)
                .err()
                .unwrap()
                .to_string()
                .contains("cached object checksum")
        );
    }
    #[test]
    fn cache_rejects_replaced_and_deleted_remote_objects() {
        let storage = memory();
        let object = put_memory(&storage, "a.parquet", vec![1; 64]);
        drop(storage.materialize(&object).unwrap());
        put_memory(&storage, "a.parquet", vec![2; 64]);
        assert!(storage.materialize(&object).is_err());
        assert_eq!(storage.staged_bytes(), 0);
        let object = put_memory(&storage, "b.parquet", vec![3; 64]);
        drop(storage.materialize(&object).unwrap());
        storage
            .run(|| {
                storage.runtime.as_ref().unwrap().block_on(async {
                    storage
                        .store()?
                        .delete(&storage.config.key("b.parquet")?)
                        .await?;
                    Ok(())
                })
            })
            .unwrap();
        assert!(storage.materialize(&object).is_err());
    }
    #[test]
    fn concurrent_readers_share_one_verified_file() {
        let storage = memory();
        let object = put_memory(&storage, "a.parquet", vec![1; 64]);
        let barrier = std::sync::Barrier::new(8);
        let paths = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        storage.materialize(&object).unwrap().path
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert!(paths.iter().all(|p| p == &paths[0]));
        assert_eq!(storage.staged_bytes(), 64);
    }
    #[tokio::test]
    async fn shutdown_inside_async_context_cleans_idle_cache() {
        let storage = memory();
        let object = put_memory(&storage, "a.parquet", vec![1; 64]);
        let path = storage.materialize(&object).unwrap().path;
        assert!(path.exists());
        drop(storage);
        assert!(!path.exists());
    }
    #[test]
    fn cache_evicts_idle_files_but_keeps_active_readers_within_budget() {
        let storage = memory();
        let a = put_memory(&storage, "a.parquet", vec![1; 64]);
        let b = put_memory(&storage, "b.parquet", vec![2; 64]);
        let c = put_memory(&storage, "c.parquet", vec![3; 64]);
        let pinned = storage.materialize(&a).unwrap();
        let idle = storage.materialize(&b).unwrap().path;
        let third = storage.materialize(&c).unwrap();
        assert!(pinned.path.exists());
        assert!(!idle.exists());
        assert_eq!(storage.staged_bytes(), 128);
        assert!(storage.materialize(&b).is_err());
        drop(pinned);
        assert!(storage.materialize(&b).is_ok());
        assert!(third.path.exists());
    }
    pub(crate) fn config(azure: bool) -> RemoteConfig {
        let provider = if azure {
            Provider::Azure {
                managed_identity: false,
                managed_identity_client_id: None,
                account: "coldctltest".into(),
                container: "coldctl-test".into(),
                endpoint: Some(
                    std::env::var("COLDCTL_TEST_AZURE_ENDPOINT")
                        .unwrap_or("http://127.0.0.1:11000/coldctltest".into()),
                ),
                account_key_env: "AZURE_STORAGE_ACCOUNT_KEY".into(),
                allow_http: true,
            }
        } else {
            Provider::S3 {
                role_auth: false,
                bucket: "coldctl-test".into(),
                region: "us-east-1".into(),
                endpoint: Some(
                    std::env::var("COLDCTL_TEST_S3_ENDPOINT")
                        .unwrap_or("http://127.0.0.1:19000".into()),
                ),
                access_key_env: "AWS_ACCESS_KEY_ID".into(),
                secret_key_env: "AWS_SECRET_ACCESS_KEY".into(),
                session_token_env: None,
                allow_http: true,
            }
        };
        RemoteConfig {
            provider,
            prefix: format!("gateway-tests/{}", uuid::Uuid::new_v4()),
            limits: Limits::default(),
        }
    }
    pub(crate) async fn put(config: &RemoteConfig, key: &str, bytes: Vec<u8>) {
        config
            .build()
            .unwrap()
            .put(&config.key(key).unwrap(), bytes.into())
            .await
            .unwrap();
    }
    /// In-memory store with S3-like object versioning: every write keeps its own
    /// version, readable by version even after the key is overwritten.
    #[derive(Debug, Default)]
    struct Versioned {
        inner: object_store::memory::InMemory,
        versions: Mutex<std::collections::HashMap<(String, String), bytes::Bytes>>,
        next: AtomicU64,
    }
    impl std::fmt::Display for Versioned {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Versioned")
        }
    }
    #[async_trait::async_trait]
    impl ObjectStore for Versioned {
        async fn put_opts(
            &self,
            location: &object_store::path::Path,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> object_store::Result<object_store::PutResult> {
            let bytes = bytes::Bytes::from(payload.clone());
            self.inner.put_opts(location, payload, opts).await?;
            let version = (self.next.fetch_add(1, Ordering::SeqCst) + 1).to_string();
            self.versions
                .lock()
                .unwrap()
                .insert((location.to_string(), version.clone()), bytes);
            Ok(object_store::PutResult {
                e_tag: Some(format!("etag-{version}")),
                version: Some(version),
            })
        }
        async fn put_multipart_opts(
            &self,
            location: &object_store::path::Path,
            opts: object_store::PutMultipartOptions,
        ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
            self.inner.put_multipart_opts(location, opts).await
        }
        async fn get_opts(
            &self,
            location: &object_store::path::Path,
            options: GetOptions,
        ) -> object_store::Result<object_store::GetResult> {
            let Some(version) = options.version.clone() else {
                return self.inner.get_opts(location, options).await;
            };
            let bytes = self
                .versions
                .lock()
                .unwrap()
                .get(&(location.to_string(), version.clone()))
                .cloned()
                .ok_or_else(|| object_store::Error::NotFound {
                    path: location.to_string(),
                    source: "no such version".into(),
                })?;
            let size = bytes.len() as u64;
            let body = if options.head {
                bytes::Bytes::new()
            } else {
                bytes
            };
            Ok(object_store::GetResult {
                payload: object_store::GetResultPayload::Stream(
                    futures_util::stream::once(async move { Ok(body) }).boxed(),
                ),
                meta: object_store::ObjectMeta {
                    location: location.clone(),
                    last_modified: Default::default(),
                    size,
                    e_tag: Some(format!("etag-{version}")),
                    version: Some(version),
                },
                range: 0..size,
                attributes: Default::default(),
            })
        }
        async fn delete(&self, location: &object_store::path::Path) -> object_store::Result<()> {
            self.inner.delete(location).await
        }
        fn list(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> futures_util::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.inner.list(prefix)
        }
        async fn list_with_delimiter(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> object_store::Result<object_store::ListResult> {
            self.inner.list_with_delimiter(prefix).await
        }
        async fn copy(
            &self,
            from: &object_store::path::Path,
            to: &object_store::path::Path,
        ) -> object_store::Result<()> {
            self.inner.copy(from, to).await
        }
        async fn copy_if_not_exists(
            &self,
            from: &object_store::path::Path,
            to: &object_store::path::Path,
        ) -> object_store::Result<()> {
            self.inner.copy_if_not_exists(from, to).await
        }
    }
    #[test]
    fn reads_fetch_the_recorded_version_not_the_current_key() {
        let mut config = config(true);
        config.limits.max_object_bytes = 128;
        config.limits.max_staging_bytes = 128;
        let storage = RemoteStorage::new(config, &std::env::temp_dir()).unwrap();
        let store = Arc::new(Versioned::default());
        *storage.store.lock().unwrap() = Some(store.clone());
        let job = uuid::Uuid::new_v4();
        let key = format!("{job}/batch-00000001.parquet");
        let location = storage.config.key(&key).unwrap();
        let put = |bytes: &'static [u8]| {
            storage.runtime.as_ref().unwrap().block_on(async {
                store
                    .put(&location, bytes.to_vec().into())
                    .await
                    .unwrap()
                    .version
                    .unwrap()
            })
        };
        let recorded = put(b"verified archive bytes");
        let mut object = StoredObject {
            provenance: None,
            key: key.clone(),
            size: 22,
            modified: String::new(),
            sha256: Some(format!("{:x}", Sha256::digest(b"verified archive bytes"))),
            rows: Some(1),
            version: Some(recorded.clone()),
        };
        // Someone overwrites the key after the agent verified and deleted source rows.
        put(b"replacement content!!!");
        for _ in 0..2 {
            // The second read exercises the cache revalidation path.
            let materialized = storage.materialize(&object).unwrap();
            assert_eq!(
                std::fs::read(&materialized.path).unwrap(),
                b"verified archive bytes"
            );
        }
        // Without the recorded version the replacement is caught, not served.
        object.version = None;
        assert!(storage.materialize(&object).is_err());
        object.version = Some("404".into());
        assert!(storage.materialize(&object).is_err());
        // Manifests carry the version; unusable identifiers are refused.
        let manifest = |version: serde_json::Value| {
            serde_json::to_vec(&json!({"format_version":2, "job_id":job, "rows":1,
                "objects":[{"object":{"key":key,"bytes":22,"sha256":"a".repeat(64),"version":version},"rows":1}]}))
            .unwrap()
        };
        let location = format!("{job}/manifest.json");
        let parsed = parse_manifest(
            &manifest(json!(recorded)),
            &location,
            &storage.config.limits,
        )
        .unwrap();
        assert_eq!(parsed[0].version.as_deref(), Some(recorded.as_str()));
        assert!(
            parsed[0]
                .modified
                .ends_with(&format!(":version:{recorded}"))
        );
        assert!(
            parse_manifest(&manifest(json!(null)), &location, &storage.config.limits).unwrap()[0]
                .version
                .is_none()
        );
        for bad in [
            json!("null"),
            json!(""),
            json!("a b"),
            json!("x".repeat(1025)),
        ] {
            assert!(parse_manifest(&manifest(bad), &location, &storage.config.limits).is_err());
        }
    }
    #[test]
    fn manifest_boundaries_and_configuration_are_fail_closed() {
        let mut config = config(true);
        config.validate().unwrap();
        let job = uuid::Uuid::new_v4().to_string();
        let key = format!("{job}/part.parquet");
        let mut manifest = json!({"format_version":4, "job_id":job, "rows":1,
            "plan":{"destination_config":{"endpoint":"https://untrusted.invalid"}},
            "objects":[{"object":{"key":key,"bytes":7,"sha256":"a".repeat(64)},"rows":1}]});
        let location = format!("{job}/manifest.json");
        let parse = |m: &serde_json::Value| {
            parse_manifest(&serde_json::to_vec(m).unwrap(), &location, &config.limits)
        };
        assert!(parse(&manifest).is_ok()); // Embedded destinations never affect the configured namespace.
        // Formats 5 and 6 (SQL Server and Oracle text archives) share the format 2/3
        // object contract.
        for version in 2..=6 {
            manifest["format_version"] = json!(version);
            assert!(parse(&manifest).is_ok(), "format {version}");
        }
        for version in [0, 1, 7] {
            manifest["format_version"] = json!(version);
            assert!(parse(&manifest).is_err(), "format {version}");
        }
        manifest["format_version"] = json!(4);
        for key in [
            "../outside.parquet",
            "other/part.parquet",
            "/absolute.parquet",
            "s3://bucket/file",
            "wrong\\file.parquet",
        ] {
            manifest["objects"][0]["object"]["key"] = json!(key);
            assert!(parse(&manifest).is_err());
        }
        manifest["objects"][0]["object"]["key"] = json!(key);
        manifest["rows"] = json!(2);
        assert!(parse(&manifest).is_err());
        manifest["rows"] = json!(1);
        let original = manifest.clone();
        manifest["objects"][0]["object"]["sha256"] = json!("invalid");
        assert!(parse(&manifest).is_err());
        manifest = original.clone();
        manifest["objects"][0]["object"]["bytes"] = json!(config.limits.max_object_bytes + 1);
        assert!(parse(&manifest).is_err());
        manifest = original.clone();
        manifest["objects"]
            .as_array_mut()
            .unwrap()
            .push(original["objects"][0].clone());
        manifest["rows"] = json!(2);
        assert!(parse(&manifest).is_err());
        manifest = original;
        manifest["format_version"] = json!(99);
        assert!(parse(&manifest).is_err());
        if let Provider::Azure { endpoint, .. } = &mut config.provider {
            *endpoint = Some("http://external.invalid".into());
        }
        assert!(config.validate().is_err());
    }
    #[test]
    fn example_configs_parse_and_namespaces_exclude_credential_references() {
        for text in [
            include_str!("../coldctl.s3.example.toml"),
            include_str!("../coldctl.azure.example.toml"),
            include_str!("../coldctl.gcs.example.toml"),
        ] {
            let config: crate::config::Config = toml::from_str(text).unwrap();
            let remote = config.remote.unwrap();
            remote.validate().unwrap();
            let identity = remote.identity().unwrap();
            assert!(!identity.contains("AWS_ACCESS_KEY_ID"));
            assert!(!identity.contains("AZURE_STORAGE_ACCOUNT_KEY"));
        }
    }
    #[test]
    fn staging_budget_is_shared_and_released() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(false);
        config.limits.max_staging_bytes = 10;
        config.limits.max_object_bytes = 10;
        let store = RemoteStorage::new(config, dir.path()).unwrap();
        let lease = store.reserve(8).unwrap();
        assert!(store.reserve(3).is_err());
        drop(lease);
        assert!(store.reserve(10).is_ok());
    }
    #[test]
    fn gcs_namespace_binds_bucket_and_prefix_but_not_credential_references() {
        let mut config: RemoteConfig = serde_json::from_value(serde_json::json!({
            "prefix":"archives", "provider":{"kind":"gcs","bucket":"coldctl-test","credentials_env":"FIRST_GCS_CREDENTIALS"}
        })).unwrap();
        config.validate().unwrap();
        let original = config.identity().unwrap();
        assert!(!original.contains("FIRST_GCS_CREDENTIALS"));
        if let Provider::Gcs(c) = &mut config.provider {
            c.credentials_env = Some("ROTATED_GCS_CREDENTIALS".into());
        }
        assert_eq!(config.identity().unwrap(), original);
        if let Provider::Gcs(c) = &mut config.provider {
            c.bucket = "different-bucket".into();
        }
        assert_ne!(config.identity().unwrap(), original);
    }
}

fn default_access_key_env() -> String {
    "AWS_ACCESS_KEY_ID".into()
}

fn default_secret_key_env() -> String {
    "AWS_SECRET_ACCESS_KEY".into()
}

fn default_account_key_env() -> String {
    "AZURE_STORAGE_ACCOUNT_KEY".into()
}

#[cfg(test)]
mod cloud_auth_tests {
    use super::*;
    #[test]
    fn cloud_auth_preserves_namespace_and_rejects_custom_endpoints() {
        for (kind, flag, namespace) in [
            (
                "s3",
                "role_auth",
                serde_json::json!({"bucket":"fixture-bucket", "region":"us-east-1"}),
            ),
            (
                "azure",
                "managed_identity",
                serde_json::json!({"account":"fixtureaccount", "container":"archives"}),
            ),
        ] {
            let mut provider = namespace;
            provider["kind"] = kind.into();
            let original: RemoteConfig =
                serde_json::from_value(serde_json::json!({"provider":provider})).unwrap();
            original.validate().unwrap();
            provider[flag] = true.into();
            let cloud: RemoteConfig =
                serde_json::from_value(serde_json::json!({"provider":provider})).unwrap();
            cloud.validate().unwrap();
            assert_eq!(original.identity().unwrap(), cloud.identity().unwrap());
            // No static credential variable is needed to construct the SDK client.
            cloud.build().unwrap();
            provider["endpoint"] = "https://untrusted.example".into();
            let invalid: RemoteConfig =
                serde_json::from_value(serde_json::json!({"provider":provider})).unwrap();
            assert!(invalid.validate().is_err());
        }
    }
    #[test]
    fn azure_user_identity_requires_managed_identity_mode_and_uuid() {
        for (enabled, id) in [
            (false, "00000000-0000-0000-0000-000000000001"),
            (true, "invalid"),
        ] {
            let config: RemoteConfig = serde_json::from_value(serde_json::json!({"provider":{
                "kind":"azure","account":"fixtureaccount","container":"archives",
                "managed_identity":enabled,"managed_identity_client_id":id
            }}))
            .unwrap();
            assert!(config.validate().is_err());
        }
    }
}
