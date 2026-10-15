//! Read-only object-store adapters. Only completed manifest objects can be read.
use crate::storage::{ArchiveStorage, Materialized, StoredObject};
use anyhow::{Result, anyhow, ensure};
use futures_util::StreamExt;
use object_store::{GetOptions, ObjectStore, path::Path as ObjectPath};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc,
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
            l.max_object_bytes > 0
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
pub struct RemoteStorage {
    config: RemoteConfig,
    budget: Arc<Budget>,
}
impl RemoteStorage {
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
    fn runtime() -> Result<tokio::runtime::Runtime> {
        Ok(tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?)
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
}
fn parse_manifest(
    bytes: &[u8],
    relative: &str,
    config: &RemoteConfig,
) -> Result<Vec<StoredObject>> {
    let manifest: Manifest =
        serde_json::from_slice(bytes).map_err(|_| anyhow!("invalid archive manifest"))?;
    ensure!(
        (2..=4).contains(&manifest.format_version)
            && uuid::Uuid::parse_str(&manifest.job_id).is_ok()
            && relative == format!("{}/manifest.json", manifest.job_id)
            && manifest.rows >= 0
            && manifest.objects.len() <= config.limits.max_objects,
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
                && receipt.bytes <= config.limits.max_object_bytes
                && entry.rows >= 0
                && receipt.sha256.len() == 64
                && receipt
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && keys.insert(receipt.key.clone()),
            "invalid archive object receipt"
        );
        rows = rows
            .checked_add(entry.rows)
            .ok_or_else(|| anyhow!("manifest row overflow"))?;
        result.push(StoredObject {
            key: receipt.key,
            size: receipt.bytes,
            modified: format!("sha256:{}:rows:{}", receipt.sha256, entry.rows),
            sha256: Some(receipt.sha256),
            rows: Some(entry.rows),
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
            Self::runtime()?.block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(self.config.limits.timeout_seconds),
                    async {
                        let store = self.config.build()?;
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
                            ensure!(bytes.len() as u64 == meta.size, "manifest length mismatch");
                            for object in parse_manifest(&bytes, &relative, &self.config)? {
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
    fn materialize(&self, object: &StoredObject) -> Result<Materialized> {
        ensure!(
            object.size > 0 && object.size <= self.config.limits.max_object_bytes,
            "remote object exceeds size limit"
        );
        let hash = object
            .sha256
            .as_ref()
            .ok_or_else(|| anyhow!("remote object has no manifest checksum"))?;
        let lease = self.reserve(object.size)?;
        let mut temporary = tempfile::Builder::new()
            .prefix("object-")
            .suffix(".parquet")
            .tempfile_in(self.budget.directory.path())?;
        self.run(|| {
            Self::runtime()?.block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(self.config.limits.timeout_seconds),
                    async {
                        let response = self
                            .config
                            .build()?
                            .get(&self.config.key(&object.key)?)
                            .await
                            .map_err(remote_error)?;
                        ensure!(
                            response.meta.size == object.size,
                            "remote object size mismatch"
                        );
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
                        Ok(())
                    },
                )
                .await
                .map_err(|_| anyhow!("remote download timed out"))?
            })
        })?;
        Ok(Materialized {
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
            parse_manifest(&serde_json::to_vec(m).unwrap(), &location, &config)
        };
        assert!(parse(&manifest).is_ok()); // Embedded destinations never affect the configured namespace.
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
