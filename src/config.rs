use anyhow::{Result, ensure};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub storage: PathBuf,
    pub remote: Option<crate::remote::RemoteConfig>,
    pub layout_file: Option<PathBuf>,
    pub state_dir: PathBuf,
    pub server: Server,
    pub query: Query,
    pub users: Vec<User>,
    pub trust: Option<crate::trust::Trust>,
    pub oidc: Option<crate::oidc::OidcConfig>,
    pub alerts: crate::monitoring::AlertConfig,
}
#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Server {
    pub listen: String,
}
#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Query {
    pub memory_limit: String,
    pub threads: usize,
    pub timeout_seconds: u64,
    pub max_result_rows: usize,
    pub concurrency: usize,
    pub max_export_rows: usize,
    pub max_export_bytes: u64,
    pub export_ttl_seconds: u64,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub name: String,
    pub token_env: String,
    pub tenants: Vec<String>,
    #[serde(default)]
    pub admin: bool,
    #[serde(default)]
    pub grants: Option<Vec<crate::auth::Grant>>,
}
impl Default for Server {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8080".into(),
        }
    }
}
impl Default for Query {
    fn default() -> Self {
        Self {
            memory_limit: "512MB".into(),
            threads: 2,
            timeout_seconds: 60,
            max_result_rows: 1000,
            concurrency: 2,
            max_export_rows: 1_000_000,
            max_export_bytes: 1_073_741_824,
            export_ttl_seconds: 3600,
        }
    }
}
impl Default for Config {
    fn default() -> Self {
        Self {
            storage: "archive".into(),
            remote: None,
            layout_file: None,
            state_dir: ".coldctl-gateway".into(),
            server: Server::default(),
            query: Query::default(),
            users: vec![],
            trust: None,
            oidc: None,
            alerts: Default::default(),
        }
    }
}
impl Config {
    pub fn layout(&self) -> Option<PathBuf> {
        if self.trust.is_some() {
            return None;
        }
        self.layout_file.clone().or_else(|| {
            let path = self.storage.join("gateway-layout.json");
            (self.remote.is_none() && path.exists()).then_some(path)
        })
    }
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let config = match path {
            Some(p) => toml::from_str(&std::fs::read_to_string(p)?)?,
            None => Self::default(),
        };
        Ok(config)
    }
    pub fn validate(&self) -> Result<()> {
        if let Some(oidc) = &self.oidc {
            oidc.validate()?;
        }
        if let Some(trust) = &self.trust {
            trust.validate()?;
            ensure!(
                self.layout_file.is_none(),
                "trusted discovery cannot use a layout mapping"
            );
            ensure!(
                self.users.iter().all(|u| u.grants.is_some()),
                "trusted mode requires explicit dataset and column grants for every user"
            );
        }
        self.alerts.validate()?;
        self.server.listen.parse::<std::net::SocketAddr>()?;
        let q = &self.query;
        ensure!(
            q.threads > 0 && q.threads <= 64 && q.concurrency > 0 && q.concurrency <= 32,
            "invalid worker limits"
        );
        ensure!(
            (1..=3600).contains(&q.timeout_seconds) && (1..=10000).contains(&q.max_result_rows),
            "invalid query limits"
        );
        ensure!(
            q.max_export_rows > 0 && q.max_export_bytes > 0 && q.export_ttl_seconds > 0,
            "invalid export limits"
        );
        ensure!(
            q.memory_limit.len() <= 32
                && q.memory_limit
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.'),
            "invalid memory limit"
        );
        let split = q
            .memory_limit
            .find(|c: char| c.is_ascii_alphabetic())
            .ok_or_else(|| anyhow::anyhow!("memory limit needs a unit"))?;
        let amount: f64 = q.memory_limit[..split]
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid memory limit amount"))?;
        ensure!(
            amount.is_finite()
                && amount > 0.0
                && ["B", "KB", "MB", "GB", "TB", "KIB", "MIB", "GIB", "TIB"]
                    .contains(&q.memory_limit[split..].to_ascii_uppercase().as_str()),
            "invalid memory limit amount or unit"
        );
        if let Some(remote) = &self.remote {
            remote.validate()?;
            ensure!(
                self.trust.is_some() || self.layout_file.as_ref().is_some_and(|p| p.is_file()),
                "remote storage requires a trusted local layout_file"
            );
            return Ok(());
        }
        ensure!(self.storage.is_dir(), "storage directory does not exist");
        let root = std::fs::canonicalize(&self.storage)?;
        let mut state = std::path::absolute(&self.state_dir)?;
        let mut suffix = Vec::new();
        while !state.exists() {
            suffix.push(
                state
                    .file_name()
                    .ok_or_else(|| anyhow::anyhow!("invalid state directory"))?
                    .to_owned(),
            );
            ensure!(state.pop(), "cannot resolve state directory");
        }
        state = state.canonicalize()?;
        for part in suffix.into_iter().rev() {
            state.push(part);
        }
        ensure!(
            !state.starts_with(&root),
            "state directory must be outside archive storage"
        );
        Ok(())
    }
}
