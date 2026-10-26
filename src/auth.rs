use crate::config::User;
use anyhow::{Result, ensure};
use axum::http::HeaderMap;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

#[derive(Clone)]
pub struct Principal {
    pub name: String,
    pub tenants: Vec<String>,
    pub admin: bool,
    pub grants: Option<Vec<Grant>>,
    pub expires_at: Option<i64>,
}
#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub tenant: String,
    pub dataset: String,
    pub columns: Vec<String>,
}
impl Principal {
    pub fn active(&self) -> bool {
        self.expires_at
            .is_none_or(|t| t > chrono::Utc::now().timestamp())
    }
    pub fn view(&self, mut d: crate::catalog::Dataset) -> Option<crate::catalog::Dataset> {
        if !self.active() {
            return None;
        }
        let Some(grants) = &self.grants else {
            return self.allows(&d.tenant).then_some(d);
        };
        let columns: std::collections::BTreeSet<_> = grants
            .iter()
            .filter(|g| g.tenant == d.tenant && g.dataset == d.name)
            .flat_map(|g| g.columns.iter())
            .collect();
        d.schema.retain(|c| columns.contains(&c.name));
        if d.schema.is_empty() {
            return None;
        }
        for o in &mut d.objects {
            o.original_download_allowed = o.schema.iter().all(|c| columns.contains(&c.name));
            o.schema.retain(|c| columns.contains(&c.name));
            o.ranges.retain(|c, _| columns.contains(c));
            o.partitions.retain(|c, _| columns.contains(c));
        }
        if d.date_column.as_ref().is_some_and(|c| !columns.contains(c)) {
            d.date_column = None;
            d.min_timestamp = None;
            d.max_timestamp = None;
        }
        Some(d)
    }
    pub fn original_allowed(&self, d: &crate::catalog::Dataset, object: &str) -> bool {
        let Some(view) = self.view(d.clone()) else {
            return false;
        };
        d.objects
            .iter()
            .find(|o| o.id == object)
            .is_some_and(|o| o.schema.iter().all(|c| view.schema.contains(c)))
    }
    pub fn allows(&self, tenant: &str) -> bool {
        self.tenants.iter().any(|t| t == tenant)
    }
}
pub struct Auth {
    users: Vec<([u8; 32], Principal)>,
    pub oidc: Option<crate::oidc::Oidc>,
}
impl Auth {
    #[cfg(test)]
    pub fn testing(token: &str, p: Principal) -> Self {
        Self {
            oidc: None,
            users: vec![(Sha256::digest(token.as_bytes()).into(), p)],
        }
    }
    pub fn new(users: &[User]) -> Result<Self> {
        ensure!(
            !users.is_empty(),
            "configure at least one user before serving"
        );
        let mut entries = vec![];
        for u in users {
            let token = std::env::var(&u.token_env).map_err(|_| {
                anyhow::anyhow!("missing token environment variable {}", u.token_env)
            })?;
            ensure!(token.len() >= 32, "tokens must contain at least 32 bytes");
            let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
            ensure!(
                !entries
                    .iter()
                    .any(|(d, p): &([u8; 32], Principal)| *d == digest || p.name == u.name),
                "duplicate user or credential"
            );
            entries.push((
                digest,
                Principal {
                    name: u.name.clone(),
                    tenants: u.tenants.clone(),
                    admin: u.admin,
                    grants: u.grants.clone(),
                    expires_at: None,
                },
            ));
        }
        Ok(Self {
            users: entries,
            oidc: None,
        })
    }
    pub async fn configured(config: &crate::config::Config) -> Result<Self> {
        ensure!(
            config.users.iter().all(|u| !u.name.starts_with("oidc:")),
            "oidc: is reserved for identity-provider subjects"
        );
        let mut auth = if config.users.is_empty() && config.oidc.is_some() {
            Self {
                users: vec![],
                oidc: None,
            }
        } else {
            Self::new(&config.users)?
        };
        if let Some(config) = &config.oidc {
            auth.oidc = Some(crate::oidc::Oidc::new(config.clone()).await?);
        }
        Ok(auth)
    }
    pub fn authenticate(&self, headers: &HeaderMap) -> Option<Principal> {
        if !headers.contains_key("authorization") {
            return self.oidc.as_ref()?.authenticate(headers);
        }
        let token = headers
            .get("authorization")?
            .to_str()
            .ok()?
            .strip_prefix("Bearer ")?;
        let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        self.users
            .iter()
            .find(|(d, _)| bool::from(d.ct_eq(&hash)))
            .map(|(_, p)| p.clone())
    }
}
