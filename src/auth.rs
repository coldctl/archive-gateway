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
}
impl Principal {
    pub fn allows(&self, tenant: &str) -> bool {
        self.tenants.iter().any(|t| t == tenant)
    }
}
pub struct Auth {
    users: Vec<([u8; 32], Principal)>,
}
impl Auth {
    #[cfg(test)]
    pub fn testing(token: &str, p: Principal) -> Self {
        Self {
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
                },
            ));
        }
        Ok(Self { users: entries })
    }
    pub fn authenticate(&self, headers: &HeaderMap) -> Option<Principal> {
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
