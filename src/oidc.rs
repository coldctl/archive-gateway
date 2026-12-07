//! Browser authorization-code flow with PKCE, nonce and server-side expiring sessions.
use crate::auth::{Grant, Principal};
use anyhow::{Result, ensure};
use axum::http::HeaderMap;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Mutex};
use subtle::ConstantTimeEq;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret_env: String,
    pub redirect_uri: String,
    #[serde(default = "session_ttl")]
    pub session_seconds: i64,
    pub subjects: Vec<Subject>,
}
fn session_ttl() -> i64 {
    3600
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    pub subject: String,
    pub grants: Vec<Grant>,
    #[serde(default)]
    pub admin: bool,
}
fn safe_url(s: &str) -> Result<url::Url> {
    let u = url::Url::parse(s)?;
    ensure!(
        u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
            && u.host_str().is_some()
            && (u.scheme() == "https"
                || (u.scheme() == "http"
                    && matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")))),
        "OIDC requires HTTPS except loopback development"
    );
    Ok(u)
}
impl OidcConfig {
    pub fn validate(&self) -> Result<()> {
        let issuer = safe_url(&self.issuer)?;
        let redirect = safe_url(&self.redirect_uri)?;
        ensure!(
            issuer.query().is_none()
                && redirect.query().is_none()
                && redirect.path() == "/auth/callback"
                && !self.client_id.is_empty()
                && (60..=28800).contains(&self.session_seconds),
            "invalid OIDC configuration"
        );
        let mut subjects = std::collections::HashSet::new();
        ensure!(
            self.subjects
                .iter()
                .all(|s| !s.subject.is_empty() && subjects.insert(&s.subject)),
            "duplicate or empty OIDC subject"
        );
        Ok(())
    }
}
#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}
#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    exp: i64,
    nonce: String,
    #[serde(default)]
    azp: Option<String>,
    aud: serde_json::Value,
}
fn verify_identity(
    token: &str,
    key: &jsonwebtoken::DecodingKey,
    issuer: &str,
    client: &str,
    nonce: &str,
) -> Result<Claims> {
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[client]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    validation.leeway = 0;
    validation.validate_nbf = true;
    let claims = jsonwebtoken::decode::<Claims>(token, key, &validation)?.claims;
    ensure!(
        claims.iss == issuer
            && claims.nonce == nonce
            && claims.exp > chrono::Utc::now().timestamp(),
        "identity nonce or expiry mismatch"
    );
    ensure!(
        claims.azp.as_deref().is_none_or(|a| a == client)
            && (claims.aud.as_array().is_none_or(|a| a.len() <= 1)
                || claims.azp.as_deref() == Some(client)),
        "identity authorized party mismatch"
    );
    Ok(claims)
}
/// Per-login PKCE verifier and nonce. They travel in an HMAC-protected,
/// HttpOnly cookie instead of a server-side map, so unauthenticated requests to
/// `/auth/login` cannot exhaust login capacity for everyone else.
struct Pending {
    state: String,
    verifier: String,
    nonce: String,
    expires: i64,
}
impl Pending {
    fn payload(&self) -> String {
        format!(
            "{}.{}.{}.{}",
            self.state, self.verifier, self.nonce, self.expires
        )
    }
    fn seal(&self, key: &ring::hmac::Key) -> String {
        let payload = self.payload();
        let tag = ring::hmac::sign(key, payload.as_bytes());
        format!("{payload}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()))
    }
    fn open(key: &ring::hmac::Key, value: &str) -> Result<Self> {
        let (payload, tag) = value
            .rsplit_once('.')
            .ok_or_else(|| anyhow::anyhow!("login state malformed"))?;
        let tag = URL_SAFE_NO_PAD
            .decode(tag)
            .map_err(|_| anyhow::anyhow!("login state malformed"))?;
        ring::hmac::verify(key, payload.as_bytes(), &tag)
            .map_err(|_| anyhow::anyhow!("login state not authentic"))?;
        let mut parts = payload.split('.');
        let (Some(state), Some(verifier), Some(nonce), Some(expires), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            anyhow::bail!("login state malformed");
        };
        Ok(Self {
            state: state.into(),
            verifier: verifier.into(),
            nonce: nonce.into(),
            expires: expires
                .parse()
                .map_err(|_| anyhow::anyhow!("login state malformed"))?,
        })
    }
}
pub struct Oidc {
    config: OidcConfig,
    discovery: Discovery,
    client: reqwest::Client,
    secret: String,
    login_key: ring::hmac::Key,
    sessions: Mutex<HashMap<String, Principal>>,
}
fn random() -> Result<String> {
    use ring::rand::SecureRandom;
    let mut bytes = [0; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("randomness unavailable"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}
async fn json<T: serde::de::DeserializeOwned>(response: reqwest::Response) -> Result<T> {
    ensure!(
        response.status().is_success(),
        "identity provider request failed"
    );
    ensure!(
        response.content_length().is_none_or(|n| n <= 1024 * 1024),
        "identity response too large"
    );
    let mut response = response;
    let mut body = vec![];
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            body.len() + chunk.len() <= 1024 * 1024,
            "identity response too large"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&body)?)
}
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get("cookie")?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|s| {
            let (k, v) = s.trim().split_once('=')?;
            (k == name).then(|| v.to_string())
        })
}

impl Oidc {
    pub async fn new(config: OidcConfig) -> Result<Self> {
        config.validate()?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .build()?;
        let discovery: Discovery = json(
            client
                .get(format!(
                    "{}/.well-known/openid-configuration",
                    config.issuer.trim_end_matches('/')
                ))
                .send()
                .await?,
        )
        .await?;
        ensure!(discovery.issuer == config.issuer, "OIDC issuer mismatch");
        for endpoint in [
            &discovery.authorization_endpoint,
            &discovery.token_endpoint,
            &discovery.jwks_uri,
        ] {
            let url = safe_url(endpoint)?;
            ensure!(
                url.origin() == safe_url(&config.issuer)?.origin(),
                "identity endpoint origin mismatch"
            );
        }
        let secret = std::env::var(&config.client_secret_env)
            .map_err(|_| anyhow::anyhow!("OIDC client secret unavailable"))?;
        ensure!(!secret.is_empty(), "OIDC client secret empty");
        Ok(Self {
            config,
            discovery,
            client,
            secret,
            login_key: ring::hmac::Key::generate(
                ring::hmac::HMAC_SHA256,
                &ring::rand::SystemRandom::new(),
            )
            .map_err(|_| anyhow::anyhow!("randomness unavailable"))?,
            sessions: Mutex::new(HashMap::new()),
        })
    }
    pub fn cookie_header(&self, name: &str, value: &str, age: i64) -> String {
        format!(
            "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={age}{}",
            if self.config.redirect_uri.starts_with("https:") {
                "; Secure"
            } else {
                ""
            }
        )
    }
    pub fn same_origin(&self, headers: &HeaderMap) -> bool {
        headers
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|origin| {
                safe_url(&self.config.redirect_uri)
                    .is_ok_and(|u| u.origin().ascii_serialization() == origin)
            })
    }
    pub fn start(&self) -> Result<(String, String)> {
        let state = random()?;
        let verifier = random()?;
        let nonce = random()?;
        let mut url = url::Url::parse(&self.discovery.authorization_endpoint)?;
        url.query_pairs_mut().extend_pairs([
            ("client_id", self.config.client_id.as_str()),
            ("redirect_uri", self.config.redirect_uri.as_str()),
            ("response_type", "code"),
            ("scope", "openid"),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge_method", "S256"),
            (
                "code_challenge",
                &URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
            ),
        ]);
        let pending = Pending {
            state,
            verifier,
            nonce,
            expires: chrono::Utc::now().timestamp() + 300,
        };
        Ok((
            url.into(),
            self.cookie_header("coldctl_login", &pending.seal(&self.login_key), 300),
        ))
    }
    pub async fn complete(&self, headers: &HeaderMap, state: &str, code: &str) -> Result<String> {
        let sealed = cookie(headers, "coldctl_login")
            .ok_or_else(|| anyhow::anyhow!("login browser mismatch"))?;
        let pending = Pending::open(&self.login_key, &sealed)?;
        ensure!(
            bool::from(pending.state.as_bytes().ct_eq(state.as_bytes())),
            "login browser mismatch"
        );
        ensure!(
            pending.expires > chrono::Utc::now().timestamp() && code.len() <= 8192,
            "login expired"
        );
        let tokens: serde_json::Value = json(
            self.client
                .post(&self.discovery.token_endpoint)
                .form(&[
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("redirect_uri", self.config.redirect_uri.as_str()),
                    ("client_id", self.config.client_id.as_str()),
                    ("client_secret", self.secret.as_str()),
                    ("code_verifier", pending.verifier.as_str()),
                ])
                .send()
                .await?,
        )
        .await?;
        let token = tokens["id_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing ID token"))?;
        let header = jsonwebtoken::decode_header(token)?;
        ensure!(
            header.alg == jsonwebtoken::Algorithm::RS256,
            "unsupported identity signature"
        );
        let keys: jsonwebtoken::jwk::JwkSet =
            json(self.client.get(&self.discovery.jwks_uri).send().await?).await?;
        let key = keys
            .find(
                header
                    .kid
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("missing identity key"))?,
            )
            .ok_or_else(|| anyhow::anyhow!("unknown identity key"))?;
        let claims = verify_identity(
            token,
            &jsonwebtoken::DecodingKey::from_jwk(key)?,
            &self.config.issuer,
            &self.config.client_id,
            &pending.nonce,
        )?;
        let subject = self
            .config
            .subjects
            .iter()
            .find(|s| s.subject == claims.sub)
            .ok_or_else(|| anyhow::anyhow!("identity not enrolled"))?;
        let now = chrono::Utc::now().timestamp();
        let expires = claims.exp.min(now + self.config.session_seconds);
        let principal = Principal {
            name: format!("oidc:{}", claims.sub),
            tenants: vec![],
            admin: subject.admin,
            grants: Some(subject.grants.clone()),
            expires_at: Some(expires),
        };
        let session = random()?;
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| anyhow::anyhow!("session unavailable"))?;
        sessions.retain(|_, p| p.active());
        ensure!(sessions.len() < 1000, "session capacity reached");
        sessions.insert(session.clone(), principal);
        Ok(self.cookie_header("coldctl_session", &session, expires - now))
    }
    pub fn authenticate(&self, headers: &HeaderMap) -> Option<Principal> {
        self.sessions
            .lock()
            .ok()?
            .get(&cookie(headers, "coldctl_session")?)
            .filter(|p| p.active())
            .cloned()
    }
    pub fn logout(&self, headers: &HeaderMap) {
        if let (Some(session), Ok(mut sessions)) =
            (cookie(headers, "coldctl_session"), self.sessions.lock())
        {
            sessions.remove(&session);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn login_state_cookie_is_authenticated_and_tamper_evident() {
        let rng = ring::rand::SystemRandom::new();
        let key = ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &rng).unwrap();
        let other = ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &rng).unwrap();
        let pending = Pending {
            state: random().unwrap(),
            verifier: random().unwrap(),
            nonce: random().unwrap(),
            expires: 1_700_000_000,
        };
        let sealed = pending.seal(&key);
        let opened = Pending::open(&key, &sealed).unwrap();
        assert_eq!(opened.state, pending.state);
        assert_eq!(opened.verifier, pending.verifier);
        assert_eq!(opened.nonce, pending.nonce);
        assert_eq!(opened.expires, pending.expires);
        // A cookie minted by another Gateway process (or restart) is refused.
        assert!(Pending::open(&other, &sealed).is_err());
        // Extending the expiry or swapping the verifier breaks the tag.
        let forged = sealed.replace(".1700000000.", ".9999999999.");
        assert!(Pending::open(&key, &forged).is_err());
        let (payload, tag) = sealed.rsplit_once('.').unwrap();
        let swapped = payload.replacen(&pending.verifier, &random().unwrap(), 1);
        assert!(Pending::open(&key, &format!("{swapped}.{tag}")).is_err());
        assert!(Pending::open(&key, "garbage").is_err());
        assert!(Pending::open(&key, "").is_err());
    }
    #[test]
    fn rejects_invalid_identity_claims_even_with_a_trusted_signature() {
        // Disposable fixture key, never used by the Gateway or provider at runtime.
        let signing = jsonwebtoken::EncodingKey::from_rsa_pem(include_bytes!(
            "../tests/oidc-test-private.pem"
        ))
        .unwrap();
        let verifying = jsonwebtoken::DecodingKey::from_rsa_pem(include_bytes!(
            "../tests/oidc-test-public.pem"
        ))
        .unwrap();
        let now = chrono::Utc::now().timestamp();
        let good = serde_json::json!({"iss":"https://issuer.test","aud":"gateway","sub":"reader","nonce":"browser-nonce","exp":now+300});
        let verify = |claims: &serde_json::Value| {
            let token = jsonwebtoken::encode(
                &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256),
                claims,
                &signing,
            )
            .unwrap();
            verify_identity(
                &token,
                &verifying,
                "https://issuer.test",
                "gateway",
                "browser-nonce",
            )
        };
        assert!(verify(&good).is_ok());
        for field in ["iss", "aud", "sub", "exp", "nonce"] {
            let mut bad = good.clone();
            bad.as_object_mut().unwrap().remove(field);
            assert!(verify(&bad).is_err(), "missing {field}");
        }
        for (field, value) in [
            ("iss", serde_json::json!("https://another.test")),
            ("aud", serde_json::json!("another-client")),
            ("aud", serde_json::json!(42)),
            ("nonce", serde_json::json!("another-browser")),
            ("exp", serde_json::json!(now - 1)),
            ("nbf", serde_json::json!(now + 300)),
            ("azp", serde_json::json!("another-client")),
            ("aud", serde_json::json!(["gateway", "another-client"])),
        ] {
            let mut bad = good.clone();
            bad[field] = value;
            assert!(verify(&bad).is_err(), "invalid {field}");
        }
        let mut multiple = good;
        multiple["aud"] = serde_json::json!(["gateway", "another-client"]);
        multiple["azp"] = "gateway".into();
        assert!(verify(&multiple).is_ok());
    }
    #[tokio::test]
    #[ignore = "requires disposable Keycloak realm from tests/keycloak-realm.json and COLDCTL_TEST_OIDC_SECRET"]
    async fn keycloak_authorization_code_pkce_nonce_session_expiry_and_logout() {
        let issuer = std::env::var("COLDCTL_TEST_KEYCLOAK").unwrap();
        let oidc = Oidc::new(OidcConfig {
            issuer,
            client_id: "coldctl-gateway".into(),
            client_secret_env: "COLDCTL_TEST_OIDC_SECRET".into(),
            redirect_uri: "http://127.0.0.1:18880/auth/callback".into(),
            session_seconds: 300,
            subjects: vec![Subject {
                subject: "8aa1b7a3-f110-4a5a-8b1a-20956659bc71".into(),
                admin: false,
                grants: vec![],
            }],
        })
        .await
        .unwrap();
        let (login, state_cookie) = oidc.start().unwrap();
        let state = url::Url::parse(&login)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1
            .to_string();
        assert!(
            oidc.complete(&HeaderMap::new(), &state, "invalid")
                .await
                .is_err()
        );
        let response = oidc.client.get(&login).send().await.unwrap();
        let cookies = response
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().split(';').next().unwrap())
            .collect::<Vec<_>>()
            .join("; ");
        let html = response.text().await.unwrap();
        let action = html
            .split("id=\"kc-form-login\"")
            .nth(1)
            .expect("Keycloak login form")
            .split("action=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .replace("&amp;", "&");
        let response = oidc
            .client
            .post(action)
            .header("cookie", cookies)
            .form(&[
                ("username", "archive-reader"),
                ("password", "disposable-reader-password"),
                ("credentialId", ""),
            ])
            .send()
            .await
            .unwrap();
        let location = response
            .headers()
            .get("location")
            .expect("Keycloak redirect")
            .to_str()
            .unwrap();
        let callback = url::Url::parse(location).unwrap();
        let code = callback
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .to_string();
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            state_cookie.split(';').next().unwrap().parse().unwrap(),
        );
        let session = oidc.complete(&headers, &state, &code).await.unwrap();
        assert!(oidc.complete(&headers, &state, &code).await.is_err());
        headers.insert(
            "cookie",
            session.split(';').next().unwrap().parse().unwrap(),
        );
        assert!(oidc.authenticate(&headers).is_some());
        assert!(!oidc.same_origin(&headers));
        headers.insert("origin", "http://127.0.0.1:18880".parse().unwrap());
        assert!(oidc.same_origin(&headers));
        let key = cookie(&headers, "coldctl_session").unwrap();
        oidc.sessions
            .lock()
            .unwrap()
            .get_mut(&key)
            .unwrap()
            .expires_at = Some(0);
        assert!(oidc.authenticate(&headers).is_none());
        oidc.logout(&headers);
        assert!(oidc.sessions.lock().unwrap().is_empty());
    }
    #[test]
    fn rejects_insecure_provider_and_non_callback_redirects() {
        let mut config = OidcConfig {
            issuer: "http://example.com/realm".into(),
            client_id: "gateway".into(),
            client_secret_env: "secret".into(),
            redirect_uri: "https://archive.example.com/auth/callback".into(),
            session_seconds: 300,
            subjects: vec![],
        };
        assert!(config.validate().is_err());
        config.issuer = "https://identity.example.com/realm".into();
        assert!(config.validate().is_ok());
        config.redirect_uri = "https://archive.example.com/arbitrary".into();
        assert!(config.validate().is_err());
    }
}
