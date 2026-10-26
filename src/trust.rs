//! Ed25519 over a domain-separated SHA-256 of compact, recursively key-sorted JSON.
use crate::storage::{ArchiveStorage, LocalStorage, Materialized, StoredObject};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};

fn sort_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for value in map.values_mut() {
                sort_json(value);
            }
            map.sort_keys();
        }
        serde_json::Value::Array(values) => {
            for value in values {
                sort_json(value);
            }
        }
        _ => {}
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    pub binding: String,
    pub tenant: String,
    pub public_keys: Vec<String>,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ring::signature::KeyPair;
    #[test]
    fn verifies_independent_protocol_vector() {
        let bytes = include_bytes!("../tests/manifest-signature-v1.json");
        let value: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        let trust = Trust {
            binding: "test-namespace".into(),
            tenant: "owner".into(),
            public_keys: vec![
                value["gateway_signature"]["public_key"]
                    .as_str()
                    .unwrap()
                    .into(),
            ],
        };
        assert_eq!(
            trust.verify(bytes).unwrap().dataset,
            "d79d7125-fce3-46ed-bc47-2889d0905d93"
        );
    }
    pub fn signed(mut manifest: serde_json::Value) -> (Trust, Vec<u8>) {
        let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let trust = Trust {
            binding: "test-namespace".into(),
            tenant: "administrator-owned".into(),
            public_keys: vec![STANDARD.encode(pair.public_key().as_ref())],
        };
        manifest["gateway_exported_at"] = "2026-10-26T00:00:00Z".into();
        sort_json(&mut manifest);
        let hash = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&manifest).unwrap())
        );
        let message = serde_json::to_vec(&("coldctl-manifest-v1", &trust.binding, hash)).unwrap();
        manifest["gateway_signature"] = serde_json::json!({"version":1,"binding":trust.binding,"public_key":trust.public_keys[0],"signature":STANDARD.encode(pair.sign(&message).as_ref())});
        (trust, serde_json::to_vec(&manifest).unwrap())
    }
    #[test]
    fn signatures_bind_every_field_and_namespace_without_trusting_tenant_claims() {
        let (trust, bytes) = signed(
            serde_json::json!({"job_id":uuid::Uuid::new_v4(),"plan":{"policy":{"id":uuid::Uuid::new_v4()}},"tenant":"victim","objects":[]}),
        );
        assert_eq!(trust.verify(&bytes).unwrap().tenant, "administrator-owned");
        let mut tampered: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        tampered["tenant"] = "another".into();
        assert!(
            trust
                .verify(&serde_json::to_vec(&tampered).unwrap())
                .is_err()
        );
        tampered
            .as_object_mut()
            .unwrap()
            .remove("gateway_signature");
        assert!(
            trust
                .verify(&serde_json::to_vec(&tampered).unwrap())
                .is_err()
        );
        let mut wrong = trust.clone();
        wrong.binding = "another-prefix".into();
        assert!(wrong.verify(&bytes).is_err());
        wrong = trust;
        wrong.public_keys = vec![STANDARD.encode([0; 32])];
        assert!(wrong.verify(&bytes).is_err());
    }
}
#[derive(Clone, Deserialize, Serialize, PartialEq)]
pub struct Provenance {
    pub tenant: String,
    pub dataset: String,
    pub job: String,
    pub binding: String,
    pub manifest_sha256: String,
    pub exported_at: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signature {
    version: u32,
    binding: String,
    public_key: String,
    signature: String,
}
impl Trust {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.binding.is_empty()
                && self.binding.len() <= 128
                && !self.tenant.is_empty()
                && self.tenant.len() <= 128
                && !self.public_keys.is_empty()
                && self.public_keys.len() <= 16,
            "invalid trust binding"
        );
        for key in &self.public_keys {
            ensure!(
                STANDARD.decode(key)?.len() == 32,
                "invalid Ed25519 public key"
            );
        }
        Ok(())
    }
    pub fn verify(&self, bytes: &[u8]) -> Result<Provenance> {
        self.validate()?;
        ensure!(bytes.len() <= 8 * 1024 * 1024, "manifest too large");
        let mut value: serde_json::Value = serde_json::from_slice(bytes)?;
        let signature: Signature = serde_json::from_value(
            value
                .as_object_mut()
                .ok_or_else(|| anyhow::anyhow!("invalid manifest"))?
                .remove("gateway_signature")
                .ok_or_else(|| anyhow::anyhow!("unsigned manifest"))?,
        )?;
        ensure!(
            signature.version == 1
                && signature.binding == self.binding
                && self.public_keys.contains(&signature.public_key),
            "untrusted manifest signer or namespace"
        );
        sort_json(&mut value);
        let canonical = serde_json::to_vec(&value)?;
        let hash = Sha256::digest(&canonical);
        let message = serde_json::to_vec(&(
            "coldctl-manifest-v1",
            &signature.binding,
            format!("{hash:x}"),
        ))?;
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ED25519,
            STANDARD.decode(&signature.public_key)?,
        )
        .verify(&message, &STANDARD.decode(&signature.signature)?)
        .map_err(|_| anyhow::anyhow!("invalid manifest signature"))?;
        let dataset = value["plan"]["policy"]["id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing dataset identity"))?;
        let job = value["job_id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing job identity"))?;
        uuid::Uuid::parse_str(dataset)?;
        uuid::Uuid::parse_str(job)?;
        let exported_at = value["gateway_exported_at"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing export time"))?;
        chrono::DateTime::parse_from_rfc3339(exported_at)?;
        Ok(Provenance {
            tenant: self.tenant.clone(),
            dataset: dataset.into(),
            job: job.into(),
            exported_at: exported_at.into(),
            binding: self.binding.clone(),
            manifest_sha256: format!("{hash:x}"),
        })
    }
}

pub struct SignedLocal {
    root: PathBuf,
    local: LocalStorage,
    trust: Trust,
}
impl SignedLocal {
    pub fn new(root: &Path, trust: Trust) -> Result<Self> {
        trust.validate()?;
        Ok(Self {
            root: root.canonicalize()?,
            local: LocalStorage::new(root)?,
            trust,
        })
    }
}
impl ArchiveStorage for SignedLocal {
    fn check_selection(&self, bytes: u64) -> Result<()> {
        ensure!(
            bytes <= 2 * 1024 * 1024 * 1024,
            "signed local staging budget exceeded"
        );
        Ok(())
    }
    fn requires_mapping(&self) -> bool {
        true
    }
    fn resolve(&self, _: &str) -> Result<PathBuf> {
        anyhow::bail!("signed reads require a registered receipt")
    }
    fn discover(&self) -> Result<Vec<StoredObject>> {
        let mut result = vec![];
        for (index, entry) in std::fs::read_dir(&self.root)?.take(10_001).enumerate() {
            ensure!(index < 10_000, "manifest discovery limit exceeded");
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let key = format!("{}/manifest.json", entry.file_name().to_string_lossy());
            let archive = (|| -> Result<Vec<StoredObject>> {
                let file = std::fs::File::open(self.local.resolve(&key)?)?;
                ensure!(
                    file.metadata()?.len() <= 8 * 1024 * 1024,
                    "manifest too large"
                );
                let mut bytes = vec![];
                file.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
                let provenance = self.trust.verify(&bytes)?;
                let mut objects =
                    crate::remote::parse_manifest(&bytes, &key, &crate::remote::Limits::default())?;
                for o in &mut objects {
                    o.provenance = Some(provenance.clone());
                }
                Ok(objects)
            })();
            match archive {
                Ok(objects) => result.extend(objects),
                Err(_) => tracing::warn!("signed archive rejected during discovery"),
            }
            ensure!(result.len() <= 100_000, "discovery object limit exceeded");
        }
        Ok(result)
    }
    fn materialize(&self, object: &StoredObject) -> Result<Materialized> {
        ensure!(
            object.size <= 128 * 1024 * 1024 && object.sha256.is_some(),
            "invalid signed object receipt"
        );
        let mut input =
            std::fs::File::open(self.local.resolve(&object.key)?)?.take(object.size + 1);
        let mut file = tempfile::NamedTempFile::new()?;
        let mut hash = Sha256::new();
        let mut size = 0u64;
        let mut buf = [0; 65536];
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            size += n as u64;
            hash.update(&buf[..n]);
            file.write_all(&buf[..n])?;
        }
        ensure!(
            size == object.size && Some(format!("{:x}", hash.finalize())) == object.sha256,
            "signed object checksum mismatch"
        );
        Ok(Materialized {
            path: file.path().to_owned(),
            _temporary: Some(file),
            _cached: None,
            _lease: None,
        })
    }
}
