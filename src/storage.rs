use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    path::{Component, Path, PathBuf},
};

#[derive(Clone, Serialize, Deserialize)]
pub struct StoredObject {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<crate::trust::Provenance>,
    pub key: String,
    pub size: u64,
    pub modified: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<i64>,
    /// Provider version identity recorded by the agent at upload (S3 version ID,
    /// Azure blob version, GCS generation). When present, reads fetch exactly this
    /// version, never whatever currently sits at the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}
/// Owns any temporary file and its disk-budget reservation until the query or
/// response stream finishes. Local files have no temporary-file lease.
pub struct Materialized {
    pub(crate) _cached: Option<std::sync::Arc<crate::remote::CachedObject>>,
    pub path: PathBuf,
    pub(crate) _temporary: Option<tempfile::NamedTempFile>,
    pub(crate) _lease: Option<crate::remote::Lease>,
}
pub trait ArchiveStorage: Send + Sync {
    fn materialize_many(&self, objects: &[&StoredObject]) -> Result<Vec<Materialized>> {
        objects
            .iter()
            .map(|object| self.materialize(object))
            .collect()
    }
    fn check_selection(&self, _bytes: u64) -> Result<()> {
        Ok(())
    }
    fn preparation_timeout(&self) -> Option<std::time::Duration> {
        None
    }

    fn requires_mapping(&self) -> bool {
        false
    }
    fn materialize(&self, object: &StoredObject) -> Result<Materialized> {
        let path = self.resolve(&object.key)?;
        let metadata = std::fs::metadata(&path)?;
        ensure!(
            metadata.len() == object.size
                && format!("{:?}", metadata.modified()?) == object.modified,
            "archive changed; refresh catalog before reading"
        );
        Ok(Materialized {
            _cached: None,
            path,
            _temporary: None,
            _lease: None,
        })
    }

    fn discover(&self) -> Result<Vec<StoredObject>>;
    fn resolve(&self, key: &str) -> Result<PathBuf>;
    fn open(&self, key: &str) -> Result<File> {
        Ok(File::open(self.resolve(key)?)?)
    }
    fn open_registered(&self, object: &StoredObject) -> Result<File> {
        let file = self.open(&object.key)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.len() == object.size
                && format!("{:?}", metadata.modified()?) == object.modified,
            "archive changed; refresh catalog before downloading"
        );
        Ok(file)
    }
}
pub struct LocalStorage {
    root: PathBuf,
}
impl LocalStorage {
    pub fn new(root: &Path) -> Result<Self> {
        Ok(Self {
            root: root.canonicalize()?,
        })
    }
}
impl ArchiveStorage for LocalStorage {
    fn discover(&self) -> Result<Vec<StoredObject>> {
        let mut objects = vec![];
        for item in walkdir::WalkDir::new(&self.root).follow_links(false) {
            let item = item?;
            if !item.file_type().is_file() || item.path().extension().is_none_or(|e| e != "parquet")
            {
                continue;
            }
            let key = item
                .path()
                .strip_prefix(&self.root)?
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("non Unicode path"))?
                .replace('\\', "/");
            let m = item.metadata()?;
            objects.push(StoredObject {
                provenance: None,
                key,
                size: m.len(),
                modified: format!("{:?}", m.modified()?),
                sha256: None,
                rows: None,
                version: None,
            });
        }
        objects.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(objects)
    }
    fn resolve(&self, key: &str) -> Result<PathBuf> {
        let relative = Path::new(key);
        ensure!(
            !key.is_empty()
                && relative
                    .components()
                    .all(|c| matches!(c, Component::Normal(_))),
            "invalid archive key"
        );
        let mut path = self.root.clone();
        for part in relative.components() {
            path.push(part);
            ensure!(
                !std::fs::symlink_metadata(&path)?.file_type().is_symlink(),
                "symlink archives are unsupported"
            );
        }
        let path = path.canonicalize()?;
        ensure!(
            path.starts_with(&self.root) && path.is_file(),
            "archive escaped storage root"
        );
        Ok(path)
    }
}
