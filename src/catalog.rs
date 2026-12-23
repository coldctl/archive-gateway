use crate::storage::{ArchiveStorage, StoredObject};
use anyhow::{Result, ensure};
use parquet::file::reader::{FileReader, SerializedFileReader};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path, sync::Mutex};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Column {
    pub name: String,
    pub data_type: String,
    pub kind: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Object {
    #[serde(default = "download_allowed")]
    pub original_download_allowed: bool,
    #[serde(default)]
    pub metadata_version: u8,
    pub id: String,
    pub stored: StoredObject,
    pub rows: i64,
    pub partitions: BTreeMap<String, String>,
    pub schema: Vec<Column>,
    #[serde(default)]
    pub ranges: BTreeMap<String, Range>,
}
fn download_allowed() -> bool {
    true
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Range {
    pub min: String,
    pub max: String,
    pub kind: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Dataset {
    pub id: String,
    pub tenant: String,
    pub name: String,
    pub source: String,
    pub schema: Vec<Column>,
    pub record_count: i64,
    pub size_bytes: u64,
    pub objects: Vec<Object>,
    #[serde(default)]
    pub date_column: Option<String>,
    #[serde(default)]
    pub min_timestamp: Option<String>,
    #[serde(default)]
    pub max_timestamp: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    prefix: String,
    tenant: String,
    name: String,
    source: String,
}
pub struct Catalog {
    db: Mutex<Connection>,
    refresh_lock: Mutex<()>,
}
pub fn id(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}
impl Catalog {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS catalog_config (key TEXT PRIMARY KEY, value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS datasets (id TEXT PRIMARY KEY, body TEXT NOT NULL); CREATE TABLE IF NOT EXISTS audit (timestamp TEXT DEFAULT CURRENT_TIMESTAMP, user TEXT, tenant TEXT, dataset TEXT, operation TEXT, fingerprint TEXT, rows INTEGER);")?;
        Ok(Self {
            db: Mutex::new(db),
            refresh_lock: Mutex::new(()),
        })
    }
    pub fn bind_storage(&self, root: &Path) -> Result<()> {
        self.bind_identity(&root.canonicalize()?.to_string_lossy())
    }
    pub fn bind_identity(&self, root: &str) -> Result<()> {
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("catalog unavailable"))?;
        db.execute(
            "INSERT OR IGNORE INTO catalog_config VALUES ('storage_root',?)",
            [root],
        )?;
        let saved: String = db.query_row(
            "SELECT value FROM catalog_config WHERE key='storage_root'",
            [],
            |r| r.get(0),
        )?;
        ensure!(
            saved == root,
            "catalog belongs to another storage root; choose a separate state directory"
        );
        Ok(())
    }
    pub fn datasets(&self) -> Result<Vec<Dataset>> {
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("catalog unavailable"))?;
        let mut stmt = db.prepare("SELECT body FROM datasets ORDER BY id")?;
        let bodies = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        bodies
            .into_iter()
            .map(|s| Ok(serde_json::from_str(&s)?))
            .collect()
    }
    pub fn dataset(&self, key: &str) -> Result<Dataset> {
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("catalog unavailable"))?;
        let body: String =
            db.query_row("SELECT body FROM datasets WHERE id=?", [key], |r| r.get(0))?;
        Ok(serde_json::from_str(&body)?)
    }
    pub fn refresh(&self, storage: &dyn ArchiveStorage, root: &Path) -> Result<usize> {
        let layout = root.join("gateway-layout.json");
        self.refresh_with_layout(storage, layout.exists().then_some(layout.as_path()))
    }
    pub fn refresh_with_layout(
        &self,
        storage: &dyn ArchiveStorage,
        layout: Option<&Path>,
    ) -> Result<usize> {
        let _refresh = self
            .refresh_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("refresh unavailable"))?;
        let old: Vec<Dataset> = {
            let db = self
                .db
                .lock()
                .map_err(|_| anyhow::anyhow!("catalog unavailable"))?;
            let mut stmt = db.prepare("SELECT body FROM datasets")?;
            let bodies = stmt
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            bodies
                .into_iter()
                .map(|s| serde_json::from_str(&s))
                .collect::<serde_json::Result<_>>()?
        };
        let old: BTreeMap<_, _> = old
            .into_iter()
            .flat_map(|d| d.objects)
            .map(|o| (o.stored.key.clone(), o))
            .collect();
        let mappings: Vec<Mapping> = if let Some(layout) = layout {
            ensure!(
                std::fs::metadata(layout)?.len() <= 1024 * 1024,
                "layout file too large"
            );
            serde_json::from_reader(std::fs::File::open(layout)?)?
        } else {
            vec![]
        };
        let mut datasets: BTreeMap<String, Dataset> = BTreeMap::new();
        let mut rejected = std::collections::BTreeSet::new();
        for stored in storage.discover()? {
            let signed = stored.provenance.clone();
            let parts: Vec<_> = stored.key.split('/').collect();
            let mapping = mappings
                .iter()
                .filter(|m| {
                    m.prefix.is_empty()
                        || stored
                            .key
                            .starts_with(&format!("{}/", m.prefix.trim_end_matches('/')))
                })
                .max_by_key(|m| m.prefix.len());
            let (tenant, name, source) = if let Some(p) = &signed {
                (
                    p.tenant.clone(),
                    p.dataset.clone(),
                    format!("signed:{}", p.binding),
                )
            } else if let Some(m) = mapping {
                (m.tenant.clone(), m.name.clone(), m.source.clone())
            } else {
                ensure!(
                    !storage.requires_mapping(),
                    "remote archive has no trusted tenant mapping"
                );
                ensure!(
                    parts.len() >= 3,
                    "archive needs tenant/dataset layout or explicit mapping"
                );
                (parts[0].into(), parts[1].into(), "unknown".into())
            };
            ensure!(
                !tenant.is_empty() && !name.is_empty(),
                "empty dataset identity"
            );
            let object = match old.get(&stored.key) {
                Some(o)
                    if o.metadata_version == 1
                        && o.stored.size == stored.size
                        && o.stored.modified == stored.modified
                        && o.stored.sha256 == stored.sha256
                        && o.stored.rows == stored.rows =>
                {
                    let mut cached = o.clone();
                    cached.stored = stored;
                    cached
                }
                _ => match metadata(storage, stored) {
                    Ok(o) => o,
                    Err(_) if signed.is_some() => {
                        rejected.insert((tenant.clone(), name.clone()));
                        tracing::warn!("signed dataset metadata rejected");
                        continue;
                    }
                    Err(e) => return Err(e),
                },
            };
            let key = if signed.is_some() {
                id(&serde_json::to_string(&(&tenant, &name, &object.schema))?)
            } else {
                id(&serde_json::to_string(&(&tenant, &name))?)
            };
            let dataset = datasets.entry(key.clone()).or_insert_with(|| Dataset {
                id: key,
                tenant,
                name,
                source,
                schema: object.schema.clone(),
                record_count: 0,
                size_bytes: 0,
                objects: vec![],
                date_column: None,
                min_timestamp: None,
                max_timestamp: None,
            });
            ensure!(
                dataset.schema == object.schema,
                "schema drift within dataset {}; use separate dataset mapping",
                dataset.name
            );
            dataset.record_count += object.rows;
            dataset.size_bytes += object.stored.size;
            dataset.objects.push(object);
        }
        datasets.retain(|_, d| !rejected.contains(&(d.tenant.clone(), d.name.clone())));
        for d in datasets.values_mut() {
            let column = d
                .schema
                .iter()
                .find(|c| {
                    c.name == "created_at" && ["timestamp", "date"].contains(&c.kind.as_str())
                })
                .or_else(|| {
                    d.schema
                        .iter()
                        .find(|c| ["timestamp", "date"].contains(&c.kind.as_str()))
                });
            if let Some(column) = column {
                let bounds: Option<Vec<_>> = d
                    .objects
                    .iter()
                    .map(|o| o.ranges.get(&column.name))
                    .collect();
                if let Some(bounds) = bounds {
                    let min = bounds
                        .iter()
                        .filter_map(|r| r.min.parse::<i128>().ok())
                        .min();
                    let max = bounds
                        .iter()
                        .filter_map(|r| r.max.parse::<i128>().ok())
                        .max();
                    if let (Some(min), Some(max), Some(first)) = (min, max, bounds.first()) {
                        d.date_column = Some(column.name.clone());
                        d.min_timestamp = display_date(min, &first.kind);
                        d.max_timestamp = display_date(max, &first.kind);
                    }
                }
            }
        }
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("catalog unavailable"))?;
        let tx = db.transaction()?;
        tx.execute("DELETE FROM datasets", [])?;
        for d in datasets.values() {
            tx.execute(
                "INSERT INTO datasets VALUES (?,?)",
                params![d.id, serde_json::to_string(d)?],
            )?;
        }
        tx.commit()?;
        tracing::info!(datasets = datasets.len(), "catalog refreshed");
        Ok(datasets.len())
    }
    #[cfg(test)]
    pub(crate) fn audit_rows(&self) -> i64 {
        self.db
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM audit", [], |r| r.get(0))
            .unwrap()
    }
    pub fn audit_event(&self, e: &crate::audit::AuditEvent) -> Result<()> {
        self.db.lock().map_err(|_| anyhow::anyhow!("catalog unavailable"))?.execute(
            "INSERT INTO audit(user,tenant,dataset,operation,fingerprint,rows) VALUES (?,?,?,?,?,?)",
            params![e.user, e.tenant, e.dataset, e.operation, e.fingerprint, e.rows as i64])?;
        Ok(())
    }
}
fn metadata(storage: &dyn ArchiveStorage, stored: StoredObject) -> Result<Object> {
    let materialized = storage.materialize(&stored)?;
    let reader = SerializedFileReader::new(std::fs::File::open(&materialized.path)?)?;
    let meta = reader.metadata().file_metadata();
    ensure!(
        stored.rows.is_none_or(|rows| rows == meta.num_rows()),
        "manifest/footer row count mismatch"
    );
    let bson = meta.key_value_metadata().is_some_and(|items| {
        items.iter().any(|item| {
            item.key == "coldctl.document_encoding" && item.value.as_deref() == Some("bson-hex-v1")
        })
    });
    let schema = meta
        .schema_descr()
        .root_schema()
        .get_fields()
        .iter()
        .map(|f| {
            let logical = format!("{:?}", f.get_basic_info().logical_type());
            let converted = format!("{:?}", f.get_basic_info().converted_type());
            let physical = if f.is_primitive() {
                format!("{:?}", f.get_physical_type())
            } else {
                "STRUCT".into()
            };
            let kind = if bson && f.name() == "_id" {
                "mongodb_objectid"
            } else if bson && f.name() == "_coldctl_bson" {
                "mongodb_bson"
            } else if logical.contains("Timestamp") || converted.contains("TIMESTAMP") {
                "timestamp"
            } else if logical.contains("Date") || converted == "DATE" {
                "date"
            } else if logical.contains("String") || converted == "UTF8" {
                "text"
            } else if physical == "BOOLEAN" {
                "boolean"
            } else if logical.contains("Integer")
                || [
                    "INT_8", "INT_16", "INT_32", "INT_64", "UINT_8", "UINT_16", "UINT_32",
                    "UINT_64",
                ]
                .contains(&converted.as_str())
                || (logical == "None"
                    && converted == "NONE"
                    && ["INT32", "INT64", "FLOAT", "DOUBLE"].contains(&physical.as_str()))
            {
                "number"
            } else {
                "complex"
            };
            Column {
                name: f.name().into(),
                data_type: format!("{f:?}"),
                kind: kind.into(),
            }
        })
        .collect::<Vec<_>>();
    ensure!(
        !schema.iter().any(
            |c| ["filename", "file_row_number"].contains(&c.name.to_ascii_lowercase().as_str())
        ),
        "reserved query metadata column in archive"
    );
    if bson {
        ensure!(
            schema.len() == 2 && schema[0].name == "_id" && schema[1].name == "_coldctl_bson",
            "invalid BSON envelope schema"
        );
    }
    let unique = schema
        .iter()
        .map(|c| c.name.to_ascii_lowercase())
        .collect::<std::collections::BTreeSet<_>>();
    ensure!(
        unique.len() == schema.len(),
        "ambiguous case-insensitive column names in archive"
    );
    let mut ranges = BTreeMap::new();
    for (index, descriptor) in meta.schema_descr().columns().iter().enumerate() {
        if descriptor.path().parts().len() != 1 {
            continue;
        }
        let name = descriptor.path().parts()[0].clone();
        let logical = format!("{:?}", descriptor.logical_type());
        let converted = format!("{:?}", descriptor.converted_type());
        if logical.contains("String") || converted == "UTF8" {
            let mut bounds: Option<(String, String)> = None;
            let mut complete = true;
            for group in reader.metadata().row_groups() {
                if group.num_rows() == 0 {
                    continue;
                }
                let Some(parquet::file::statistics::Statistics::ByteArray(stats)) =
                    group.column(index).statistics()
                else {
                    complete = false;
                    break;
                };
                if !stats.min_is_exact() || !stats.max_is_exact() {
                    complete = false;
                    break;
                }
                let Some((a, b)) = stats.min_opt().zip(stats.max_opt()) else {
                    complete = false;
                    break;
                };
                let (Ok(a), Ok(b)) = (std::str::from_utf8(a.data()), std::str::from_utf8(b.data()))
                else {
                    complete = false;
                    break;
                };
                if a.len() > 256 || b.len() > 256 || a > b {
                    complete = false;
                    break;
                }
                bounds = Some(match bounds {
                    Some((min, max)) => (min.min(a.into()), max.max(b.into())),
                    None => (a.into(), b.into()),
                });
            }
            if complete && let Some((min, max)) = bounds {
                ranges.insert(
                    name,
                    Range {
                        min,
                        max,
                        kind: "utf8".into(),
                    },
                );
            }
            continue;
        }
        let (kind, multiplier) = if logical.contains("Timestamp") || converted.contains("TIMESTAMP")
        {
            if logical.contains("NANOS") {
                ("timestamp_ns", 1i128)
            } else if logical.contains("MICROS") || converted.contains("MICROS") {
                ("timestamp_ns", 1000)
            } else if logical.contains("MILLIS") || converted.contains("MILLIS") {
                ("timestamp_ns", 1_000_000)
            } else {
                continue;
            }
        } else if logical.contains("Date") || converted == "DATE" {
            ("date_days", 1)
        } else if logical == "None"
            && ["NONE", "INT_8", "INT_16", "INT_32", "INT_64"].contains(&converted.as_str())
        {
            ("integer", 1)
        } else {
            continue;
        };
        let mut minimum = i128::MAX;
        let mut maximum = i128::MIN;
        let mut complete = true;
        for group in reader.metadata().row_groups() {
            if group.num_rows() == 0 {
                continue;
            }
            let Some(stats) = group.column(index).statistics() else {
                complete = false;
                break;
            };
            if !stats.min_is_exact() || !stats.max_is_exact() {
                complete = false;
                break;
            }
            use parquet::file::statistics::Statistics;
            let bounds = match stats {
                Statistics::Int32(s) => s
                    .min_opt()
                    .zip(s.max_opt())
                    .map(|(a, b)| (*a as i128, *b as i128)),
                Statistics::Int64(s) => s
                    .min_opt()
                    .zip(s.max_opt())
                    .map(|(a, b)| (*a as i128, *b as i128)),
                _ => None,
            };
            let Some((a, b)) = bounds else {
                complete = false;
                break;
            };
            minimum = minimum.min(a * multiplier);
            maximum = maximum.max(b * multiplier);
        }
        if complete && minimum <= maximum {
            ranges.insert(
                name,
                Range {
                    min: minimum.to_string(),
                    max: maximum.to_string(),
                    kind: kind.into(),
                },
            );
        }
    }
    let partitions = stored
        .key
        .split('/')
        .filter_map(|p| p.split_once('=').map(|(k, v)| (k.into(), v.into())))
        .collect();
    Ok(Object {
        original_download_allowed: true,
        metadata_version: 1,
        id: id(&format!(
            "{}:{}:{}",
            stored.key, stored.size, stored.modified
        )),
        rows: meta.num_rows(),
        partitions,
        schema,
        ranges,
        stored,
    })
}
fn display_date(value: i128, kind: &str) -> Option<String> {
    match kind {
        "timestamp_ns" => chrono::DateTime::from_timestamp(
            value.div_euclid(1_000_000_000).try_into().ok()?,
            value.rem_euclid(1_000_000_000) as u32,
        )
        .map(|d| d.to_rfc3339()),
        "date_days" => chrono::NaiveDate::from_ymd_opt(1970, 1, 1)?
            .checked_add_signed(chrono::Duration::try_days(value.try_into().ok()?)?)
            .map(|d| d.to_string()),
        _ => None,
    }
}
