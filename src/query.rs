use crate::{
    catalog::{Dataset, id},
    config::Query,
    storage::ArchiveStorage,
};
use anyhow::{Result, ensure};
use duckdb::{Connection, params_from_iter, types::Value};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Search {
    #[serde(default)]
    pub filters: Vec<Filter>,
    #[serde(default)]
    pub columns: Vec<String>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    pub column: String,
    pub op: String,
    #[serde(default)]
    pub values: Vec<serde_json::Value>,
}
#[derive(Serialize)]
pub struct Record {
    pub object_id: String,
    pub row: u64,
    pub data: serde_json::Value,
    /// Typed BSON preview. The original bytes remain in data._coldctl_bson.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document: Option<serde_json::Value>,
}
#[derive(Serialize)]
pub struct Results {
    pub bytes_selected: u64,
    pub files_pruned: usize,
    pub records: Vec<Record>,
    pub truncated: bool,
    pub files_selected: usize,
    pub fingerprint: String,
    pub next_cursor: Option<String>,
    pub snapshot: String,
    pub effective_limit: usize,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    version: u8,
    snapshot: String,
    query: String,
    object: String,
    row: u64,
}
#[derive(Debug)]
pub struct CursorRejected;
impl std::fmt::Display for CursorRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid or stale cursor; restart retrieval with the original filters")
    }
}
impl std::error::Error for CursorRejected {}
pub struct Plan {
    pub bytes_selected: u64,
    pub files_pruned: usize,
    pub order_sql: String,
    pub bson: bool,
    pub _materialized: Vec<crate::storage::Materialized>,
    pub sql: String,
    pub values: Vec<Value>,
    pub files: Vec<(String, String)>,
    pub fingerprint: String,
    pub snapshot: String,
}
impl Plan {
    pub fn cursor(&self, object: &str, row: u64) -> Result<String> {
        Ok(serde_json::to_string(&Cursor {
            version: 1,
            snapshot: self.snapshot.clone(),
            query: self.fingerprint.clone(),
            object: object.into(),
            row,
        })?)
    }
}
pub fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}
pub fn plan(
    d: &Dataset,
    request: &Search,
    storage: &dyn ArchiveStorage,
    limit: usize,
    record: Option<(&str, u64)>,
) -> Result<Plan> {
    // Bind to catalog identity and contents, never temporary materialization paths.
    let mut snapshot_dataset = d.clone();
    snapshot_dataset.objects.sort_by(|a, b| a.id.cmp(&b.id));
    let snapshot = id(&serde_json::to_string(&snapshot_dataset)?);
    let fingerprint = id(&serde_json::to_string(&(
        &request.filters,
        &request.columns,
    ))?);
    let cursor = request
        .cursor
        .as_ref()
        .map(|text| -> Result<Cursor> {
            ensure!(text.len() <= 2048, "cursor too long");
            let cursor: Cursor = serde_json::from_str(text)?;
            ensure!(
                cursor.version == 1 && cursor.snapshot == snapshot && cursor.query == fingerprint,
                "cursor expired or query changed; restart retrieval"
            );
            ensure!(
                d.objects
                    .iter()
                    .any(|o| o.id == cursor.object && cursor.row < o.rows as u64),
                "invalid cursor position"
            );
            Ok(cursor)
        })
        .transpose()
        .map_err(|_| CursorRejected)?;
    ensure!(
        request.filters.len() <= 32 && request.columns.len() <= d.schema.len(),
        "too many filters or columns"
    );
    let columns = if request.columns.is_empty() {
        d.schema.iter().map(|c| c.name.clone()).collect()
    } else {
        request.columns.clone()
    };
    let bson = d.schema.iter().any(|c| c.kind == "mongodb_bson");
    if bson {
        ensure!(
            columns.iter().any(|c| c == "_id"),
            "BSON projections must include _id"
        );
    }
    let bson = bson && columns.iter().any(|c| c == "_coldctl_bson");
    for c in &columns {
        ensure!(d.schema.iter().any(|s| s.name == *c), "unknown column");
    }
    let mut predicates = vec![];
    let mut filter_values = vec![];
    for f in &request.filters {
        let column = d
            .schema
            .iter()
            .find(|c| c.name == f.column)
            .ok_or_else(|| anyhow::anyhow!("unknown filter column"))?;
        let op = f.op.to_ascii_uppercase();
        let count = match op.as_str() {
            "IS NULL" | "IS NOT NULL" => 0,
            "BETWEEN" => 2,
            "IN" => {
                ensure!(
                    !f.values.is_empty() && f.values.len() <= 100,
                    "IN needs 1–100 values"
                );
                f.values.len()
            }
            "=" | "!=" | ">" | ">=" | "<" | "<=" | "CONTAINS" | "STARTS WITH" => 1,
            _ => anyhow::bail!("unsupported operator"),
        };
        ensure!(f.values.len() == count, "wrong number of filter values");
        let null_op = count == 0;
        let allowed = match column.kind.as_str() {
            "number" | "timestamp" | "date" => {
                ["=", "!=", ">", ">=", "<", "<=", "BETWEEN", "IN"].contains(&op.as_str())
            }
            "mongodb_objectid" => {
                ["=", "!=", ">", ">=", "<", "<=", "BETWEEN", "IN"].contains(&op.as_str())
            }
            "text" => ["=", "!=", "IN", "CONTAINS", "STARTS WITH"].contains(&op.as_str()),
            "boolean" => ["=", "!=", "IN"].contains(&op.as_str()),
            _ => false,
        };
        ensure!(
            null_op || allowed,
            "operator is incompatible with column type"
        );
        for value in &f.values {
            let bound = match column.kind.as_str() {
                "number" => {
                    if let Some(n) = value.as_i64() {
                        Value::BigInt(n)
                    } else if let Some(n) = value.as_u64() {
                        Value::UBigInt(n)
                    } else {
                        Value::Double(
                            value
                                .as_f64()
                                .ok_or_else(|| anyhow::anyhow!("numeric value required"))?,
                        )
                    }
                }
                "boolean" => Value::Boolean(
                    value
                        .as_bool()
                        .ok_or_else(|| anyhow::anyhow!("boolean value required"))?,
                ),
                _ => {
                    let s = value
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("text value required"))?;
                    ensure!(s.len() <= 4096, "filter value too long");
                    if column.kind == "mongodb_objectid" {
                        ensure!(
                            s.len() == 24
                                && s.bytes()
                                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                            "canonical ObjectId required"
                        );
                    }
                    if column.kind == "timestamp" {
                        ensure!(
                            timestamp(s).is_some_and(|n| n.rem_euclid(1000) == 0),
                            "timestamp must be ISO local/UTC, with no offset and at most microsecond precision"
                        );
                    }
                    if column.kind == "date" {
                        ensure!(date(s).is_some(), "date must be YYYY-MM-DD");
                    }
                    Value::Text(s.into())
                }
            };
            filter_values.push(bound);
        }
        let c = quote(&f.column);
        let placeholder = match column.kind.as_str() {
            "timestamp" => "CAST(? AS TIMESTAMP)",
            "date" => "CAST(? AS DATE)",
            _ => "?",
        };
        predicates.push(match op.as_str() {
            "IS NULL" | "IS NOT NULL" => format!("{c} {op}"),
            "BETWEEN" => format!("{c} BETWEEN {placeholder} AND {placeholder}"),
            "IN" => format!("{c} IN ({})", vec![placeholder; count].join(",")),
            "CONTAINS" => format!("contains({c}, ?)"),
            "STARTS WITH" => format!("starts_with({c}, ?)"),
            _ => format!("{c} {op} {placeholder}"),
        });
    }
    let mut files = vec![];
    let mut materialized = vec![];
    let mut selected: Vec<_> = d
        .objects
        .iter()
        .filter(|o| {
            record.is_none_or(|(key, _)| key == o.id)
                && cursor.as_ref().is_none_or(|c| {
                    o.id > c.object || (o.id == c.object && c.row + 1 < o.rows as u64)
                })
                && !request.filters.iter().any(|f| excluded(o, f))
        })
        .collect();
    selected.sort_by(|a, b| a.id.cmp(&b.id));
    // With no predicate, footer counts prove which prefix contains the page
    // plus its look-ahead row. Filtered queries must not make this assumption.
    if request.filters.is_empty() && record.is_none() && limit > 0 {
        let mut remaining = limit as u64;
        let mut count = 0;
        for object in &selected {
            if remaining == 0 {
                break;
            }
            let skipped = cursor
                .as_ref()
                .filter(|c| c.object == object.id)
                .map_or(0, |c| c.row + 1);
            let available = (object.rows as u64).saturating_sub(skipped);
            remaining = remaining.saturating_sub(available);
            count += 1;
        }
        selected.truncate(count);
    }
    let files_pruned = d.objects.len() - selected.len();
    let bytes = selected
        .iter()
        .try_fold(0u64, |sum, o| sum.checked_add(o.stored.size))
        .ok_or_else(|| anyhow::anyhow!("selected archive size overflow"))?;
    storage.check_selection(bytes)?;
    let started = std::time::Instant::now();
    let objects: Vec<_> = selected.iter().map(|o| &o.stored).collect();
    let prepared = storage.materialize_many(&objects)?;
    ensure!(
        prepared.len() == selected.len(),
        "incomplete archive preparation"
    );
    for (o, item) in selected.into_iter().zip(prepared) {
        ensure!(
            storage
                .preparation_timeout()
                .is_none_or(|limit| started.elapsed() < limit),
            "remote query preparation timed out"
        );
        let path = item.path.clone();
        materialized.push(item);
        files.push((
            path.to_str()
                .ok_or_else(|| anyhow::anyhow!("non Unicode archive path"))?
                .into(),
            o.id.clone(),
        ));
    }
    if files.is_empty() && record.is_none() {
        // A typed empty relation avoids accessing even one irrelevant file.
        return Ok(Plan {
            bytes_selected: bytes,
            files_pruned,
            order_sql: String::new(),
            bson,
            _materialized: materialized,
            sql: String::new(),
            values: vec![],
            files,
            fingerprint,
            snapshot,
        });
    }
    ensure!(!files.is_empty(), "no archive objects selected");
    let mut values: Vec<_> = files.iter().map(|(p, _)| Value::Text(p.clone())).collect();
    values.extend(filter_values);
    // Local paths may change across restarts; order by immutable catalog object ID.
    let object_order = format!(
        "CASE filename {} END",
        files
            .iter()
            .map(|(path, object)| format!(
                "WHEN '{}' THEN '{}'",
                path.replace('\'', "''"),
                object.replace('\'', "''")
            ))
            .collect::<Vec<_>>()
            .join(" ")
    );
    if let Some(cursor) = cursor {
        predicates.push(format!(
            "({object_order} > ? OR ({object_order} = ? AND file_row_number > ?))"
        ));
        values.extend([
            Value::Text(cursor.object.clone()),
            Value::Text(cursor.object),
            Value::UBigInt(cursor.row),
        ]);
    }
    if let Some((_, row)) = record {
        predicates.push("file_row_number = ?".into());
        values.push(Value::UBigInt(row));
    }
    let where_sql = if predicates.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", predicates.join(" AND "))
    };
    let sql = format!(
        "SELECT {} FROM read_parquet([{}], union_by_name=false, hive_partitioning=false, filename=true, file_row_number=true){where_sql} ORDER BY {object_order}, file_row_number LIMIT {limit}",
        columns
            .iter()
            .map(|c| quote(c))
            .chain(["filename".into(), "file_row_number".into()])
            .collect::<Vec<_>>()
            .join(","),
        vec!["?"; files.len()].join(",")
    );
    Ok(Plan {
        bytes_selected: bytes,
        files_pruned,
        order_sql: object_order,
        bson,
        _materialized: materialized,
        sql,
        values,
        files,
        fingerprint,
        snapshot,
    })
}
pub fn connection(q: &Query, temp: &std::path::Path) -> Result<Connection> {
    let c = Connection::open_in_memory()?;
    c.execute_batch("SET autoinstall_known_extensions=false; SET autoload_known_extensions=false; LOAD parquet; LOAD json;")?;
    c.execute_batch(&format!("SET memory_limit='{}'; SET threads={}; SET temp_directory='{}'; SET max_temp_directory_size='{}B'; SET autoinstall_known_extensions=false; SET autoload_known_extensions=false;",
        q.memory_limit, q.threads, temp.to_string_lossy().replace('\'',"''"), q.max_export_bytes))?;
    Ok(c)
}
struct Cancellation {
    cancelled: AtomicBool,
    handle: Mutex<Option<Arc<duckdb::InterruptHandle>>>,
}
struct Guard(Arc<Cancellation>);
struct Monitor {
    finished: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Drop for Monitor {
    fn drop(&mut self) {
        self.finished.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        self.0.cancelled.store(true, Ordering::SeqCst);
        if let Ok(h) = self.0.handle.lock() {
            if let Some(h) = h.as_ref() {
                h.interrupt();
            }
        }
    }
}
pub async fn execute<T: Send + 'static>(
    q: Query,
    work_dir: PathBuf,
    semaphore: Arc<tokio::sync::Semaphore>,
    work: impl FnOnce(Connection) -> Result<T> + Send + 'static,
) -> Result<T> {
    let permit = semaphore
        .try_acquire_owned()
        .map_err(|_| anyhow::anyhow!("query capacity reached; retry later"))?;
    execute_with_permit(q, work_dir, permit, work).await
}
pub async fn execute_with_permit<T: Send + 'static>(
    q: Query,
    work_dir: PathBuf,
    permit: tokio::sync::OwnedSemaphorePermit,
    work: impl FnOnce(Connection) -> Result<T> + Send + 'static,
) -> Result<T> {
    let state = Arc::new(Cancellation {
        cancelled: AtomicBool::new(false),
        handle: Mutex::new(None),
    });
    let guard = Guard(state.clone());
    let timeout = q.timeout_seconds;
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let temp = tempfile::tempdir_in(work_dir)?;
        let c = connection(&q, temp.path())?;
        *state
            .handle
            .lock()
            .map_err(|_| anyhow::anyhow!("cancellation unavailable"))? = Some(c.interrupt_handle());
        ensure!(!state.cancelled.load(Ordering::SeqCst), "query cancelled");
        let finished = Arc::new(AtomicBool::new(false));
        let done = finished.clone();
        let monitor = Monitor {
            finished,
            thread: Some(std::thread::spawn(move || {
                while !done.load(Ordering::SeqCst) {
                    if state.cancelled.load(Ordering::SeqCst) {
                        if let Ok(handle) = state.handle.lock() {
                            if let Some(h) = handle.as_ref() {
                                h.interrupt();
                            }
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
            })),
        };
        let _monitor = monitor;
        work(c)
    });
    let result = tokio::time::timeout(std::time::Duration::from_secs(timeout), task).await;
    drop(guard);
    result
        .map_err(|_| anyhow::anyhow!("query timed out"))?
        .map_err(|_| anyhow::anyhow!("query worker failed"))?
}
pub fn search(connection: Connection, p: Plan, limit: usize) -> Result<Results> {
    // Close DuckDB's file handles before removing owned inputs, including on error.
    let _materialized = &p._materialized;
    let c = connection;
    if p.files.is_empty() {
        return Ok(Results {
            bytes_selected: p.bytes_selected,
            files_pruned: p.files_pruned,
            records: vec![],
            truncated: false,
            files_selected: 0,
            fingerprint: p.fingerprint,
            next_cursor: None,
            snapshot: p.snapshot,
            effective_limit: limit,
        });
    }
    let mut stmt = c.prepare(&format!(
        "SELECT to_json(t), filename, file_row_number FROM ({}) t ORDER BY {}, file_row_number",
        p.sql, p.order_sql
    ))?;
    let mut rows = stmt.query(params_from_iter(p.values.iter()))?;
    let mut records = vec![];
    while let Some(row) = rows.next()? {
        let mut data: serde_json::Value = serde_json::from_str(&row.get::<_, String>(0)?)?;
        let path: String = row.get(1)?;
        let row_number: u64 = row.get(2)?;
        if let Some(obj) = data.as_object_mut() {
            obj.remove("filename");
            obj.remove("file_row_number");
        }
        let object_id = p
            .files
            .iter()
            .find(|(f, _)| f == &path)
            .ok_or_else(|| anyhow::anyhow!("unregistered result object"))?
            .1
            .clone();
        records.push(Record {
            object_id,
            row: row_number,
            document: if p.bson {
                Some(crate::bson_envelope::preview(&data)?)
            } else {
                None
            },
            data,
        });
    }
    let truncated = records.len() > limit;
    records.truncate(limit);
    let next_cursor = if truncated {
        records
            .last()
            .map(|r| p.cursor(&r.object_id, r.row))
            .transpose()?
    } else {
        None
    };
    Ok(Results {
        bytes_selected: p.bytes_selected,
        files_pruned: p.files_pruned,
        records,
        truncated,
        files_selected: p.files.len(),
        fingerprint: p.fingerprint,
        next_cursor,
        snapshot: p.snapshot,
        effective_limit: limit,
    })
}

fn timestamp(value: &str) -> Option<i128> {
    let v = value.strip_suffix('Z').unwrap_or(value);
    let naive = chrono::NaiveDateTime::parse_from_str(v, "%Y-%m-%dT%H:%M:%S%.f")
        .ok()
        .or_else(|| chrono::NaiveDateTime::parse_from_str(v, "%Y-%m-%d %H:%M:%S%.f").ok())
        .or_else(|| {
            chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d")
                .ok()?
                .and_hms_opt(0, 0, 0)
        })?;
    Some(
        naive.and_utc().timestamp() as i128 * 1_000_000_000
            + naive.and_utc().timestamp_subsec_nanos() as i128,
    )
}
fn date(value: &str) -> Option<i128> {
    let date = chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d").ok()?;
    Some(
        date.signed_duration_since(chrono::NaiveDate::from_ymd_opt(1970, 1, 1)?)
            .num_days() as i128,
    )
}
fn excluded(object: &crate::catalog::Object, filter: &Filter) -> bool {
    let Some(range) = object.ranges.get(&filter.column) else {
        return false;
    };
    if range.kind == "utf8" {
        // Only binary UTF-8 equality/IN comparisons; no numeric coercion,
        // prefix guesses, or locale-dependent order assumptions.
        if !["=", "IN"].contains(&filter.op.to_ascii_uppercase().as_str())
            || filter.values.is_empty()
        {
            return false;
        }
        return filter.values.iter().all(|value| {
            value.as_str().is_some_and(|value| {
                value.as_bytes() < range.min.as_bytes() || value.as_bytes() > range.max.as_bytes()
            })
        });
    }
    let (Ok(min), Ok(max)) = (range.min.parse::<i128>(), range.max.parse::<i128>()) else {
        return false;
    };
    let values: Option<Vec<i128>> = filter
        .values
        .iter()
        .map(|v| match range.kind.as_str() {
            "integer" => v
                .as_i64()
                .map(|v| v as i128)
                .or_else(|| v.as_u64().map(|v| v as i128)),
            "timestamp_ns" => timestamp(v.as_str()?),
            "date_days" => date(v.as_str()?),
            _ => None,
        })
        .collect();
    let Some(values) = values else {
        return false;
    };
    let Some(first) = values.first() else {
        return false;
    };
    match filter.op.to_ascii_uppercase().as_str() {
        "=" => *first < min || *first > max,
        "!=" => min == max && min == *first,
        ">" => max <= *first,
        ">=" => max < *first,
        "<" => min >= *first,
        "<=" => min > *first,
        "BETWEEN" if values.len() == 2 => max < values[0] || min > values[1],
        "IN" => values.iter().all(|v| *v < min || *v > max),
        _ => false,
    }
}
