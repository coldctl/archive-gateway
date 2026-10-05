//! Generate partitioned data and benchmark the actual catalog and query path.
use anyhow::{Result, ensure};
use clap::Parser;
use coldctl_archive::{
    catalog::Catalog,
    config::Query,
    query::{self, Search},
    storage::LocalStorage,
};
use duckdb::Connection;
use serde_json::{Value, json};
use std::{path::PathBuf, time::Instant};

#[derive(Parser)]
struct Args {
    #[arg(long, default_value_t = 1_000_000)]
    rows: u64,
    #[arg(long, default_value = "archive")]
    output: PathBuf,
}
fn main() -> Result<()> {
    let args = Args::parse();
    ensure!(
        args.rows > 0 && args.rows <= 100_000_000,
        "rows must be 1–100M"
    );
    std::fs::create_dir_all(&args.output)?;
    let root = args.output.canonicalize()?;
    let temporary = tempfile::tempdir()?;
    let q = Query::default();
    let generator = query::connection(&q, temporary.path())?;
    for month in 1..=12u64 {
        let start = (month - 1) * args.rows / 12;
        let end = month * args.rows / 12;
        let path = root.join(format!(
            "demo/events/year=2024/month={month:02}/part.parquet"
        ));
        ensure!(
            !path.exists(),
            "refusing to overwrite existing benchmark archive"
        );
        std::fs::create_dir_all(path.parent().unwrap())?;
        generator.execute_batch(&format!("COPY (SELECT i::BIGINT AS id, (i%1000)::BIGINT AS org_id, CASE WHEN i%4=0 THEN 'HIGH' ELSE 'LOW' END AS severity, TIMESTAMP '2024-{month:02}-01' + (i%27) * INTERVAL '1 day' AS created_at, 'record-' || i AS payload FROM range({start},{end}) t(i)) TO '{}' (FORMAT PARQUET, ROW_GROUP_SIZE 122880)",path.to_string_lossy().replace('\'',"''")))?;
    }
    let storage = LocalStorage::new(&root)?;
    let catalog = Catalog::open(&temporary.path().join("catalog.sqlite"))?;
    catalog.bind_storage(&root)?;
    let start = Instant::now();
    catalog.refresh(&storage, &root)?;
    println!(
        "{}",
        json!({"operation":"catalog_refresh","duration_ms":start.elapsed().as_millis(),"rows":args.rows})
    );
    let d = catalog
        .datasets()?
        .into_iter()
        .find(|d| d.tenant == "demo" && d.name == "events")
        .ok_or_else(|| anyhow::anyhow!("benchmark dataset missing"))?;
    let filters = [
        (
            "single_id",
            json!({"filters":[{"column":"id","op":"=","values":[args.rows/2]}]}),
        ),
        (
            "org_lookup",
            json!({"filters":[{"column":"org_id","op":"=","values":[183]}]}),
        ),
        (
            "date_range",
            json!({"filters":[{"column":"created_at","op":"BETWEEN","values":["2024-02-01","2024-02-28"]}]}),
        ),
        (
            "date_and_org",
            json!({"filters":[{"column":"created_at","op":"BETWEEN","values":["2024-02-01","2024-02-28"]},{"column":"org_id","op":"=","values":[183]}]}),
        ),
        (
            "multi_column",
            json!({"columns":["id","org_id","severity","created_at"],"filters":[{"column":"org_id","op":"IN","values":[183,184]},{"column":"severity","op":"=","values":["HIGH"]}]}),
        ),
        ("first_page", json!({})),
    ];
    for (name, request) in filters {
        let request: Search = serde_json::from_value(request)?;
        let profile = temporary.path().join(format!("profile-{name}.json"));
        let c = profiled(&q, temporary.path(), &profile)?;
        let start = Instant::now();
        let p = query::plan(&d, &request, &storage, 101, None)?;
        let result = query::search(c, p, 100)?;
        let stats: Value = std::fs::read(&profile)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or(Value::Null);
        println!(
            "{}",
            json!({"operation":name,"duration_ms":start.elapsed().as_millis(),"files_selected":result.files_selected,"rows_returned":result.records.len(),"cpu_seconds":stats["cpu_time"],"duckdb_peak_buffer_bytes":stats["system_peak_buffer_memory"],"bytes_read":stats["total_bytes_read"]})
        );
    }
    let request: Search =
        serde_json::from_value(json!({"filters":[{"column":"org_id","op":"=","values":[183]}]}))?;
    let p = query::plan(&d, &request, &storage, q.max_export_rows, None)?;
    let path = temporary.path().join("export.parquet");
    let c = query::connection(&q, temporary.path())?;
    let start = Instant::now();
    c.execute(
        &format!(
            "COPY (SELECT * EXCLUDE(filename,file_row_number) FROM ({})) TO '{}' (FORMAT PARQUET)",
            p.sql,
            path.to_string_lossy().replace('\'', "''")
        ),
        duckdb::params_from_iter(p.values.iter()),
    )?;
    println!(
        "{}",
        json!({"operation":"export","duration_ms":start.elapsed().as_millis(),"files_selected":p.files.len(),"output_bytes":std::fs::metadata(path)?.len()})
    );
    Ok(())
}
fn profiled(q: &Query, temp: &std::path::Path, path: &std::path::Path) -> Result<Connection> {
    let c = query::connection(q, temp)?;
    c.execute_batch(&format!(
        "PRAGMA enable_profiling='json'; SET profiling_output='{}';",
        path.to_string_lossy().replace('\'', "''")
    ))?;
    Ok(c)
}
