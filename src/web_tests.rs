use super::*;
use crate::storage::LocalStorage;
use axum::{body::to_bytes, http::Request};
use serde_json::{Value, json};
use tower::ServiceExt;

const TOKEN: &str = "test-token-with-at-least-32-characters";
struct Fixture {
    _dir: tempfile::TempDir,
    app: Arc<App>,
    d: Dataset,
}
fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("archive");
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let c = duckdb::Connection::open_in_memory().unwrap();
    for (tenant, month) in [("demo", 1), ("demo", 2), ("other", 1)] {
        let path = root.join(format!(
            "{tenant}/events/year=2024/month={month:02}/part.parquet"
        ));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        c.execute_batch(&format!("COPY (SELECT {month}::BIGINT AS id, 183::BIGINT AS org_id, 'HIGH' AS severity, TIMESTAMP '2024-{month:02}-15 12:00:00' AS created_at, [1,2,3] AS nested) TO '{}' (FORMAT PARQUET)",path.to_string_lossy().replace('\'',"''"))).unwrap();
    }
    let storage = Arc::new(LocalStorage::new(&root).unwrap());
    let catalog = Arc::new(Catalog::open(&state.join("catalog.sqlite")).unwrap());
    catalog.bind_storage(&root).unwrap();
    catalog.refresh(storage.as_ref(), &root).unwrap();
    let d = catalog
        .datasets()
        .unwrap()
        .into_iter()
        .find(|d| d.tenant == "demo")
        .unwrap();
    let config = Config {
        storage: root,
        state_dir: state,
        ..Config::default()
    };
    config.validate().unwrap();
    let app = Arc::new(App {
        config,
        storage,
        catalog,
        auth: Auth::testing(
            TOKEN,
            Principal {
                name: "tester".into(),
                tenants: vec!["demo".into()],
                admin: false,
            },
        ),
        workers: Arc::new(tokio::sync::Semaphore::new(2)),
        jobs: Mutex::new(HashMap::new()),
        tickets: Mutex::new(HashMap::new()),
    });
    Fixture { _dir: dir, app, d }
}
async fn call(
    f: &Fixture,
    method: &str,
    uri: &str,
    body: Option<Value>,
    token: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let body = if let Some(body) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(body.to_string())
    } else {
        Body::empty()
    };
    let response = router(f.app.clone())
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}
#[tokio::test]
async fn tenant_isolation_and_no_raw_sources() {
    let f = fixture();
    assert_eq!(
        call(&f, "GET", "/api/datasets", None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&f, "GET", "/api/datasets", None, Some("wrong"))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, list) = call(&f, "GET", "/api/datasets", None, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 1);
    let other = f
        .app
        .catalog
        .datasets()
        .unwrap()
        .into_iter()
        .find(|d| d.tenant == "other")
        .unwrap();
    for path in [
        format!("/api/datasets/{}", other.id),
        format!("/api/datasets/{}/schema", other.id),
        format!(
            "/api/datasets/{}/archives/{}/download",
            other.id, other.objects[0].id
        ),
    ] {
        assert_eq!(
            call(&f, "GET", &path, None, Some(TOKEN)).await.0,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        call(
            &f,
            "POST",
            "/api/admin/catalog/refresh",
            Some(json!({})),
            Some(TOKEN)
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let uri = format!("/api/datasets/{}/search", f.d.id);
    assert_eq!(
        call(
            &f,
            "POST",
            &uri,
            Some(json!({"source":"/etc/passwd"})),
            Some(TOKEN)
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        call(
            &f,
            "POST",
            &uri,
            Some(json!({"filters":[{"column":"id) OR 1=1--","op":"=","values":[1]}]})),
            Some(TOKEN)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (status, result) = call(
        &f,
        "POST",
        &uri,
        Some(json!({"filters":[{"column":"severity","op":"=","values":["' OR 1=1 --"]}]})),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["records"].as_array().unwrap().len(), 0);
}
#[tokio::test]
async fn catalog_pruning_projection_record_and_staleness() {
    let f = fixture();
    assert_eq!(f.d.record_count, 2);
    let ids: Vec<_> = f.d.objects.iter().map(|o| o.id.clone()).collect();
    f.app
        .catalog
        .refresh(f.app.storage.as_ref(), &f.app.config.storage)
        .unwrap();
    assert_eq!(
        ids,
        f.app
            .catalog
            .dataset(&f.d.id)
            .unwrap()
            .objects
            .iter()
            .map(|o| o.id.clone())
            .collect::<Vec<_>>()
    );
    let uri = format!("/api/datasets/{}/search", f.d.id);
    let (_,result) = call(&f,"POST",&uri,Some(json!({"columns":["id"],"filters":[{"column":"created_at","op":"BETWEEN","values":["2024-02-01","2024-02-28"]}]})),Some(TOKEN)).await;
    assert_eq!(result["files_selected"], 1);
    assert_eq!(result["records"][0]["data"], json!({"id":2}));
    let r = &result["records"][0];
    let uri = format!(
        "/api/datasets/{}/records/{}/{}",
        f.d.id,
        r["object_id"].as_str().unwrap(),
        r["row"]
    );
    let (status, record) = call(&f, "GET", &uri, None, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(record["nested"], json!([1, 2, 3]));
    let uri = format!("/api/datasets/{}/search", f.d.id);
    let (_, result) = call(
        &f,
        "POST",
        &uri,
        Some(json!({"filters":[{"column":"created_at","op":"<","values":["2020-01-01"]}]})),
        Some(TOKEN),
    )
    .await;
    assert_eq!(result["files_selected"], 0);
    assert_eq!(result["records"], json!([]));
    std::fs::remove_file(f.app.storage.resolve(&f.d.objects[0].stored.key).unwrap()).unwrap();
    assert_eq!(
        call(&f, "POST", &uri, Some(json!({})), Some(TOKEN)).await.0,
        StatusCode::BAD_REQUEST
    );
}
#[tokio::test]
async fn exports_all_formats_and_single_use_download_ticket() {
    let f = fixture();
    for format in ["csv", "parquet", "jsonl"] {
        let (status,job) = call(&f,"POST","/api/exports",Some(json!({"dataset_id":f.d.id,"format":format,"search":{"columns":["id","severity"],"filters":[{"column":"id","op":"=","values":[2]}]}})),Some(TOKEN)).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let id = job["id"].as_str().unwrap();
        let mut ready = false;
        for _ in 0..200 {
            let (_, j) = call(&f, "GET", &format!("/api/exports/{id}"), None, Some(TOKEN)).await;
            assert_ne!(j["status"], "FAILED");
            if j["status"] == "READY" {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(ready, "export did not complete");
        let (_, ticket) = call(
            &f,
            "POST",
            "/api/downloads",
            Some(json!({"kind":"export","id":id})),
            Some(TOKEN),
        )
        .await;
        let url = ticket["url"].as_str().unwrap();
        let response = router(f.app.clone())
            .oneshot(Request::builder().uri(url).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 16 * 1024 * 1024)
            .await
            .unwrap();
        assert!(!bytes.is_empty());
        match format {
            "csv" => assert!(
                String::from_utf8(bytes.to_vec())
                    .unwrap()
                    .contains("2,HIGH")
            ),
            "parquet" => assert_eq!(&bytes[..4], b"PAR1"),
            _ => {
                let row: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(row, json!({"id":2,"severity":"HIGH"}));
            }
        }
        assert_eq!(
            call(&f, "GET", url, None, None).await.0,
            StatusCode::NOT_FOUND
        );
    }
}
#[tokio::test]
async fn filter_operators_and_first_page_limits() {
    let f = fixture();
    let uri = format!("/api/datasets/{}/search", f.d.id);
    for (column, op, values, count) in [
        ("id", "=", json!([2]), 1),
        ("id", "!=", json!([2]), 1),
        ("id", ">", json!([1]), 1),
        ("id", ">=", json!([1]), 2),
        ("id", "<", json!([2]), 1),
        ("id", "<=", json!([2]), 2),
        ("id", "BETWEEN", json!([1, 2]), 2),
        ("id", "IN", json!([2]), 1),
        ("id", "IS NULL", json!([]), 0),
        ("id", "IS NOT NULL", json!([]), 2),
        ("severity", "contains", json!(["IG"]), 2),
        ("severity", "starts with", json!(["HI"]), 2),
    ] {
        let (status, result) = call(
            &f,
            "POST",
            &uri,
            Some(json!({"filters":[{"column":column,"op":op,"values":values}]})),
            Some(TOKEN),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "operator {op} failed");
        assert_eq!(
            result["records"].as_array().unwrap().len(),
            count,
            "operator {op} returned wrong rows"
        );
    }
    let (status, result) = call(&f, "POST", &uri, Some(json!({"limit":1})), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["records"].as_array().unwrap().len(), 1);
    assert_eq!(result["truncated"], true);
    for body in [
        json!({"limit":0}),
        json!({"filters":[{"column":"id","op":"IN","values":[]}]}),
        json!({"filters":[{"column":"severity","op":">","values":["a"]}]}),
        json!({"filters":[{"column":"id","op":"=","values":["wrong-type"]}]}),
    ] {
        assert_eq!(
            call(&f, "POST", &uri, Some(body), Some(TOKEN)).await.0,
            StatusCode::BAD_REQUEST
        );
    }
}
#[test]
fn storage_and_config_boundaries() {
    let f = fixture();
    for path in [
        "../outside.parquet",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "s3://unrelated/file.parquet",
    ] {
        assert!(f.app.storage.resolve(path).is_err());
    }
    assert!(f.app.catalog.bind_storage(f._dir.path()).is_err());
    let mut c = f.app.config.clone();
    c.query.concurrency = 0;
    assert!(c.validate().is_err());
    for limit in ["", "0GB", "GB", "1e3GB", "4GB'; DROP TABLE x;--"] {
        let mut c = f.app.config.clone();
        c.query.memory_limit = limit.into();
        assert!(
            c.validate().is_err(),
            "accepted malformed memory limit: {limit}"
        );
    }
}
#[test]
fn failed_refresh_preserves_previous_snapshot() {
    let f = fixture();
    let path = f.app.config.storage.join("demo/events/broken.parquet");
    std::fs::write(path, b"not a parquet file").unwrap();
    assert!(
        f.app
            .catalog
            .refresh(f.app.storage.as_ref(), &f.app.config.storage)
            .is_err()
    );
    assert_eq!(f.app.catalog.dataset(&f.d.id).unwrap().record_count, 2);
}
#[tokio::test]
async fn dropped_query_interrupts_native_work() {
    let dir = tempfile::tempdir().unwrap();
    let workers = Arc::new(tokio::sync::Semaphore::new(1));
    let (started, running) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(query::execute(
        crate::config::Query::default(),
        dir.path().into(),
        workers.clone(),
        move |c| {
            let _ = started.send(());
            c.query_row(
                "SELECT sum(sin(i)) FROM range(1000000000000) t(i)",
                [],
                |r| r.get::<_, f64>(0),
            )
            .map_err(Into::into)
        },
    ));
    running.await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    for _ in 0..200 {
        if workers.available_permits() == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("dropped native query did not release capacity");
}
#[tokio::test]
async fn native_query_timeout_releases_worker() {
    let dir = tempfile::tempdir().unwrap();
    let workers = Arc::new(tokio::sync::Semaphore::new(1));
    let q = crate::config::Query {
        timeout_seconds: 1,
        ..crate::config::Query::default()
    };
    let result = query::execute(q, dir.path().into(), workers.clone(), |c| {
        c.query_row(
            "SELECT sum(sin(i)) FROM range(1000000000000) t(i)",
            [],
            |r| r.get::<_, f64>(0),
        )
        .map_err(Into::into)
    })
    .await;
    assert_eq!(result.unwrap_err().to_string(), "query timed out");
    for _ in 0..200 {
        if workers.available_permits() == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed-out native worker did not release capacity");
}
