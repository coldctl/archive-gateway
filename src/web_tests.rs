use super::*;
use crate::storage::LocalStorage;
use axum::{body::to_bytes, http::Request};
use serde_json::{Value, json};
use tower::ServiceExt;

const TOKEN: &str = "test-token-with-at-least-32-characters";

#[test]
fn dataset_grants_do_not_cross_datasets_tenants_or_session_expiry() {
    let f = fixture();
    let mut p = Principal {
        name: "reader".into(),
        tenants: vec!["demo".into()],
        admin: true,
        expires_at: None,
        grants: Some(vec![crate::auth::Grant {
            tenant: f.d.tenant.clone(),
            dataset: f.d.name.clone(),
            columns: vec!["id".into()],
        }]),
    };
    assert!(p.view(f.d.clone()).is_some());
    let mut other = f.d.clone();
    other.name.push_str("-other");
    assert!(p.view(other).is_none());
    let mut other = f.d.clone();
    other.tenant.push_str("-other");
    assert!(p.view(other).is_none());
    p.expires_at = Some(chrono::Utc::now().timestamp() - 1);
    assert!(p.view(f.d.clone()).is_none());
    assert!(!p.original_allowed(&f.d, &f.d.objects[0].id));
}

#[test]
fn signed_catalog_discovers_schema_versions_and_isolates_rejected_archives() {
    use crate::storage::ArchiveStorage;
    use sha2::{Digest, Sha256};
    let f = fixture();
    let dataset = uuid::Uuid::new_v4().to_string();
    let mut trust = None;
    let mut manifests = vec![];
    for version in 0..3 {
        let job = uuid::Uuid::new_v4().to_string();
        let dir = f.app.config.storage.join(&job);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("batch-00000001.parquet");
        let connection = duckdb::Connection::open_in_memory().unwrap();
        connection
            .execute_batch(&format!(
                "COPY (SELECT 1::BIGINT AS id{}) TO '{}' (FORMAT PARQUET)",
                if version == 1 {
                    ", 'private' AS new_secret"
                } else {
                    ""
                },
                path.to_string_lossy().replace('\'', "''")
            ))
            .unwrap();
        let data = std::fs::read(path).unwrap();
        let (binding, mut bytes) = crate::trust::tests::signed(
            json!({"format_version":2,"job_id":job,"plan":{"policy":{"id":dataset}},"rows":1,"objects":[{"object":{"key":format!("{job}/batch-00000001.parquet"),"bytes":data.len(),"sha256":format!("{:x}",Sha256::digest(data))},"rows":1}]}),
        );
        if version == 2 {
            let mut bad: Value = serde_json::from_slice(&bytes).unwrap();
            bad["rows"] = 7.into();
            bytes = serde_json::to_vec(&bad).unwrap();
        }
        let manifest = dir.join("manifest.json");
        std::fs::write(&manifest, bytes).unwrap();
        manifests.push(manifest);
        trust = Some(binding);
    }
    let storage = crate::trust::SignedLocal::new(&f.app.config.storage, trust.unwrap()).unwrap();
    assert_eq!(storage.discover().unwrap().len(), 2);
    f.app.catalog.refresh_with_layout(&storage, None).unwrap();
    let versions = f.app.catalog.datasets().unwrap();
    assert_eq!(versions.len(), 2);
    let principal = Principal {
        name: "reader".into(),
        tenants: vec![],
        admin: false,
        expires_at: None,
        grants: Some(vec![crate::auth::Grant {
            tenant: "administrator-owned".into(),
            dataset: dataset.clone(),
            columns: vec!["id".into()],
        }]),
    };
    for version in versions {
        assert_eq!(version.name, dataset);
        assert_eq!(principal.view(version.clone()).unwrap().schema.len(), 1);
        assert_eq!(
            principal.original_allowed(&version, &version.objects[0].id),
            version.schema.len() == 1
        );
    }
    std::fs::write(&manifests[0], b"tampered").unwrap();
    assert_eq!(
        f.app.catalog.refresh_with_layout(&storage, None).unwrap(),
        1
    );
}

#[tokio::test]
async fn column_grants_cover_schema_search_record_exports_and_originals() {
    let mut f = fixture();
    Arc::get_mut(&mut f.app).unwrap().auth = Auth::testing(
        TOKEN,
        Principal {
            name: "restricted".into(),
            tenants: vec!["demo".into()],
            admin: true,
            expires_at: None,
            grants: Some(vec![crate::auth::Grant {
                tenant: "demo".into(),
                dataset: "events".into(),
                columns: vec!["id".into()],
            }]),
        },
    );
    let id = &f.d.id;
    let (_, detail) = call(&f, "GET", &format!("/api/datasets/{id}"), None, Some(TOKEN)).await;
    assert_eq!(detail["schema"].as_array().unwrap().len(), 1);
    assert!(!detail.to_string().contains("severity"));
    // Hive partition values for ungranted columns must not leak through object keys.
    assert!(!detail.to_string().contains("year="));
    assert!(!detail.to_string().contains("month="));
    for o in detail["objects"].as_array().unwrap() {
        assert_eq!(
            o["stored"]["key"],
            format!("object-{}", o["id"].as_str().unwrap())
        );
    }
    let (_, data) = call(
        &f,
        "POST",
        &format!("/api/datasets/{id}/search"),
        Some(json!({})),
        Some(TOKEN),
    )
    .await;
    assert_eq!(data["records"][0]["data"].as_object().unwrap().len(), 1);
    for body in [
        json!({"columns":["severity"]}),
        json!({"filters":[{"column":"severity","op":"=","values":["HIGH"]}]}),
    ] {
        assert_eq!(
            call(
                &f,
                "POST",
                &format!("/api/datasets/{id}/search"),
                Some(body),
                Some(TOKEN)
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    let object = &f.d.objects[0].id;
    assert_eq!(
        call(
            &f,
            "POST",
            "/api/downloads",
            Some(json!({"kind":"archive","dataset_id":id,"object_id":object})),
            Some(TOKEN)
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let (_, record) = call(
        &f,
        "GET",
        &format!("/api/datasets/{id}/records/{object}/0"),
        None,
        Some(TOKEN),
    )
    .await;
    assert_eq!(record.as_object().unwrap().len(), 1);
    assert_eq!(
        call(
            &f,
            "GET",
            &format!("/api/datasets/{id}/archives/{object}/download"),
            None,
            Some(TOKEN)
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &f,
            "POST",
            "/api/exports",
            Some(json!({"dataset_id":id,"format":"csv","search":{"columns":["severity"]}})),
            Some(TOKEN)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    for format in ["csv", "jsonl", "parquet"] {
        let (status, job) = call(
            &f,
            "POST",
            "/api/exports",
            Some(json!({"dataset_id":id,"format":format,"search":{}})),
            Some(TOKEN),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{job}");
        let export = job["id"].as_str().unwrap();
        for _ in 0..200 {
            let (_, job) = call(
                &f,
                "GET",
                &format!("/api/exports/{export}"),
                None,
                Some(TOKEN),
            )
            .await;
            assert_ne!(job["status"], "FAILED");
            if job["status"] == "READY" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let response = router(f.app.clone())
            .oneshot(
                Request::builder()
                    .uri(format!("/api/exports/{export}/download"))
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        if format == "parquet" {
            let mut file = tempfile::NamedTempFile::new().unwrap();
            std::io::Write::write_all(&mut file, &bytes).unwrap();
            use parquet::file::reader::FileReader;
            let reader = parquet::file::reader::SerializedFileReader::new(
                std::fs::File::open(file.path()).unwrap(),
            )
            .unwrap();
            assert_eq!(
                reader
                    .metadata()
                    .file_metadata()
                    .schema_descr()
                    .num_columns(),
                1
            );
        } else {
            assert!(
                !String::from_utf8(bytes.to_vec())
                    .unwrap()
                    .contains("severity")
            );
        }
    }
    let other = f
        .app
        .catalog
        .datasets()
        .unwrap()
        .into_iter()
        .find(|d| d.tenant != "demo")
        .unwrap();
    assert_eq!(
        call(
            &f,
            "GET",
            &format!("/api/datasets/{}", other.id),
            None,
            Some(TOKEN)
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn file_pruning_preserves_filtered_and_paginated_results() {
    let f = fixture();
    // Each existing file contains one row: the plan can prove only one file
    // is needed when its requested limit is one.
    let plan = query::plan(&f.d, &Search::default(), f.app.storage.as_ref(), 1, None).unwrap();
    assert_eq!(plan.files.len(), 1);
    assert_eq!(plan.files_pruned, 1);
    assert!(plan.bytes_selected < f.d.size_bytes);
    let request: Search = serde_json::from_value(
        json!({"filters":[{"column":"severity","op":"=","values":["MISSING"]}]}),
    )
    .unwrap();
    let plan = query::plan(&f.d, &request, f.app.storage.as_ref(), 101, None).unwrap();
    assert!(plan.files.is_empty());
    assert_eq!(plan.bytes_selected, 0);
    let request: Search = serde_json::from_value(
        json!({"filters":[{"column":"severity","op":"IN","values":["MISSING","HIGH"]}]}),
    )
    .unwrap();
    let plan = query::plan(&f.d, &request, f.app.storage.as_ref(), 1, None).unwrap();
    assert_eq!(
        plan.files.len(),
        2,
        "filtered limit cannot use unfiltered footer counts"
    );
    // Unknown/missing statistics must always fall back to a scan.
    let mut no_stats = f.d.clone();
    for object in &mut no_stats.objects {
        object.ranges.clear();
    }
    let plan = query::plan(&no_stats, &request, f.app.storage.as_ref(), 1, None).unwrap();
    assert_eq!(plan.files.len(), 2);
}

#[tokio::test]
async fn pagination_is_complete_bound_to_query_and_rejects_catalog_changes() {
    let f = fixture();
    let uri = format!("/api/datasets/{}/search", f.d.id);
    let (status, first) = call(&f, "POST", &uri, Some(json!({"limit":1})), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["truncated"], true);
    assert_eq!(first["effective_limit"], 1);
    let cursor = first["next_cursor"].clone();
    assert!(cursor.is_string());
    // An unchanged refresh and changed page size must preserve the sequence.
    f.app
        .catalog
        .refresh(f.app.storage.as_ref(), &f.app.config.storage)
        .unwrap();
    let (status, second) = call(
        &f,
        "POST",
        &uri,
        Some(json!({"limit":20,"cursor":cursor})),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["records"].as_array().unwrap().len(), 1);
    assert_eq!(
        second["files_selected"], 1,
        "exhausted cursor object is skipped"
    );
    assert_eq!(second["truncated"], false);
    assert!(second["next_cursor"].is_null());
    assert_ne!(
        first["records"][0]["data"]["id"],
        second["records"][0]["data"]["id"]
    );
    for request in [
        json!({"cursor":"garbage"}),
        json!({"cursor":cursor,"columns":["id"]}),
        json!({"cursor":cursor,"filters":[{"column":"id","op":"=","values":[1]}]}),
    ] {
        assert_eq!(
            call(&f, "POST", &uri, Some(request), Some(TOKEN)).await.0,
            StatusCode::CONFLICT
        );
    }
    assert_eq!(
        call(&f, "POST", &uri, Some(json!({"cursor":cursor})), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    std::fs::remove_file(f.app.config.storage.join(&f.d.objects[0].stored.key)).unwrap();
    f.app
        .catalog
        .refresh(f.app.storage.as_ref(), &f.app.config.storage)
        .unwrap();
    assert_eq!(
        call(
            &f,
            "POST",
            &uri,
            Some(json!({"cursor":cursor})),
            Some(TOKEN)
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
}

async fn ready_export(f: &Fixture, request: Value) -> Value {
    let (status, job) = call(f, "POST", "/api/exports", Some(request), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{job}");
    for _ in 0..400 {
        let (_, j) = call(
            f,
            "GET",
            &format!("/api/exports/{}", job["id"].as_str().unwrap()),
            None,
            Some(TOKEN),
        )
        .await;
        assert_ne!(j["status"], "FAILED", "{j}");
        if j["status"] == "READY" {
            return j;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("export did not complete");
}

#[tokio::test]
async fn export_continuation_and_range_download_survive_recovery() {
    let mut f = fixture();
    Arc::get_mut(&mut f.app)
        .unwrap()
        .config
        .query
        .max_export_rows = 1;
    let first = ready_export(&f, json!({"dataset_id":f.d.id,"format":"jsonl"})).await;
    assert_eq!(first["rows"], 1);
    assert_eq!(first["truncated"], true);
    let second = ready_export(
        &f,
        json!({"dataset_id":f.d.id,"format":"jsonl","search":{"cursor":first["next_cursor"]}}),
    )
    .await;
    assert_eq!(second["rows"], 1);
    assert_eq!(second["truncated"], false);
    assert!(second["next_cursor"].is_null());
    let recovered = f.app.exports.recover(3600).unwrap();
    *f.app.jobs.lock().unwrap() = recovered;
    let uri = format!("/api/exports/{}/download", first["id"].as_str().unwrap());
    let get = |range: Option<&str>, if_range: Option<&str>| {
        let mut request = Request::builder()
            .uri(&uri)
            .header("authorization", format!("Bearer {TOKEN}"));
        if let Some(range) = range {
            request = request.header("range", range);
        }
        if let Some(etag) = if_range {
            request = request.header("if-range", etag);
        }
        router(f.app.clone()).oneshot(request.body(Body::empty()).unwrap())
    };
    let response = get(None, None).await.unwrap();
    let etag = response.headers()[header::ETAG]
        .to_str()
        .unwrap()
        .to_owned();
    let full = to_bytes(response.into_body(), 65536).await.unwrap();
    let response = get(Some("bytes=0-6"), Some(&etag)).await.unwrap();
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        response.headers()[header::CONTENT_RANGE],
        format!("bytes 0-6/{}", full.len())
    );
    let mut resumed = to_bytes(response.into_body(), 65536)
        .await
        .unwrap()
        .to_vec();
    let response = get(Some("bytes=7-"), Some(&etag)).await.unwrap();
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    resumed.extend_from_slice(&to_bytes(response.into_body(), 65536).await.unwrap());
    assert_eq!(resumed, full);
    assert_eq!(
        get(Some("bytes=999999-"), None).await.unwrap().status(),
        StatusCode::RANGE_NOT_SATISFIABLE
    );
    assert_eq!(
        get(Some("bytes=0-6"), Some("\"wrong\""))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        call(&f, "GET", &uri, None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let empty=ready_export(&f,json!({"dataset_id":f.d.id,"format":"csv","search":{"filters":[{"column":"id","op":"=","values":[99]}]}})).await;
    assert_eq!(empty["rows"], 0);
    assert_eq!(empty["truncated"], false);
    assert_eq!(empty["snapshot"], first["snapshot"]);
}

#[test]
fn single_byte_ranges_are_bounded() {
    assert_eq!(byte_range("bytes=-3", 10), Some((7, 9)));
    assert_eq!(byte_range("bytes=3-100", 10), Some((3, 9)));
    for value in [
        "bytes=4-3",
        "bytes=-0",
        "bytes=0-1,4-5",
        "bytes=+1-",
        "bytes=18446744073709551616-",
    ] {
        assert_eq!(byte_range(value, 10), None);
    }
    assert_eq!(byte_range("bytes=0-", 0), None);
}
#[tokio::test]
async fn monitoring_is_admin_only_and_failure_history_survives_reopening() {
    let mut f = fixture();
    for route in ["/metrics", "/api/admin/monitoring/failures"] {
        assert_eq!(
            call(&f, "GET", route, None, None).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&f, "GET", route, None, Some(TOKEN)).await.0,
            StatusCode::FORBIDDEN
        );
    }
    let app = Arc::get_mut(&mut f.app).unwrap();
    app.auth = Auth::testing(
        TOKEN,
        Principal {
            name: "admin".into(),
            tenants: vec!["demo".into()],
            admin: true,
            grants: None,
            expires_at: None,
        },
    );
    // A failed query remains visible after the export/request memory has gone away.
    let uri = format!("/api/datasets/{}/search", f.d.id);
    let failed = call(
        &f,
        "POST",
        &uri,
        Some(json!({"columns":["missing-column"]})),
        Some(TOKEN),
    )
    .await;
    assert_eq!(failed.0, StatusCode::BAD_REQUEST);
    let history = call(
        &f,
        "GET",
        "/api/admin/monitoring/failures",
        None,
        Some(TOKEN),
    )
    .await;
    assert_eq!(history.0, StatusCode::OK);
    assert!(
        history.1["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "search" && e["state"] == "firing")
    );
    assert!(!history.1.to_string().contains("missing-column"));
    let reopened = crate::monitoring::Monitor::open(
        &f.app.config.state_dir.join("monitoring.sqlite"),
        "gateway",
        Default::default(),
    )
    .unwrap();
    assert_eq!(reopened.history().unwrap(), history.1);
    let response = router(f.app.clone())
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = String::from_utf8(
        to_bytes(response.into_body(), 100_000)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("coldctl_monitor_active_failures 1"));
    assert!(!body.contains(&f.d.id));
    assert_eq!(
        call(&f, "POST", &uri, Some(json!({})), Some(TOKEN)).await.0,
        StatusCode::OK
    );
    assert!(
        f.app
            .monitor
            .metrics()
            .unwrap()
            .contains("coldctl_monitor_active_failures 0")
    );
}
#[tokio::test]
async fn mongodb_envelope_search_and_projection() {
    let f = fixture();
    let id = bson::oid::ObjectId::from_bytes([255; 12]);
    let bytes =
        bson::to_vec(&bson::doc! {"_id": id, "wide": i64::MAX, "nullable": bson::Bson::Null})
            .unwrap();
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let path = f.app.config.storage.join("demo/mongo/part.parquet");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    duckdb::Connection::open_in_memory().unwrap().execute_batch(&format!(
        "COPY (SELECT '{}' AS _id, '{}' AS _coldctl_bson) TO '{}' (FORMAT PARQUET, KV_METADATA {{'coldctl.document_encoding':'bson-hex-v1'}})", id.to_hex(), hex, path.to_string_lossy().replace('\'', "''")
    )).unwrap();
    f.app
        .catalog
        .refresh(f.app.storage.as_ref(), &f.app.config.storage)
        .unwrap();
    let d = f
        .app
        .catalog
        .datasets()
        .unwrap()
        .into_iter()
        .find(|d| d.name == "mongo")
        .unwrap();
    let uri = format!("/api/datasets/{}/search", d.id);
    assert_eq!(
        call(&f, "POST", &uri, Some(json!({})), None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, result) = call(
        &f,
        "POST",
        &uri,
        Some(json!({"filters":[{"column":"_id","op":"=","values":[id.to_hex()]}]})),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let r = &result["records"][0];
    assert_eq!(r["data"]["_coldctl_bson"], hex);
    assert_eq!(
        r["document"]["extended_json"]["wide"]["$numberLong"],
        i64::MAX.to_string()
    );
    assert!(
        r["document"]["extended_json"]
            .get("nullable")
            .unwrap()
            .is_null()
    );
    assert!(r["document"]["extended_json"].get("missing").is_none());
    let detail_uri = format!(
        "/api/datasets/{}/records/{}/{}",
        d.id,
        r["object_id"].as_str().unwrap(),
        r["row"]
    );
    let (status, detail) = call(&f, "GET", &detail_uri, None, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["document"], r["document"]);
    assert_eq!(detail["data"], r["data"]);
    let (status, projected) = call(
        &f,
        "POST",
        &uri,
        Some(json!({"columns":["_id"]})),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(projected["records"][0].get("document").is_none());
    for body in [
        json!({"filters":[{"column":"_id","op":"=","values":["invalid"]}]}),
        json!({"filters":[{"column":"_coldctl_bson","op":"=","values":[hex]}]}),
    ] {
        assert_eq!(
            call(&f, "POST", &uri, Some(body), Some(TOKEN)).await.0,
            StatusCode::BAD_REQUEST
        );
    }
}
struct Fixture {
    _dir: tempfile::TempDir,
    app: Arc<App>,
    d: Dataset,
}
fn fixture() -> Fixture {
    fixture_with(None, vec![])
}
fn fixture_with(
    audit: Option<Arc<dyn AuditSink>>,
    sessions: Vec<Arc<dyn crate::auth::SessionProvider>>,
) -> Fixture {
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
        monitor: crate::monitoring::Monitor::open(
            &config.state_dir.join("monitoring.sqlite"),
            "gateway",
            Default::default(),
        )
        .unwrap(),
        monitor_ok: std::sync::atomic::AtomicBool::new(true),
        exports: export_store::Store::open(&config.state_dir).unwrap(),
        config,
        storage,
        audit: audit.unwrap_or_else(|| catalog.clone()),
        catalog,
        auth: {
            let mut auth = Auth::testing(
                TOKEN,
                Principal {
                    name: "tester".into(),
                    tenants: vec!["demo".into()],
                    admin: false,
                    grants: None,
                    expires_at: None,
                },
            );
            auth.sessions = sessions;
            auth
        },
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
        // Replace the memory cache from disk, as a process restart does.
        let recovered = f
            .app
            .exports
            .recover(f.app.config.query.export_ttl_seconds)
            .unwrap();
        assert_eq!(recovered[id].status, "READY");
        *f.app.jobs.lock().unwrap() = recovered;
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

#[tokio::test]
#[ignore = "requires local Moto and fixture AWS credentials"]
async fn s3_gateway_end_to_end() {
    remote_gateway(crate::remote::tests::config(false)).await;
}
#[tokio::test]
#[ignore = "requires local Azurite and fixture Azure credentials"]
async fn azure_gateway_end_to_end() {
    remote_gateway(crate::remote::tests::config(true)).await;
}
#[tokio::test]
#[ignore = "requires loopback GCS emulator with coldctl-test bucket"]
async fn gcs_gateway_end_to_end() {
    let config = crate::remote::RemoteConfig {
        provider: crate::remote::Provider::Gcs(crate::gcs::GcsConfig {
            bucket: "coldctl-test".into(),
            credentials_env: None,
            endpoint: Some(std::env::var("COLDCTL_TEST_GCS_ENDPOINT").unwrap()),
            allow_http: true,
        }),
        prefix: format!("gateway-tests/{}", uuid::Uuid::new_v4()),
        limits: crate::remote::Limits::default(),
    };
    remote_gateway(config).await;
}
async fn remote_gateway(config: crate::remote::RemoteConfig) {
    use crate::{
        remote::{RemoteStorage, tests::put},
        storage::ArchiveStorage,
    };
    use sha2::{Digest, Sha256};
    let mut f = fixture();
    let layout = f._dir.path().join("remote-layout.json");
    let mut mappings = vec![];
    for dataset in f.app.catalog.datasets().unwrap() {
        let job = uuid::Uuid::new_v4().to_string();
        let mut objects = vec![];
        for (index, object) in dataset.objects.iter().enumerate() {
            let bytes = std::fs::read(f.app.storage.resolve(&object.stored.key).unwrap()).unwrap();
            let key = format!("{job}/batch-{index}.parquet");
            objects.push(json!({"object":{"key":key, "bytes":bytes.len(), "sha256":format!("{:x}", Sha256::digest(&bytes))}, "rows":object.rows}));
            put(&config, &key, bytes).await;
        }
        put(&config, &format!("{job}/manifest.json"), serde_json::to_vec(&json!({"format_version":3,"job_id":job,"rows":dataset.record_count,"objects":objects})).unwrap()).await;
        mappings.push(
            json!({"prefix":job,"tenant":dataset.tenant,"name":dataset.name,"source":"fixture"}),
        );
    }
    let mongo_id = bson::oid::ObjectId::from_bytes([42; 12]);
    let document = bson::to_vec(&bson::doc! {"_id":mongo_id,"wide":i64::MAX}).unwrap();
    let hex: String = document.iter().map(|b| format!("{b:02x}")).collect();
    let parquet = f._dir.path().join("mongo.parquet");
    duckdb::Connection::open_in_memory().unwrap().execute_batch(&format!(
        "COPY (SELECT '{}' AS _id, '{}' AS _coldctl_bson) TO '{}' (FORMAT PARQUET, KV_METADATA {{'coldctl.document_encoding':'bson-hex-v1'}})", mongo_id.to_hex(), hex, parquet.to_string_lossy().replace('\'',"''")
    )).unwrap();
    let bytes = std::fs::read(parquet).unwrap();
    let job = uuid::Uuid::new_v4().to_string();
    let key = format!("{job}/part.parquet");
    put(&config, &key, bytes.clone()).await;
    put(&config,&format!("{job}/manifest.json"),serde_json::to_vec(&json!({"format_version":4,"job_id":job,"rows":1,"objects":[{"object":{"key":key,"bytes":bytes.len(),"sha256":format!("{:x}",Sha256::digest(&bytes))},"rows":1}]})).unwrap()).await;
    mappings.push(json!({"prefix":job,"tenant":"demo","name":"mongo","source":"MongoDB"}));
    // In-progress uploads must never appear in the catalog.
    put(
        &config,
        &format!("{}/unfinished.parquet", uuid::Uuid::new_v4()),
        b"unfinished".to_vec(),
    )
    .await;
    std::fs::write(&layout, serde_json::to_vec(&mappings).unwrap()).unwrap();
    let state = f._dir.path().join("remote-state");
    let storage = Arc::new(RemoteStorage::new(config.clone(), &state).unwrap());
    let catalog = Arc::new(Catalog::open(&state.join("catalog.sqlite")).unwrap());
    catalog.bind_identity(&config.identity().unwrap()).unwrap();
    let mut other = config.clone();
    other.prefix.push_str("-other");
    assert!(catalog.bind_identity(&other.identity().unwrap()).is_err());
    assert!(catalog.refresh_with_layout(storage.as_ref(), None).is_err());
    assert_eq!(
        catalog
            .refresh_with_layout(storage.as_ref(), Some(&layout))
            .unwrap(),
        3
    );
    f.d = catalog
        .datasets()
        .unwrap()
        .into_iter()
        .find(|d| d.tenant == "demo" && d.name == "events")
        .unwrap();
    let app = Arc::get_mut(&mut f.app).unwrap();
    app.storage = storage.clone();
    app.catalog = catalog;
    app.config.remote = Some(config.clone());
    app.config.state_dir = state.clone();
    app.config.layout_file = Some(layout.clone());
    app.config.validate().unwrap();
    let uri = format!("/api/datasets/{}/search", f.d.id);
    // Exercise stable page continuation against remote materialization too.
    let (_, first_page) = call(&f, "POST", &uri, Some(json!({"limit":1})), Some(TOKEN)).await;
    assert_eq!(first_page["truncated"], true);
    let (_, second_page) = call(
        &f,
        "POST",
        &uri,
        Some(json!({"limit":1,"cursor":first_page["next_cursor"]})),
        Some(TOKEN),
    )
    .await;
    assert_eq!(second_page["truncated"], false);
    assert_ne!(
        first_page["records"][0]["data"]["id"],
        second_page["records"][0]["data"]["id"]
    );
    assert_eq!(
        call(&f, "POST", &uri, Some(json!({})), None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (_, list) = call(&f, "GET", "/api/datasets", None, Some(TOKEN)).await;
    assert_eq!(list.as_array().unwrap().len(), 2);
    let hidden = f
        .app
        .catalog
        .datasets()
        .unwrap()
        .into_iter()
        .find(|d| d.tenant == "other")
        .unwrap();
    assert_eq!(
        call(
            &f,
            "POST",
            &format!("/api/datasets/{}/search", hidden.id),
            Some(json!({})),
            Some(TOKEN)
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let (status, result) = call(
        &f,
        "POST",
        &uri,
        Some(json!({"filters":[{"column":"id","op":"=","values":[2]}]})),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["records"][0]["data"]["id"], 2);
    assert_eq!(result["files_selected"], 1);
    assert!(storage.staged_bytes() > 0);
    let record = &result["records"][0];
    let detail = format!(
        "/api/datasets/{}/records/{}/{}",
        f.d.id,
        record["object_id"].as_str().unwrap(),
        record["row"]
    );
    assert_eq!(
        call(&f, "GET", &detail, None, Some(TOKEN)).await.0,
        StatusCode::OK
    );
    for format in ["csv", "jsonl", "parquet"] {
        let (status, job) = call(&f,"POST","/api/exports",Some(json!({"dataset_id":f.d.id,"format":format,"search":{"columns":["id"],"filters":[{"column":"id","op":"=","values":[2]}]}})),Some(TOKEN)).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let id = job["id"].as_str().unwrap();
        let mut ready = false;
        for _ in 0..400 {
            let (_, j) = call(&f, "GET", &format!("/api/exports/{id}"), None, Some(TOKEN)).await;
            assert_ne!(j["status"], "FAILED");
            if j["status"] == "READY" {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(ready);
        let response = router(f.app.clone())
            .oneshot(
                Request::builder()
                    .uri(format!("/api/exports/{id}/download"))
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 16 * 1024 * 1024)
            .await
            .unwrap();
        assert!(!bytes.is_empty());
    }
    let mongo = f
        .app
        .catalog
        .datasets()
        .unwrap()
        .into_iter()
        .find(|d| d.name == "mongo")
        .unwrap();
    let (status, result) = call(
        &f,
        "POST",
        &format!("/api/datasets/{}/search", mongo.id),
        Some(json!({"filters":[{"column":"_id","op":"=","values":[mongo_id.to_hex()]}]})),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["records"][0]["data"]["_coldctl_bson"], hex);
    assert_eq!(
        result["records"][0]["document"]["extended_json"]["wide"]["$numberLong"],
        i64::MAX.to_string()
    );
    let object = &f.d.objects[0];
    let download = format!("/api/datasets/{}/archives/{}/download", f.d.id, object.id);
    let response = router(f.app.clone())
        .oneshot(
            Request::builder()
                .uri(&download)
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&bytes)),
        object.stored.sha256.as_ref().unwrap().as_str()
    );
    assert!(storage.staged_bytes() > 0);
    // A disconnected download releases its reader; verified files remain cached.
    let response = router(f.app.clone())
        .oneshot(
            Request::builder()
                .uri(&download)
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(storage.staged_bytes() > 0);
    drop(response);
    assert!(storage.staged_bytes() > 0);
    assert_eq!(f.app.workers.available_permits(), 2);
    // Verify stale catalog receipts detect a same-length out-of-band replacement.
    put(
        &config,
        &object.stored.key,
        vec![0; object.stored.size as usize],
    )
    .await;
    assert!(storage.materialize(&object.stored).is_err());
    assert_eq!(
        call(&f, "GET", &download, None, Some(TOKEN)).await.0,
        StatusCode::BAD_REQUEST
    );
    // Failed refresh is atomic; malformed manifests do not wipe the catalog.
    let job = uuid::Uuid::new_v4();
    put(
        &config,
        &format!("{job}/manifest.json"),
        b"invalid".to_vec(),
    )
    .await;
    assert!(
        f.app
            .catalog
            .refresh_with_layout(storage.as_ref(), Some(&layout))
            .is_err()
    );
    assert_eq!(f.app.catalog.datasets().unwrap().len(), 3);
    storage.clear_cache();
    assert_eq!(storage.staged_bytes(), 0);
    let remaining = walkdir::WalkDir::new(&state)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("object-"))
        .count();
    assert_eq!(
        remaining, 0,
        "download and query staging should be cleaned up"
    );
}

#[test]
fn interrupted_exports_are_visible_and_only_owned_files_are_cleaned() {
    let f = fixture();
    let mut job = Job {
        authorization: None,
        id: uuid::Uuid::new_v4().to_string(),
        owner: "tester".into(),
        dataset_id: f.d.id.clone(),
        format: "csv".into(),
        status: "PREPARING".into(),
        row_limit: 100,
        created: crate::monitoring::now(),
        bytes: None,
        sha256: None,
        rows: None,
        truncated: None,
        next_cursor: None,
        snapshot: None,
        file: None,
    };
    f.app.exports.save(&job).unwrap();
    let dir = f.app.exports.directory(&job.id).unwrap();
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("data.partial"), "incomplete").unwrap();
    let recovered = f.app.exports.recover(3600).unwrap();
    assert_eq!(recovered[&job.id].status, "INTERRUPTED");
    assert!(!dir.exists());
    job.status = "READY".into();
    job.bytes = Some(4);
    job.sha256 = Some("wrong".into());
    f.app.exports.save(&job).unwrap();
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("data.csv"), "data").unwrap();
    assert_eq!(
        f.app.exports.recover(3600).unwrap()[&job.id].status,
        "FAILED"
    );
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("operator-note.txt"), "keep").unwrap();
    assert!(f.app.exports.cleanup(&job).is_err());
    assert!(dir.join("operator-note.txt").exists());
}

struct RecordingSink(Mutex<Vec<crate::audit::AuditEvent>>, bool);
impl AuditSink for RecordingSink {
    fn record(&self, event: &crate::audit::AuditEvent) -> anyhow::Result<()> {
        anyhow::ensure!(self.1, "audit store unavailable");
        self.0.lock().unwrap().push(event.clone());
        Ok(())
    }
}
#[tokio::test]
async fn extension_audit_sink_records_access_and_failure_refuses_data() {
    let sink = Arc::new(RecordingSink(Mutex::new(vec![]), true));
    let f = fixture_with(Some(sink.clone()), vec![]);
    let uri = format!("/api/datasets/{}/search", f.d.id);
    let (status, body) = call(&f, "POST", &uri, Some(json!({"limit":2})), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let events = sink.0.lock().unwrap().clone();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].operation, "SEARCH");
    assert_eq!(events[0].user, "tester");
    assert_eq!(events[0].dataset, f.d.id);
    assert_eq!(events[0].tenant, f.d.tenant);
    assert_eq!(
        events[0].rows,
        body["records"].as_array().unwrap().len() as u64
    );
    // The built-in table is not written when an extension sink replaces it.
    assert_eq!(f.app.catalog.audit_rows(), 0);

    let failing = fixture_with(
        Some(Arc::new(RecordingSink(Mutex::new(vec![]), false))),
        vec![],
    );
    let uri = format!("/api/datasets/{}/search", failing.d.id);
    let (status, body) = call(
        &failing,
        "POST",
        &uri,
        Some(json!({"limit":2})),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(body.get("records").is_none());
}

struct CookieSessions;
impl crate::auth::SessionProvider for CookieSessions {
    fn authenticate(&self, headers: &HeaderMap) -> Option<Principal> {
        (crate::oidc::cookie(headers, "ext_session")? == "valid").then(|| Principal {
            name: "saml:alice".into(),
            tenants: vec!["demo".into()],
            admin: false,
            grants: None,
            expires_at: None,
        })
    }
    fn same_origin(&self, headers: &HeaderMap) -> bool {
        headers.get("origin").and_then(|o| o.to_str().ok()) == Some("https://archive.test")
    }
    fn logout(&self, _headers: &HeaderMap) {}
    fn clear_cookies(&self) -> Vec<String> {
        vec!["ext_session=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax".into()]
    }
    fn login_path(&self) -> String {
        "/auth/ext/login".into()
    }
}
async fn call_cookie(
    f: &Fixture,
    method: &str,
    uri: &str,
    cookie: &str,
    origin: Option<&str>,
) -> StatusCode {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", cookie)
        .header("content-type", "application/json");
    if let Some(origin) = origin {
        builder = builder.header("origin", origin);
    }
    router(f.app.clone())
        .oneshot(
            builder
                .body(Body::from(json!({"limit":1}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}
#[tokio::test]
async fn extension_sessions_authenticate_and_require_same_origin_for_writes() {
    let f = fixture_with(None, vec![Arc::new(CookieSessions)]);
    let search = format!("/api/datasets/{}/search", f.d.id);
    assert_eq!(
        call_cookie(&f, "GET", "/api/datasets", "ext_session=valid", None).await,
        StatusCode::OK
    );
    assert_eq!(
        call_cookie(&f, "GET", "/api/datasets", "ext_session=forged", None).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call_cookie(&f, "POST", &search, "ext_session=valid", None).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call_cookie(
            &f,
            "POST",
            &search,
            "ext_session=valid",
            Some("https://evil.test")
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call_cookie(
            &f,
            "POST",
            &search,
            "ext_session=valid",
            Some("https://archive.test")
        )
        .await,
        StatusCode::OK
    );
    // Logout clears the extension cookie and is refused cross-origin.
    assert_eq!(
        call_cookie(
            &f,
            "POST",
            "/auth/logout",
            "ext_session=valid",
            Some("https://evil.test")
        )
        .await,
        StatusCode::FORBIDDEN
    );
    let response = router(f.app.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/logout")
                .header("cookie", "ext_session=valid")
                .header("origin", "https://archive.test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .any(|c| c.to_str().unwrap().starts_with("ext_session=;"))
    );
    let (status, _) = call(&f, "GET", "/auth/session", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let login = router(f.app.clone())
        .oneshot(
            Request::builder()
                .uri("/auth/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login.headers()[header::LOCATION], "/auth/ext/login");
    // Without any browser sign-in configured, logout does not exist.
    assert_eq!(
        call(&fixture(), "POST", "/auth/logout", None, None).await.0,
        StatusCode::NOT_FOUND
    );
}
