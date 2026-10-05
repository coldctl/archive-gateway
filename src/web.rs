use crate::{
    auth::{Auth, Principal},
    catalog::{Catalog, Dataset},
    config::Config,
    query::{self, Search},
    storage::ArchiveStorage,
};
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    body::Body,
    extract::{Extension, Path, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub struct App {
    pub config: Config,
    pub storage: Arc<dyn ArchiveStorage>,
    pub catalog: Arc<Catalog>,
    pub auth: Auth,
    pub workers: Arc<tokio::sync::Semaphore>,
    jobs: Mutex<HashMap<String, Job>>,
    tickets: Mutex<HashMap<String, (Instant, Principal, DownloadTarget)>>,
}
#[derive(Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum DownloadTarget {
    Export {
        id: String,
    },
    Archive {
        dataset_id: String,
        object_id: String,
    },
}
#[derive(Clone, Serialize)]
struct Job {
    id: String,
    owner: String,
    dataset_id: String,
    format: String,
    status: String,
    row_limit: usize,
    #[serde(skip)]
    created: Option<Instant>,
    #[serde(skip)]
    file: Option<Arc<ExportArtifact>>,
}
struct ExportArtifact {
    _directory: tempfile::TempDir,
    path: std::path::PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    dataset_id: String,
    format: String,
    #[serde(default)]
    search: Search,
}
struct ApiError(StatusCode, &'static str);
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({"error":self.1}))).into_response()
    }
}
type Api<T> = std::result::Result<T, ApiError>;
fn internal(e: anyhow::Error) -> ApiError {
    tracing::error!(error = %e, "gateway operation failed");
    ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "operation failed; consult server logs",
    )
}
fn bad(_e: anyhow::Error) -> ApiError {
    #[cfg(test)]
    eprintln!("test query error: {_e:#}");
    tracing::warn!("query rejected (details omitted to protect filter values)");
    ApiError(
        StatusCode::BAD_REQUEST,
        "invalid request, resource limit reached, or archive unavailable",
    )
}
async fn dataset(app: &App, p: &Principal, id: &str) -> Api<Dataset> {
    let catalog = app.catalog.clone();
    let id = id.to_owned();
    let d = tokio::task::spawn_blocking(move || catalog.dataset(&id))
        .await
        .map_err(|e| internal(e.into()))?
        .map_err(|_| ApiError(StatusCode::NOT_FOUND, "dataset not found"))?;
    if !p.allows(&d.tenant) {
        return Err(ApiError(StatusCode::NOT_FOUND, "dataset not found"));
    }
    Ok(d)
}
async fn authenticate(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    let Some(p) = app.auth.authenticate(request.headers()) else {
        return ApiError(StatusCode::UNAUTHORIZED, "bearer credential required").into_response();
    };
    let mut request = request;
    request.extensions_mut().insert(p);
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}
pub fn router(app: Arc<App>) -> Router {
    let api = Router::new()
        .route("/api/datasets", get(datasets))
        .route("/api/datasets/{id}", get(details))
        .route("/api/datasets/{id}/schema", get(schema))
        .route("/api/datasets/{id}/search", post(search))
        .route("/api/datasets/{id}/records/{object}/{row}", get(record))
        .route(
            "/api/datasets/{id}/archives/{object}/download",
            get(archive_download),
        )
        .route("/api/exports", get(jobs).post(create_export))
        .route("/api/exports/{id}", get(job))
        .route("/api/exports/{id}/download", get(export_download))
        .route("/api/downloads", post(download_ticket))
        .route("/api/admin/catalog/refresh", post(refresh))
        .route_layer(middleware::from_fn_with_state(app.clone(), authenticate));
    Router::new().merge(api)
        .route("/download/{ticket}", get(use_ticket))
        .route("/", get(|| async { Html(include_str!("ui.html")) }))
        .route("/health", get(|| async { Json(serde_json::json!({"status":"healthy"})) }))
        .route("/ready", get(ready)).with_state(app)
        .layer(middleware::from_fn(|req: Request, next: Next| async move {
            let mut r = next.run(req).await;
            r.headers_mut().insert("x-content-type-options", "nosniff".parse().unwrap());
            r.headers_mut().insert("referrer-policy", "no-referrer".parse().unwrap());
            r.headers_mut().insert("content-security-policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'".parse().unwrap());
            r
        }))
}
pub async fn serve(
    config: Config,
    storage: Arc<dyn ArchiveStorage>,
    catalog: Arc<Catalog>,
) -> Result<()> {
    let auth = Auth::new(&config.users)?;
    let startup_query = config.query.clone();
    let startup_dir = config.state_dir.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let temporary = tempfile::tempdir_in(startup_dir)?;
        let connection = query::connection(&startup_query, temporary.path())?;
        connection.query_row("SELECT to_json(struct_pack(status := 'ready'))", [], |r| {
            r.get::<_, String>(0)
        })?;
        Ok(())
    })
    .await??;
    let address = config.server.listen.clone();
    let workers = Arc::new(tokio::sync::Semaphore::new(config.query.concurrency));
    let app = Arc::new(App {
        config,
        storage,
        catalog,
        auth,
        workers,
        jobs: Mutex::new(HashMap::new()),
        tickets: Mutex::new(HashMap::new()),
    });
    let clean = Arc::downgrade(&app);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let Some(app) = clean.upgrade() else {
                break;
            };
            if let Ok(mut jobs) = app.jobs.lock() {
                jobs.retain(|_, j| {
                    j.status == "PREPARING"
                        || j.created.is_some_and(|t| {
                            t.elapsed().as_secs() < app.config.query.export_ttl_seconds
                        })
                });
            }
        }
    });
    let listener = tokio::net::TcpListener::bind(&address).await?;
    tracing::info!(listen = %address, "archive gateway listening");
    axum::serve(listener, router(app))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
async fn download_ticket(
    State(app): State<Arc<App>>,
    Extension(p): Extension<Principal>,
    Json(target): Json<DownloadTarget>,
) -> Api<Json<serde_json::Value>> {
    match &target {
        DownloadTarget::Export { id } => {
            let job = get_job(&app, &p, id).await?;
            if job.status != "READY" {
                return Err(ApiError(StatusCode::CONFLICT, "export is not ready"));
            }
        }
        DownloadTarget::Archive {
            dataset_id,
            object_id,
        } => {
            let d = dataset(&app, &p, dataset_id).await?;
            if !d.objects.iter().any(|o| &o.id == object_id) {
                return Err(ApiError(StatusCode::NOT_FOUND, "archive not found"));
            }
        }
    }
    let mut tickets = app
        .tickets
        .lock()
        .map_err(|_| internal(anyhow::anyhow!("ticket lock")))?;
    tickets.retain(|_, (t, _, _)| t.elapsed() < Duration::from_secs(60));
    if tickets.len() >= 128 {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "download capacity reached",
        ));
    }
    let ticket = uuid::Uuid::new_v4().to_string();
    tickets.insert(ticket.clone(), (Instant::now(), p, target));
    Ok(Json(
        serde_json::json!({"url":format!("/download/{ticket}"),"expires_in_seconds":60}),
    ))
}
async fn use_ticket(State(app): State<Arc<App>>, Path(ticket): Path<String>) -> Api<Response> {
    let (created, p, target) = app
        .tickets
        .lock()
        .map_err(|_| internal(anyhow::anyhow!("ticket lock")))?
        .remove(&ticket)
        .ok_or(ApiError(
            StatusCode::NOT_FOUND,
            "download expired or unavailable",
        ))?;
    if created.elapsed() >= Duration::from_secs(60) {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "download expired or unavailable",
        ));
    }
    let mut response = match target {
        DownloadTarget::Export { id } => {
            export_download(State(app), Extension(p), Path(id)).await?
        }
        DownloadTarget::Archive {
            dataset_id,
            object_id,
        } => archive_download(State(app), Extension(p), Path((dataset_id, object_id))).await?,
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    Ok(response)
}
async fn ready(State(app): State<Arc<App>>) -> StatusCode {
    let catalog = app.catalog.clone();
    match tokio::task::spawn_blocking(move || catalog.datasets()).await {
        Ok(Ok(_)) => StatusCode::OK,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}
async fn datasets(
    State(app): State<Arc<App>>,
    Extension(p): Extension<Principal>,
) -> Api<Json<serde_json::Value>> {
    let catalog = app.catalog.clone();
    let list = tokio::task::spawn_blocking(move || catalog.datasets())
        .await
        .map_err(|e| internal(e.into()))?
        .map_err(internal)?;
    Ok(Json(
        serde_json::to_value(
            list.into_iter()
                .filter(|d| p.allows(&d.tenant))
                .map(|mut d| {
                    d.objects.clear();
                    d
                })
                .collect::<Vec<_>>(),
        )
        .map_err(|e| internal(e.into()))?,
    ))
}
async fn details(
    State(app): State<Arc<App>>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Api<Json<Dataset>> {
    Ok(Json(dataset(&app, &p, &id).await?))
}
async fn schema(
    State(app): State<Arc<App>>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Api<Json<serde_json::Value>> {
    Ok(Json(
        serde_json::to_value(dataset(&app, &p, &id).await?.schema)
            .map_err(|e| internal(e.into()))?,
    ))
}
async fn search(
    State(app): State<Arc<App>>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(request): Json<Search>,
) -> Api<Json<query::Results>> {
    let d = dataset(&app, &p, &id).await?;
    let limit = request
        .limit
        .unwrap_or(100)
        .min(app.config.query.max_result_rows);
    if limit == 0 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "limit must be positive"));
    }
    let storage = app.storage.clone();
    let copy = d.clone();
    let started = Instant::now();
    let result = query::execute(
        app.config.query.clone(),
        app.config.state_dir.clone(),
        app.workers.clone(),
        move |c| {
            let plan = query::plan(&copy, &request, storage.as_ref(), limit + 1, None)?;
            query::search(c, plan, limit)
        },
    )
    .await
    .map_err(bad)?;
    app.catalog
        .audit(
            &p.name,
            &d,
            "SEARCH",
            &result.fingerprint,
            result.records.len(),
        )
        .map_err(internal)?;
    tracing::info!(
        duration_ms = started.elapsed().as_millis(),
        files = result.files_selected,
        rows = result.records.len(),
        "search completed"
    );
    Ok(Json(result))
}
async fn record(
    State(app): State<Arc<App>>,
    Extension(p): Extension<Principal>,
    Path((id, object, row)): Path<(String, String, u64)>,
) -> Api<Json<serde_json::Value>> {
    let d = dataset(&app, &p, &id).await?;
    let copy = d.clone();
    let storage = app.storage.clone();
    let result = query::execute(
        app.config.query.clone(),
        app.config.state_dir.clone(),
        app.workers.clone(),
        move |c| {
            let plan = query::plan(
                &copy,
                &Search::default(),
                storage.as_ref(),
                1,
                Some((&object, row)),
            )?;
            query::search(c, plan, 1)
        },
    )
    .await
    .map_err(bad)?;
    let record = result
        .records
        .into_iter()
        .next()
        .ok_or(ApiError(StatusCode::NOT_FOUND, "record not found"))?;
    app.catalog
        .audit(&p.name, &d, "RECORD_VIEW", &result.fingerprint, 1)
        .map_err(internal)?;
    Ok(Json(record.data))
}
async fn refresh(
    State(app): State<Arc<App>>,
    Extension(p): Extension<Principal>,
) -> Api<Json<serde_json::Value>> {
    if !p.admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "administrator required"));
    }
    let permit = app
        .workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "workers busy"))?;
    let copy = app.clone();
    let count = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        copy.catalog
            .refresh(copy.storage.as_ref(), &copy.config.storage)
    })
    .await
    .map_err(|e| internal(e.into()))?
    .map_err(internal)?;
    Ok(Json(serde_json::json!({"datasets":count})))
}
async fn jobs(
    State(app): State<Arc<App>>,
    Extension(p): Extension<Principal>,
) -> Api<Json<Vec<Job>>> {
    Ok(Json(
        app.jobs
            .lock()
            .map_err(|_| internal(anyhow::anyhow!("job lock")))?
            .values()
            .filter(|j| {
                j.owner == p.name
                    && j.created.is_some_and(|t| {
                        t.elapsed().as_secs() < app.config.query.export_ttl_seconds
                    })
            })
            .cloned()
            .collect(),
    ))
}
async fn get_job(app: &App, p: &Principal, id: &str) -> Api<Job> {
    let job = app
        .jobs
        .lock()
        .map_err(|_| internal(anyhow::anyhow!("job lock")))?
        .get(id)
        .cloned()
        .ok_or(ApiError(StatusCode::NOT_FOUND, "export not found"))?;
    if job.owner != p.name
        || job
            .created
            .is_none_or(|t| t.elapsed().as_secs() >= app.config.query.export_ttl_seconds)
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "export not found"));
    }
    dataset(app, p, &job.dataset_id).await?;
    Ok(job)
}
async fn job(
    State(app): State<Arc<App>>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Api<Json<Job>> {
    Ok(Json(get_job(&app, &p, &id).await?))
}
async fn create_export(
    State(app): State<Arc<App>>,
    Extension(p): Extension<Principal>,
    Json(request): Json<Export>,
) -> Api<(StatusCode, Json<Job>)> {
    let d = dataset(&app, &p, &request.dataset_id).await?;
    if !["csv", "parquet", "jsonl"].contains(&request.format.as_str()) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "unsupported export format",
        ));
    }
    let permit = app
        .workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "query workers busy"))?;
    // Resolve catalog files on a blocking worker, after authorization.
    let storage = app.storage.clone();
    let planned = d.clone();
    let search = request.search.clone();
    let limit = app.config.query.max_export_rows;
    let plan = tokio::task::spawn_blocking(move || -> Result<query::Plan> {
        let mut plan = query::plan(&planned, &search, storage.as_ref(), limit, None)?;
        if plan.files.is_empty() {
            let mut empty = planned;
            empty.objects.truncate(1);
            plan = query::plan(
                &empty,
                &Search {
                    columns: search.columns,
                    ..Search::default()
                },
                storage.as_ref(),
                0,
                None,
            )?;
        }
        Ok(plan)
    })
    .await
    .map_err(|e| internal(e.into()))?
    .map_err(bad)?;
    let job = Job {
        id: uuid::Uuid::new_v4().to_string(),
        owner: p.name.clone(),
        dataset_id: d.id.clone(),
        format: request.format,
        status: "PREPARING".into(),
        row_limit: app.config.query.max_export_rows,
        created: Some(Instant::now()),
        file: None,
    };
    app.catalog
        .audit(&p.name, &d, "EXPORT_CREATED", &plan.fingerprint, 0)
        .map_err(internal)?;
    {
        let mut jobs = app
            .jobs
            .lock()
            .map_err(|_| internal(anyhow::anyhow!("job lock")))?;
        if jobs.len() >= 64 {
            return Err(ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "export queue full",
            ));
        }
        jobs.insert(job.id.clone(), job.clone());
    }
    let copy = app.clone();
    let mut background_job = job.clone();
    tokio::spawn(async move {
        let format = background_job.format.clone();
        let dir = copy.config.state_dir.clone();
        let max_bytes = copy.config.query.max_export_bytes;
        let start = Instant::now();
        let result = query::execute_with_permit(
            copy.config.query.clone(),
            dir.clone(),
            permit,
            move |c| -> Result<Arc<ExportArtifact>> {
                let directory = tempfile::Builder::new().prefix("export-").tempdir_in(dir)?;
                let file = directory.path().join(format!("data.{format}"));
                let target = file
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("non Unicode export path"))?
                    .replace('\'', "''");
                let options = match format.as_str() {
                    "csv" => "FORMAT CSV, HEADER true",
                    "parquet" => "FORMAT PARQUET, COMPRESSION ZSTD",
                    _ => "FORMAT JSON, ARRAY false",
                };
                let handle = c.interrupt_handle();
                let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let done_copy = done.clone();
                let monitored = file.to_path_buf();
                let monitor = std::thread::spawn(move || {
                    while !done_copy.load(std::sync::atomic::Ordering::SeqCst) {
                        if std::fs::metadata(&monitored).is_ok_and(|m| m.len() > max_bytes) {
                            handle.interrupt();
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                });
                let columns = if request.search.columns.is_empty() {
                    d.schema
                        .iter()
                        .map(|s| query::quote(&s.name))
                        .collect::<Vec<_>>()
                } else {
                    request
                        .search
                        .columns
                        .iter()
                        .map(|s| query::quote(s))
                        .collect()
                };
                let sql = format!(
                    "COPY (SELECT {} FROM ({}) export_data) TO '{}' ({})",
                    columns.join(","),
                    plan.sql,
                    target,
                    options
                );
                let result = c.execute(&sql, duckdb::params_from_iter(plan.values.iter()));
                done.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = monitor.join();
                result?;
                ensure!(
                    std::fs::metadata(&file)?.len() <= max_bytes,
                    "export disk budget exceeded"
                );
                Ok(Arc::new(ExportArtifact {
                    _directory: directory,
                    path: file,
                }))
            },
        )
        .await;
        match result {
            Ok(file) => {
                background_job.status = "READY".into();
                background_job.file = Some(file);
            }
            Err(_e) => {
                #[cfg(test)]
                eprintln!("test export error: {_e:#}");
                tracing::warn!("export failed (details omitted to protect filter values)");
                background_job.status = "FAILED".into();
            }
        }
        background_job.created = Some(Instant::now());
        tracing::info!(duration_ms = start.elapsed().as_millis(),status = %background_job.status,"export completed");
        if let Ok(mut jobs) = copy.jobs.lock() {
            jobs.insert(background_job.id.clone(), background_job);
        }
    });
    Ok((StatusCode::ACCEPTED, Json(job)))
}
async fn stream(file: tokio::fs::File, name: String, mime: &'static str) -> Api<Response> {
    let size = file.metadata().await.map_err(|e| internal(e.into()))?.len();
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(file));
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, mime.parse().unwrap());
    headers.insert(header::CONTENT_LENGTH, size.to_string().parse().unwrap());
    headers.insert(
        header::CONTENT_DISPOSITION,
        format!("attachment; filename=\"{name}\"")
            .parse()
            .map_err(|e| internal(anyhow::anyhow!("invalid download header: {e}")))?,
    );
    Ok((headers, body).into_response())
}
async fn export_download(
    State(app): State<Arc<App>>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Api<Response> {
    let j = get_job(&app, &p, &id).await?;
    let path = j
        .file
        .as_ref()
        .ok_or(ApiError(StatusCode::CONFLICT, "export is not ready"))?;
    let file = tokio::fs::File::open(&path.path)
        .await
        .map_err(|e| internal(e.into()))?;
    let d = dataset(&app, &p, &j.dataset_id).await?;
    app.catalog
        .audit(&p.name, &d, "EXPORT_DOWNLOADED", &j.id, 0)
        .map_err(internal)?;
    stream(
        file,
        format!("export-{}.{}", j.id, j.format),
        match j.format.as_str() {
            "csv" => "text/csv",
            "jsonl" => "application/x-ndjson",
            _ => "application/vnd.apache.parquet",
        },
    )
    .await
}
async fn archive_download(
    State(app): State<Arc<App>>,
    Extension(p): Extension<Principal>,
    Path((id, object)): Path<(String, String)>,
) -> Api<Response> {
    let d = dataset(&app, &p, &id).await?;
    let obj = d
        .objects
        .iter()
        .find(|o| o.id == object)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "archive not found"))?;
    let file = app.storage.open_registered(&obj.stored).map_err(bad)?;
    app.catalog
        .audit(&p.name, &d, "ARCHIVE_DOWNLOADED", &object, 0)
        .map_err(internal)?;
    stream(
        tokio::fs::File::from_std(file),
        format!("archive-{object}.parquet"),
        "application/vnd.apache.parquet",
    )
    .await
}

#[cfg(test)]
#[path = "web_tests.rs"]
mod tests;
