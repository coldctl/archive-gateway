#[path = "export_store.rs"]
mod export_store;
use crate::{
    audit::AuditSink,
    auth::{Auth, Credential, Principal},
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
    pub monitor: crate::monitoring::Monitor,
    pub monitor_ok: std::sync::atomic::AtomicBool,
    pub storage: Arc<dyn ArchiveStorage>,
    pub catalog: Arc<Catalog>,
    pub auth: Auth,
    pub audit: Arc<dyn AuditSink>,
    pub workers: Arc<tokio::sync::Semaphore>,
    jobs: Mutex<HashMap<String, Job>>,
    exports: export_store::Store,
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
#[derive(Clone, Serialize, Deserialize)]
struct Job {
    #[serde(default)]
    authorization: Option<String>,
    id: String,
    owner: String,
    dataset_id: String,
    format: String,
    status: String,
    row_limit: usize,
    created: i64,
    bytes: Option<u64>,
    sha256: Option<String>,
    #[serde(default)]
    rows: Option<u64>,
    #[serde(default)]
    truncated: Option<bool>,
    #[serde(default)]
    next_cursor: Option<String>,
    #[serde(default)]
    snapshot: Option<String>,
    #[serde(skip)]
    file: Option<Arc<ExportArtifact>>,
}
struct ExportArtifact {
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
#[derive(Clone)]
struct QueryRejected;
struct ApiError(StatusCode, &'static str);
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (self.0, Json(serde_json::json!({"error":self.1}))).into_response();
        if self.1 == "invalid request, resource limit reached, or archive unavailable" {
            response.extensions_mut().insert(QueryRejected);
        }
        response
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
    if _e.is::<query::CursorRejected>() {
        return ApiError(
            StatusCode::CONFLICT,
            "invalid or stale cursor; restart retrieval with the original filters",
        );
    }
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
    p.view(d)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "dataset not found"))
}
async fn authenticate(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    let Some((p, credential)) = app.auth.credential(request.headers()) else {
        return ApiError(StatusCode::UNAUTHORIZED, "bearer credential required").into_response();
    };
    // Cookie sessions must come from the Gateway's own origin for anything but GET.
    let origin_ok = match &credential {
        Credential::Bearer => true,
        Credential::Oidc => app
            .auth
            .oidc
            .as_ref()
            .is_some_and(|o| o.same_origin(request.headers())),
        Credential::Session(s) => s.same_origin(request.headers()),
    };
    if request.method() != axum::http::Method::GET && !origin_ok {
        return ApiError(StatusCode::FORBIDDEN, "same-origin request required").into_response();
    }
    let mut request = request;
    request.extensions_mut().insert(p);
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}
/// Routes and services added by a build that embeds the Gateway (for example
/// an enterprise build). The open-source binary uses `Extensions::default()`.
#[derive(Default)]
pub struct Extensions {
    /// Replaces the catalog `audit` table as the audit record.
    pub audit: Option<Arc<dyn AuditSink>>,
    /// Extra browser session sources, consulted after OIDC.
    pub sessions: Vec<Arc<dyn crate::auth::SessionProvider>>,
    /// Routes that require an authenticated principal (bearer or session).
    pub api_routes: Router<Arc<App>>,
    /// Routes reachable without authentication, such as SAML endpoints.
    pub public_routes: Router<Arc<App>>,
}
pub fn router(app: Arc<App>) -> Router {
    router_with(app, Router::new(), Router::new())
}
pub fn router_with(
    app: Arc<App>,
    api_routes: Router<Arc<App>>,
    public_routes: Router<Arc<App>>,
) -> Router {
    let api = Router::new()
        .merge(api_routes)
        .route("/metrics", get(metrics))
        .route("/api/admin/monitoring/failures", get(monitoring_failures))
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
        .merge(public_routes)
        .route("/auth/login", get(login))
        .route("/auth/callback", get(login_callback))
        .route("/auth/session", get(login_session))
        .route("/auth/logout", post(logout))
        .route("/download/{ticket}", get(use_ticket))
        .route("/", get(|| async { Html(include_str!("ui.html")) }))
        .route("/health", get(|| async { Json(serde_json::json!({"status":"healthy"})) }))
        .route("/ready", get(ready)).layer(middleware::from_fn_with_state(app.clone(), observe_request)).with_state(app)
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
    serve_with(config, storage, catalog, Extensions::default()).await
}
pub async fn serve_with(
    config: Config,
    storage: Arc<dyn ArchiveStorage>,
    catalog: Arc<Catalog>,
    extensions: Extensions,
) -> Result<()> {
    let Extensions {
        audit,
        sessions,
        api_routes,
        public_routes,
    } = extensions;
    let mut auth = Auth::configured_with(&config, !sessions.is_empty()).await?;
    auth.sessions = sessions;
    let audit: Arc<dyn AuditSink> = audit.unwrap_or_else(|| catalog.clone());
    if config.trust.is_some() {
        let storage = storage.clone();
        let catalog = catalog.clone();
        tokio::task::spawn_blocking(move || catalog.refresh_with_layout(storage.as_ref(), None))
            .await??;
    }
    let monitor = crate::monitoring::Monitor::open(
        &config.state_dir.join("monitoring.sqlite"),
        "gateway",
        config.alerts.clone(),
    )?;
    monitor.alerts.check()?;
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
    let lock_path = config.state_dir.join("gateway.lock");
    crate::monitoring::validate_path(&lock_path)?;
    let _state_lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)?;
    fs2::FileExt::try_lock_exclusive(&_state_lock)
        .map_err(|_| anyhow::anyhow!("gateway already running for this state directory"))?;
    let exports = export_store::Store::open(&config.state_dir)?;
    let recovered_jobs = exports.recover(config.query.export_ttl_seconds)?;
    if recovered_jobs
        .values()
        .any(|j| matches!(j.status.as_str(), "INTERRUPTED" | "FAILED"))
    {
        monitor.observe("export", "service", true)?;
    }
    let app = Arc::new(App {
        monitor,
        monitor_ok: std::sync::atomic::AtomicBool::new(true),
        config,
        storage,
        catalog,
        auth,
        audit,
        workers,
        jobs: Mutex::new(recovered_jobs),
        exports,
        tickets: Mutex::new(HashMap::new()),
    });
    let alerts = Arc::downgrade(&app);
    if app.config.trust.is_some() {
        let refresh = Arc::downgrade(&app);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                let Some(app) = refresh.upgrade() else {
                    break;
                };
                let Ok(permit) = app.workers.clone().try_acquire_owned() else {
                    continue;
                };
                let result = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    app.catalog.refresh_with_layout(app.storage.as_ref(), None)
                })
                .await;
                if !matches!(result, Ok(Ok(_))) {
                    tracing::warn!("automatic catalog refresh failed");
                }
            }
        });
    }
    tokio::spawn(async move {
        loop {
            let Some(app) = alerts.upgrade() else {
                break;
            };
            let ok = app.monitor.deliver_one().await.is_ok() && app.monitor.prune().is_ok();
            app.monitor_ok
                .store(ok, std::sync::atomic::Ordering::Relaxed);
            if !ok {
                tracing::error!("monitoring persistence unavailable");
            }
            drop(app);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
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
                        || (crate::monitoring::now().saturating_sub(j.created)
                            < app.config.query.export_ttl_seconds as i64
                            || app.exports.remove(j).is_err())
                });
            }
        }
    });
    let listener = tokio::net::TcpListener::bind(&address).await?;
    tracing::info!(listen = %address, "archive gateway listening");
    axum::serve(listener, router_with(app, api_routes, public_routes))
        .with_graceful_shutdown(async {
            #[cfg(unix)]
            {
                let mut terminate =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .expect("install SIGTERM handler");
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {},
                    _ = terminate.recv() => {},
                }
            }
            #[cfg(not(unix))]
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

async fn login(State(app): State<Arc<App>>) -> Api<Response> {
    let Some(oidc) = app.auth.oidc.as_ref() else {
        let provider = app
            .auth
            .sessions
            .first()
            .ok_or(ApiError(StatusCode::NOT_FOUND, "SSO is not configured"))?;
        let path = provider.login_path();
        if !path.starts_with('/') || path.starts_with("//") {
            return Err(ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "login unavailable",
            ));
        }
        return Ok(axum::response::Redirect::to(&path).into_response());
    };
    let (location, cookie) = oidc
        .start()
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "login unavailable"))?;
    let mut response = axum::response::Redirect::to(&location).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        cookie
            .parse()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "login unavailable"))?,
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    Ok(response)
}
#[derive(Deserialize)]
struct Callback {
    state: String,
    code: String,
}
async fn login_callback(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    axum::extract::Query(callback): axum::extract::Query<Callback>,
) -> Api<Response> {
    let oidc = app
        .auth
        .oidc
        .as_ref()
        .ok_or(ApiError(StatusCode::NOT_FOUND, "SSO is not configured"))?;
    let cookie = oidc
        .complete(&headers, &callback.state, &callback.code)
        .await
        .map_err(|_| ApiError(StatusCode::UNAUTHORIZED, "login rejected or expired"))?;
    let mut response = axum::response::Redirect::to("/").into_response();
    response
        .headers_mut()
        .append(header::SET_COOKIE, cookie.parse().unwrap());
    response.headers_mut().append(
        header::SET_COOKIE,
        oidc.cookie_header("coldctl_login", "", 0).parse().unwrap(),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    Ok(response)
}
async fn login_session(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let authenticated =
        !headers.contains_key("authorization") && app.auth.credential(&headers).is_some();
    let mut response = Json(serde_json::json!({"enabled":app.auth.browser_sign_in(),"oidc":app.auth.oidc.is_some(),"authenticated":authenticated})).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}
async fn logout(State(app): State<Arc<App>>, headers: HeaderMap) -> Api<Response> {
    if !app.auth.browser_sign_in() {
        return Err(ApiError(StatusCode::NOT_FOUND, "SSO is not configured"));
    }
    let session = if headers.contains_key("authorization") {
        None
    } else {
        app.auth.credential(&headers)
    };
    let origin_ok = match &session {
        Some((_, Credential::Session(s))) => s.same_origin(&headers),
        _ => match &app.auth.oidc {
            Some(o) => o.same_origin(&headers),
            None => app.auth.sessions.iter().any(|s| s.same_origin(&headers)),
        },
    };
    if !origin_ok {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "same-origin request required",
        ));
    }
    if let Some((p, _)) = &session {
        app.tickets
            .lock()
            .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "logout unavailable"))?
            .retain(|_, (_, owner, _)| owner.name != p.name);
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Some(oidc) = &app.auth.oidc {
        oidc.logout(&headers);
        response.headers_mut().append(
            header::SET_COOKIE,
            oidc.cookie_header("coldctl_session", "", 0)
                .parse()
                .unwrap(),
        );
    }
    for provider in &app.auth.sessions {
        provider.logout(&headers);
        for cookie in provider.clear_cookies() {
            response.headers_mut().append(
                header::SET_COOKIE,
                cookie.parse().map_err(|_| {
                    ApiError(StatusCode::INTERNAL_SERVER_ERROR, "logout unavailable")
                })?,
            );
        }
    }
    Ok(response)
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
            if !d
                .objects
                .iter()
                .any(|o| &o.id == object_id && o.original_download_allowed)
            {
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
async fn use_ticket(
    State(app): State<Arc<App>>,
    Path(ticket): Path<String>,
    headers: HeaderMap,
) -> Api<Response> {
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
            export_download(State(app), Extension(p), Path(id), headers).await?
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
                .filter_map(|d| p.view(d))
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
    let mut d = dataset(&app, &p, &id).await?;
    if p.grants.is_some() {
        redact_hidden_keys(&mut d);
    }
    Ok(Json(d))
}
/// Hive-style object keys (`month=01/part.parquet`) embed partition values. A
/// restricted principal must not learn values of columns it was not granted
/// from the key, so such keys are replaced by the opaque object ID.
fn redact_hidden_keys(d: &mut Dataset) {
    let granted: std::collections::BTreeSet<_> = d.schema.iter().map(|c| c.name.as_str()).collect();
    for o in &mut d.objects {
        let hidden = o
            .stored
            .key
            .split('/')
            .filter_map(|segment| segment.split_once('='))
            .any(|(column, _)| !granted.contains(column));
        if hidden {
            o.stored.key = format!("object-{}", o.id);
        }
    }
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
    app.audit
        .record(&crate::audit::AuditEvent::new(
            &p.name,
            &d,
            "SEARCH",
            &result.fingerprint,
            result.records.len(),
        ))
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
    app.audit
        .record(&crate::audit::AuditEvent::new(
            &p.name,
            &d,
            "RECORD_VIEW",
            &result.fingerprint,
            1,
        ))
        .map_err(internal)?;
    if let Some(document) = record.document {
        Ok(Json(
            serde_json::json!({"data": record.data, "document": document}),
        ))
    } else {
        Ok(Json(record.data))
    }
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
            .refresh_with_layout(copy.storage.as_ref(), copy.config.layout().as_deref())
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
    let allowed: std::collections::HashSet<String> = app
        .catalog
        .datasets()
        .map_err(internal)?
        .into_iter()
        .filter_map(|d| p.view(d))
        .map(|d| d.id)
        .collect();
    Ok(Json(
        app.jobs
            .lock()
            .map_err(|_| internal(anyhow::anyhow!("job lock")))?
            .values()
            .filter(|j| {
                j.owner == p.name
                    && allowed.contains(&j.dataset_id)
                    && crate::monitoring::now().saturating_sub(j.created)
                        < app.config.query.export_ttl_seconds as i64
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
        || crate::monitoring::now().saturating_sub(job.created)
            >= app.config.query.export_ttl_seconds as i64
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "export not found"));
    }
    let view = dataset(app, p, &job.dataset_id).await?;
    let authorization =
        crate::catalog::id(&serde_json::to_string(&view.schema).map_err(|e| internal(e.into()))?);
    if job
        .authorization
        .as_ref()
        .is_some_and(|saved| saved != &authorization)
        || (job.authorization.is_none() && p.grants.is_some())
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "export not found"));
    }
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
    let (plan, permit) = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut plan = query::plan(
            &planned,
            &search,
            storage.as_ref(),
            limit
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("export limit overflow"))?,
            None,
        )?;
        if plan.files.is_empty() {
            let fingerprint = plan.fingerprint;
            let snapshot = plan.snapshot;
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
            plan.fingerprint = fingerprint;
            plan.snapshot = snapshot;
        }
        Ok((plan, permit))
    })
    .await
    .map_err(|e| internal(e.into()))?
    .map_err(bad)?;
    let job = Job {
        authorization: Some(crate::catalog::id(
            &serde_json::to_string(&d.schema).map_err(|e| internal(e.into()))?,
        )),
        id: uuid::Uuid::new_v4().to_string(),
        owner: p.name.clone(),
        dataset_id: d.id.clone(),
        format: request.format,
        status: "PREPARING".into(),
        row_limit: app.config.query.max_export_rows,
        created: crate::monitoring::now(),
        bytes: None,
        sha256: None,
        rows: None,
        truncated: None,
        next_cursor: None,
        snapshot: Some(plan.snapshot.clone()),
        file: None,
    };
    app.audit
        .record(&crate::audit::AuditEvent::new(
            &p.name,
            &d,
            "EXPORT_CREATED",
            &plan.fingerprint,
            0,
        ))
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
        app.exports.save(&job).map_err(internal)?;
        jobs.insert(job.id.clone(), job.clone());
    }
    let copy = app.clone();
    let mut background_job = job.clone();
    tokio::spawn(async move {
        let format = background_job.format.clone();
        let dir = copy.config.state_dir.clone();
        let max_bytes = copy.config.query.max_export_bytes;
        let export_store = copy.exports.clone();
        let export_job = background_job.clone();
        let start = Instant::now();
        let result = query::execute_with_permit(
            copy.config.query.clone(),
            dir.clone(),
            permit,
            move |connection| -> Result<_> {
                let _materialized = &plan._materialized;
                let c = connection;
                // Materialize the bounded selection once, including a look-ahead
                // row. COPY and continuation metadata use exactly these rows.
                c.execute(&format!("CREATE TEMP TABLE export_selection AS {}", plan.sql),
                    duckdb::params_from_iter(plan.values.iter()))?;
                let count: u64 = c.query_row("SELECT count(*) FROM export_selection", [], |r| r.get(0))?;
                let truncated = count > limit as u64;
                let next_cursor = if truncated {
                    let (path, row): (String,u64) = c.query_row(&format!(
                        "SELECT filename,file_row_number FROM export_selection ORDER BY {},file_row_number LIMIT 1 OFFSET {}", plan.order_sql, limit-1), [], |r| Ok((r.get(0)?,r.get(1)?)))?;
                    let object = &plan.files.iter().find(|(p,_)| p == &path).ok_or_else(|| anyhow::anyhow!("unregistered export object"))?.1;
                    Some(plan.cursor(object,row)?)
                } else { None };
                let directory = export_store.directory(&export_job.id)?;
                std::fs::create_dir(&directory)?;
                let file = directory.join("data.partial");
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
                    "COPY (SELECT {} FROM export_selection ORDER BY {},file_row_number LIMIT {}) TO '{}' ({})",
                    columns.join(","),
                    plan.order_sql,
                    limit,
                    target,
                    options
                );
                let result = c.execute(&sql, []);
                done.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = monitor.join();
                result?;
                ensure!(
                    std::fs::metadata(&file)?.len() <= max_bytes,
                    "export disk budget exceeded"
                );
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&file)?
                    .sync_all()?;
                let final_path = export_store.path(&export_job)?;
                ensure!(!final_path.exists(), "export publication collision");
                std::fs::rename(&file, &final_path)?;
                export_store::sync_dir(&directory)?;
                export_store::sync_dir(directory.parent().unwrap())?;
                Ok((Arc::new(ExportArtifact { path: final_path }), count.min(limit as u64), truncated, next_cursor))
            },
        )
        .await;
        match result {
            Ok((file, rows, truncated, next_cursor)) => match export_store::fingerprint(&file.path)
            {
                Ok((bytes, hash)) => {
                    background_job.bytes = Some(bytes);
                    background_job.sha256 = Some(hash);
                    background_job.rows = Some(rows);
                    background_job.truncated = Some(truncated);
                    background_job.next_cursor = next_cursor;
                    background_job.status = "READY".into();
                    background_job.file = Some(file);
                }
                Err(_) => {
                    background_job.status = "FAILED".into();
                }
            },
            Err(_e) => {
                #[cfg(test)]
                eprintln!("test export error: {_e:#}");
                tracing::warn!("export failed (details omitted to protect filter values)");
                background_job.status = "FAILED".into();
            }
        }
        if copy
            .monitor
            .observe("export", "service", background_job.status == "FAILED")
            .is_err()
        {
            copy.monitor_ok
                .store(false, std::sync::atomic::Ordering::Relaxed);
            tracing::error!("export monitoring persistence unavailable");
        }
        background_job.created = crate::monitoring::now();
        if background_job.status != "READY" {
            let _ = copy.exports.cleanup(&background_job);
        }
        if copy.exports.save(&background_job).is_err() {
            tracing::error!("export completion could not be persisted");
            background_job.status = "FAILED".into();
            background_job.file = None;
        }
        tracing::info!(duration_ms = start.elapsed().as_millis(),status = %background_job.status,"export completed");
        if let Ok(mut jobs) = copy.jobs.lock() {
            jobs.insert(background_job.id.clone(), background_job);
        }
    });
    Ok((StatusCode::ACCEPTED, Json(job)))
}
async fn stream_owned(
    file: tokio::fs::File,
    name: String,
    mime: &'static str,
    owned: Option<(
        crate::storage::Materialized,
        tokio::sync::OwnedSemaphorePermit,
    )>,
) -> Api<Response> {
    let size = file.metadata().await.map_err(|e| internal(e.into()))?.len();
    use futures_util::StreamExt;
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(file).map(move |chunk| {
        let _keep_alive = &owned;
        chunk
    }));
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
    headers: HeaderMap,
) -> Api<Response> {
    let j = get_job(&app, &p, &id).await?;
    let path = j
        .file
        .as_ref()
        .ok_or(ApiError(StatusCode::CONFLICT, "export is not ready"))?;
    let mut file = tokio::fs::File::open(&path.path)
        .await
        .map_err(|e| internal(e.into()))?;
    let d = dataset(&app, &p, &j.dataset_id).await?;
    app.audit
        .record(&crate::audit::AuditEvent::new(
            &p.name,
            &d,
            "EXPORT_DOWNLOADED",
            &j.id,
            0,
        ))
        .map_err(internal)?;
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let size = file.metadata().await.map_err(|e| internal(e.into()))?.len();
    if j.bytes != Some(size) {
        return Err(ApiError(StatusCode::CONFLICT, "export size changed"));
    }
    let etag = format!(
        "\"{}\"",
        j.sha256.as_ref().ok_or(ApiError(
            StatusCode::CONFLICT,
            "export checksum unavailable"
        ))?
    );
    let range = headers.get(header::RANGE).filter(|_| {
        headers
            .get(header::IF_RANGE)
            .is_none_or(|v| v.as_bytes() == etag.as_bytes())
    });
    let interval = match range {
        None => None,
        Some(value) => match value.to_str().ok().and_then(|s| byte_range(s, size)) {
            Some(interval) => Some(interval),
            None => {
                return Ok((
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    [
                        (header::CONTENT_RANGE, format!("bytes */{size}")),
                        (header::ACCEPT_RANGES, "bytes".into()),
                        (header::ETAG, etag),
                    ],
                )
                    .into_response());
            }
        },
    };
    let (start, length) = interval.map_or((0, size), |(start, end)| (start, end - start + 1));
    file.seek(std::io::SeekFrom::Start(start))
        .await
        .map_err(|e| internal(e.into()))?;
    let mut response =
        Body::from_stream(tokio_util::io::ReaderStream::new(file.take(length))).into_response();
    let output = response.headers_mut();
    output.insert(header::CONTENT_LENGTH, length.into());
    output.insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
    output.insert(header::ETAG, etag.parse().unwrap());
    output.insert(
        header::CONTENT_DISPOSITION,
        format!("attachment; filename=\"export-{}.{}\"", j.id, j.format)
            .parse()
            .unwrap(),
    );
    output.insert(
        header::CONTENT_TYPE,
        match j.format.as_str() {
            "csv" => "text/csv",
            "jsonl" => "application/x-ndjson",
            _ => "application/vnd.apache.parquet",
        }
        .parse()
        .unwrap(),
    );
    if let Some((start, end)) = interval {
        output.insert(
            header::CONTENT_RANGE,
            format!("bytes {start}-{end}/{size}").parse().unwrap(),
        );
        *response.status_mut() = StatusCode::PARTIAL_CONTENT;
    }
    Ok(response)
}
fn byte_range(value: &str, size: u64) -> Option<(u64, u64)> {
    let (first, last) = value.strip_prefix("bytes=")?.split_once('-')?;
    if size == 0 || last.contains('-') {
        return None;
    }
    let number = |s: &str| {
        if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
            s.parse::<u64>().ok()
        } else {
            None
        }
    };
    if first.is_empty() {
        let length = number(last)?;
        return (length > 0).then(|| (size.saturating_sub(length), size - 1));
    }
    let start = number(first)?;
    let end = if last.is_empty() {
        size - 1
    } else {
        number(last)?.min(size - 1)
    };
    (start < size && start <= end).then_some((start, end))
}
async fn archive_download(
    State(app): State<Arc<App>>,
    Extension(p): Extension<Principal>,
    Path((id, object)): Path<(String, String)>,
) -> Api<Response> {
    let full = app
        .catalog
        .dataset(&id)
        .map_err(|_| ApiError(StatusCode::NOT_FOUND, "archive not found"))?;
    if !p.original_allowed(&full, &object) {
        return Err(ApiError(StatusCode::NOT_FOUND, "archive not found"));
    }
    let d = dataset(&app, &p, &id).await?;
    let obj = d
        .objects
        .iter()
        .find(|o| o.id == object)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "archive not found"))?;
    let storage = app.storage.clone();
    let stored = obj.stored.clone();
    let permit = app
        .workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "workers busy"))?;
    let (materialized, permit) = tokio::task::spawn_blocking(move || -> Result<_> {
        let materialized = storage.materialize(&stored)?;
        Ok((materialized, permit))
    })
    .await
    .map_err(|e| internal(e.into()))?
    .map_err(bad)?;
    let file = tokio::fs::File::open(&materialized.path)
        .await
        .map_err(|e| internal(e.into()))?;
    if !app.storage.requires_mapping() {
        let metadata = file.metadata().await.map_err(|e| internal(e.into()))?;
        if metadata.len() != obj.stored.size
            || format!("{:?}", metadata.modified().map_err(|e| internal(e.into()))?)
                != obj.stored.modified
        {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "archive changed; refresh catalog",
            ));
        }
    }
    app.audit
        .record(&crate::audit::AuditEvent::new(
            &p.name,
            &d,
            "ARCHIVE_DOWNLOADED",
            &object,
            0,
        ))
        .map_err(internal)?;
    stream_owned(
        file,
        format!("archive-{object}.parquet"),
        "application/vnd.apache.parquet",
        Some((materialized, permit)),
    )
    .await
}

#[cfg(test)]
#[path = "web_tests.rs"]
mod tests;

async fn metrics(State(app): State<Arc<App>>, Extension(p): Extension<Principal>) -> Response {
    if !p.admin {
        return StatusCode::FORBIDDEN.into_response();
    }
    match app.monitor.metrics() {
        Ok(text) => ([(header::CONTENT_TYPE,"text/plain; version=0.0.4; charset=utf-8")], format!("# TYPE coldctl_gateway_monitor_up gauge\ncoldctl_gateway_monitor_up {}\n# TYPE coldctl_gateway_workers_available gauge\ncoldctl_gateway_workers_available {}\n{}", i32::from(app.monitor_ok.load(std::sync::atomic::Ordering::Relaxed)),app.workers.available_permits(),text)).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response()
    }
}
async fn monitoring_failures(
    State(app): State<Arc<App>>,
    Extension(p): Extension<Principal>,
) -> Api<Json<serde_json::Value>> {
    if !p.admin {
        return Err(ApiError(StatusCode::FORBIDDEN, "administrator required"));
    }
    app.monitor.history().map(Json).map_err(internal)
}
async fn observe_request(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    let route = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|p| p.as_str())
        .unwrap_or("");
    let kind = match route {
        "/api/admin/catalog/refresh" => "refresh",
        "/api/datasets/{id}/search" => "search",
        "/api/datasets/{id}/records/{object}/{row}" => "record",
        "/api/datasets/{id}/archives/{object}/download"
        | "/api/exports/{id}/download"
        | "/download/{ticket}" => "download",
        "/ready" => "ready",
        _ => "api",
    };
    let excluded = matches!(
        route,
        "/metrics" | "/api/admin/monitoring/failures" | "/health" | "/"
    );
    let response = next.run(req).await;
    if !excluded {
        let status = response.status();
        let rejected_operation = response.extensions().get::<QueryRejected>().is_some();
        let monitor = app.monitor.clone();
        let result = tokio::task::spawn_blocking(move || -> Result<()> {
            monitor.count(if status.is_server_error() {
                "http_server_error"
            } else if status.is_client_error() {
                "http_client_error"
            } else {
                "http_success"
            })?;
            // Query execution rejections include resource/validation/storage failures. Authentication and malformed HTTP input are metrics only.
            if status.is_server_error() || status.is_success() || rejected_operation {
                monitor.observe(
                    kind,
                    "service",
                    status.is_server_error() || rejected_operation,
                )?;
            }
            Ok(())
        })
        .await;
        if !matches!(result, Ok(Ok(()))) {
            app.monitor_ok
                .store(false, std::sync::atomic::Ordering::Relaxed);
            tracing::error!("request monitoring persistence unavailable");
        }
    }
    response
}
