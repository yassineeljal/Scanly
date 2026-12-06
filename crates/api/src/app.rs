use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event as Sse, KeepAlive};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use futures::stream::{self, Stream, StreamExt};
use scanly_core::target::{parse_ports, resolve_targets};
use scanly_core::{CveClient, ScanConfig, ScanRequest};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::SqlitePool;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;

use crate::config::{Config, LabTarget};
use crate::store;

/// API scans are lighter than CLI scans: the targets are a handful of local ports.
const API_CONCURRENCY: usize = 200;

/// `(sse event name, JSON payload)`
type Msg = (&'static str, String);

pub struct Job {
    inner: Mutex<Vec<Msg>>,
    tx: broadcast::Sender<Msg>,
}

impl Job {
    fn new() -> Self {
        Self { inner: Mutex::new(Vec::new()), tx: broadcast::channel(4096).0 }
    }

    /// Appends to the replay log and broadcasts under the same lock, so a
    /// subscriber that snapshots the log never misses or duplicates an event.
    fn push(&self, name: &'static str, data: String) {
        let mut log = self.inner.lock().unwrap();
        log.push((name, data.clone()));
        let _ = self.tx.send((name, data));
    }

    fn subscribe(&self) -> (Vec<Msg>, broadcast::Receiver<Msg>) {
        let log = self.inner.lock().unwrap();
        (log.clone(), self.tx.subscribe())
    }
}

struct Inner {
    pool: SqlitePool,
    cve: Arc<CveClient>,
    targets: Vec<LabTarget>,
    jobs: Mutex<HashMap<String, Arc<Job>>>,
    last_scan: Mutex<HashMap<IpAddr, Instant>>,
    cooldown: Duration,
    max_concurrent: usize,
    trust_proxy: bool,
}

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl AppState {
    pub fn new(cfg: &Config, pool: SqlitePool, cve: Arc<CveClient>) -> Self {
        Self(Arc::new(Inner {
            pool,
            cve,
            targets: cfg.targets.clone(),
            jobs: Mutex::default(),
            last_scan: Mutex::default(),
            cooldown: cfg.cooldown,
            max_concurrent: cfg.max_concurrent_scans,
            trust_proxy: cfg.trust_proxy,
        }))
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(|| async { Json(json!({ "status": "ok" })) }))
        .route("/api/targets", get(list_targets))
        .route("/api/scans", get(list_scans).post(start_scan))
        .route("/api/scans/{id}", get(get_scan))
        .route("/api/scans/{id}/events", get(scan_events))
        .route("/api/scans/{old}/diff/{new}", get(diff_scans))
        .route("/api/scans/{id}/report.pdf", get(scan_pdf))
        .with_state(state)
}

type ApiResult<T> = Result<T, ApiError>;

pub struct ApiError(StatusCode, String, Option<u64>);

impl ApiError {
    fn new(status: StatusCode, msg: impl Into<String>) -> Self {
        Self(status, msg.into(), None)
    }
    fn internal(e: impl std::fmt::Display) -> Self {
        tracing::error!(error = %e, "internal error");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut resp = (self.0, Json(json!({ "error": self.1 }))).into_response();
        if let Some(secs) = self.2 {
            resp.headers_mut().insert(header::RETRY_AFTER, secs.into());
        }
        resp
    }
}

async fn list_targets(State(s): State<AppState>) -> impl IntoResponse {
    Json(s.0.targets.iter().map(|t| json!(t.public())).collect::<Vec<_>>())
}

async fn list_scans(State(s): State<AppState>) -> ApiResult<impl IntoResponse> {
    Ok(Json(store::list(&s.0.pool, 100).await.map_err(ApiError::internal)?))
}

fn json_text(body: String) -> Response {
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

async fn get_scan(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Response> {
    if let Some(body) = store::get(&s.0.pool, &id).await.map_err(ApiError::internal)? {
        return Ok(json_text(body));
    }
    if s.0.jobs.lock().unwrap().contains_key(&id) {
        return Ok((StatusCode::ACCEPTED, Json(json!({ "id": id, "status": "running" }))).into_response());
    }
    Err(ApiError::new(StatusCode::NOT_FOUND, "scan not found"))
}

async fn load_report(s: &AppState, id: &str) -> ApiResult<scanly_core::Report> {
    let text = store::get(&s.0.pool, id)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "scan not found"))?;
    serde_json::from_str(&text).map_err(ApiError::internal)
}

async fn scan_pdf(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Response> {
    let report = load_report(&s, &id).await?;
    let pdf = scanly_core::pdf::render(&report);
    // The id is a UUID we generated, but never trust a path segment in a header.
    let safe: String = id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(36).collect();
    Ok((
        [
            (header::CONTENT_TYPE, "application/pdf".to_owned()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"scanly-{safe}.pdf\"")),
        ],
        pdf,
    )
        .into_response())
}

async fn diff_scans(State(s): State<AppState>, Path((old, new)): Path<(String, String)>) -> ApiResult<impl IntoResponse> {
    let (old, new) = (load_report(&s, &old).await?, load_report(&s, &new).await?);
    Ok(Json(scanly_core::diff::diff(&old, &new)))
}

#[derive(Deserialize)]
struct StartScan {
    target_id: String,
}

#[derive(Serialize)]
struct Started {
    id: String,
}

fn client_ip(addr: SocketAddr, headers: &HeaderMap, trust_proxy: bool) -> IpAddr {
    if trust_proxy {
        let forwarded = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next_back())
            .and_then(|v| v.trim().parse().ok());
        if let Some(ip) = forwarded {
            return ip;
        }
    }
    addr.ip()
}

async fn start_scan(
    State(s): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<StartScan>,
) -> ApiResult<(StatusCode, Json<Started>)> {
    let target = s
        .0
        .targets
        .iter()
        .find(|t| t.id == body.target_id)
        .cloned()
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "unknown target_id"))?;

    let ip = client_ip(addr, &headers, s.0.trust_proxy);
    {
        let mut last = s.0.last_scan.lock().unwrap();
        last.retain(|_, t| t.elapsed() < s.0.cooldown);
        if let Some(t) = last.get(&ip) {
            let wait = s.0.cooldown.saturating_sub(t.elapsed()).as_secs() + 1;
            let mut err = ApiError::new(StatusCode::TOO_MANY_REQUESTS, "slow down: one scan per visitor at a time");
            err.2 = Some(wait);
            return Err(err);
        }
        if s.0.jobs.lock().unwrap().len() >= s.0.max_concurrent {
            let mut err = ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "server is busy, try again shortly");
            err.2 = Some(5);
            return Err(err);
        }
        last.insert(ip, Instant::now());
    }

    let ports = parse_ports(&target.ports).map_err(ApiError::internal)?;
    let targets = resolve_targets(&target.host).await.map_err(ApiError::internal)?;
    let request = ScanRequest {
        targets,
        target_label: target.label.clone(),
        ports,
        ports_label: target.ports.clone(),
        udp_ports: vec![],
        syn: false,
        config: ScanConfig { concurrency: API_CONCURRENCY, ..Default::default() }.fit_to_fd_limit(),
        detect_services: true,
    };

    let id = uuid::Uuid::new_v4().to_string();
    let job = Arc::new(Job::new());
    s.0.jobs.lock().unwrap().insert(id.clone(), job.clone());
    tokio::spawn(run_job(s.clone(), id.clone(), target.id, request, job));

    Ok((StatusCode::ACCEPTED, Json(Started { id })))
}

async fn run_job(s: AppState, id: String, target_id: String, request: ScanRequest, job: Arc<Job>) {
    let scan = {
        let job = job.clone();
        let cve = s.0.cve.clone();
        tokio::spawn(scanly_core::run(request, Some(cve), move |event| {
            let name = match &event {
                scanly_core::Event::Started { .. } => "started",
                scanly_core::Event::Progress { .. } => "progress",
                scanly_core::Event::PortOpen { .. } => "port_open",
                scanly_core::Event::PortDetails { .. } => "port_details",
            };
            if let Ok(data) = serde_json::to_string(&event) {
                job.push(name, data);
            }
        }))
    };

    match scan.await {
        Ok(mut report) => {
            report.id = Some(id.clone());
            if let Err(e) = store::insert(&s.0.pool, Some(&target_id), &report).await {
                tracing::error!(error = %e, "could not store report");
            }
            match serde_json::to_string(&report) {
                Ok(data) => job.push("done", data),
                Err(e) => job.push("error", json!({ "error": e.to_string() }).to_string()),
            }
        }
        Err(e) => {
            tracing::error!(error = %e, "scan task failed");
            job.push("error", json!({ "error": "scan failed" }).to_string());
        }
    }
    s.0.jobs.lock().unwrap().remove(&id);
}

async fn scan_events(
    State(s): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<axum::response::Sse<impl Stream<Item = Result<Sse, Infallible>>>> {
    let job = s.0.jobs.lock().unwrap().get(&id).cloned();

    let source: stream::BoxStream<'static, Msg> = match job {
        Some(job) => {
            let (backlog, rx) = job.subscribe();
            let live = BroadcastStream::new(rx).filter_map(|m| async move { m.ok() });
            stream::iter(backlog).chain(live).boxed()
        }
        None => match store::get(&s.0.pool, &id).await.map_err(ApiError::internal)? {
            Some(report) => stream::iter([("done", report)]).boxed(),
            None => return Err(ApiError::new(StatusCode::NOT_FOUND, "scan not found")),
        },
    };

    // Stop right after the terminal event: the sender outlives the job via our Arc.
    let events = source
        .scan(false, |finished, (name, data)| {
            let out = if *finished { None } else { Some(Sse::default().event(name).data(data)) };
            *finished = *finished || name == "done" || name == "error";
            std::future::ready(out)
        })
        .map(Ok);

    Ok(axum::response::Sse::new(events).keep_alive(KeepAlive::default()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn test_app(cooldown: Duration) -> (Router, SqlitePool) {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        store::init(&pool).await.unwrap();
        let cve = Arc::new(CveClient::with_pool(pool.clone(), None).await.unwrap().with_base_url("http://127.0.0.1:1"));
        let cfg = Config {
            bind: String::new(),
            database_url: String::new(),
            nvd_api_key: None,
            targets: vec![LabTarget {
                id: "t1".into(),
                label: "test".into(),
                host: "127.0.0.1".into(),
                ports: "1".into(),
            }],
            cooldown,
            max_concurrent_scans: 2,
            trust_proxy: false,
            cors_origins: vec![],
        };
        (router(AppState::new(&cfg, pool.clone(), cve)), pool)
    }

    fn req(method: &str, uri: &str, body: Option<serde_json::Value>) -> Request<Body> {
        let mut r = Request::builder().method(method).uri(uri);
        if body.is_some() {
            r = r.header("content-type", "application/json");
        }
        let mut r = r.body(Body::from(body.map(|b| b.to_string()).unwrap_or_default())).unwrap();
        r.extensions_mut().insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 7], 5555))));
        r
    }

    async fn body_json(resp: Response) -> serde_json::Value {
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap()
    }

    #[tokio::test]
    async fn targets_never_leak_the_host() {
        let (app, _) = test_app(Duration::ZERO).await;
        let resp = app.oneshot(req("GET", "/api/targets", None)).await.unwrap();
        let v = body_json(resp).await;
        assert_eq!(v[0]["id"], "t1");
        assert!(v[0].get("host").is_none());
    }

    #[tokio::test]
    async fn unknown_target_ids_are_rejected() {
        let (app, _) = test_app(Duration::ZERO).await;
        for body in [json!({"target_id": "8.8.8.8"}), json!({"target_id": "../x"})] {
            let resp = app.clone().oneshot(req("POST", "/api/scans", Some(body))).await.unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn scan_runs_streams_and_is_stored_and_rate_limited() {
        let (app, _) = test_app(Duration::from_secs(60)).await;

        let resp = app.clone().oneshot(req("POST", "/api/scans", Some(json!({"target_id": "t1"})))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let id = body_json(resp).await["id"].as_str().unwrap().to_owned();

        // Second scan from the same IP inside the cooldown.
        let resp = app.clone().oneshot(req("POST", "/api/scans", Some(json!({"target_id": "t1"})))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key(header::RETRY_AFTER));

        // The SSE stream replays from the start and ends with `done`.
        let resp = app.clone().oneshot(req("GET", &format!("/api/scans/{id}/events"), None)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let text = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(text.contains("event: started"), "{text}");
        assert!(text.contains("event: done"), "{text}");

        let resp = app.clone().oneshot(req("GET", &format!("/api/scans/{id}"), None)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_json(resp).await["id"], id);

        let resp = app.clone().oneshot(req("GET", "/api/scans", None)).await.unwrap();
        assert_eq!(body_json(resp).await.as_array().unwrap().len(), 1);

        let resp = app.oneshot(req("GET", "/api/scans/nope", None)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn diff_endpoint_compares_two_stored_reports() {
        use scanly_core::report::{HostReport, PortReport, Report, STATE_OPEN};
        let (app, pool) = test_app(Duration::ZERO).await;
        let port = |n| PortReport {
            port: n,
            protocol: "tcp".into(),
            state: STATE_OPEN.into(),
            banner: None,
            service: None,
            vulnerabilities: vec![],
            lookup_error: None,
        };
        for (id, ports) in [("a", vec![port(22)]), ("b", vec![port(22), port(80)])] {
            let mut r = Report::new(
                "t",
                "1-100",
                time::OffsetDateTime::UNIX_EPOCH,
                1,
                vec![HostReport { ip: "10.0.0.1".into(), os: None, ports }],
            );
            r.id = Some(id.into());
            store::insert(&pool, None, &r).await.unwrap();
        }
        let resp = app.clone().oneshot(req("GET", "/api/scans/a/diff/b", None)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["alert"], true);
        assert_eq!(v["opened"][0]["port"], 80);

        let resp = app.clone().oneshot(req("GET", "/api/scans/a/diff/zzz", None)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let resp = app.clone().oneshot(req("GET", "/api/scans/a/report.pdf", None)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[header::CONTENT_TYPE], "application/pdf");
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(bytes.starts_with(b"%PDF-1.4"));
        let resp = app.oneshot(req("GET", "/api/scans/nope/report.pdf", None)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn forwarded_for_only_trusted_behind_a_proxy() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "9.9.9.9, 1.2.3.4".parse().unwrap());
        let peer = SocketAddr::from(([10, 0, 0, 1], 1));
        assert_eq!(client_ip(peer, &h, false), peer.ip());
        // Last entry is the one appended by our own proxy; earlier ones are client-controlled.
        assert_eq!(client_ip(peer, &h, true), "1.2.3.4".parse::<IpAddr>().unwrap());
    }
}
