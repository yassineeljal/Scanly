mod app;
mod config;
mod store;

use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;

use anyhow::Context;
use axum::http::{HeaderValue, Method};
use scanly_core::{CveClient, Report};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tower_http::trace::TraceLayer;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let cfg = config::Config::from_env()?;
    let opts = SqliteConnectOptions::from_str(&cfg.database_url)?.create_if_missing(true);
    let pool = SqlitePoolOptions::new().max_connections(4).connect_with(opts).await?;
    store::init(&pool).await?;

    // `scanly-api import report.json…` stores CLI reports so the dashboard has data.
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("import") {
        for path in &args[1..] {
            let mut report: Report = serde_json::from_str(&std::fs::read_to_string(path)?)
                .with_context(|| format!("parsing {path}"))?;
            let id = report.id.get_or_insert_with(|| uuid::Uuid::new_v4().to_string()).clone();
            store::insert(&pool, None, &report).await?;
            println!("imported {path} as {id}");
        }
        return Ok(());
    }

    let cve = Arc::new(CveClient::with_pool(pool.clone(), cfg.nvd_api_key.clone()).await?);
    let state = app::AppState::new(&cfg, pool, cve);

    let cors = CorsLayer::new().allow_methods([Method::GET, Method::POST]).allow_headers(Any).allow_origin(
        if cfg.cors_origins.is_empty() {
            AllowOrigin::any()
        } else {
            AllowOrigin::list(cfg.cors_origins.iter().filter_map(|o| HeaderValue::from_str(o).ok()))
        },
    );
    let router = app::router(state).layer(cors).layer(TraceLayer::new_for_http());

    let listener = tokio::net::TcpListener::bind(&cfg.bind).await.with_context(|| format!("binding {}", cfg.bind))?;
    tracing::info!(addr = %cfg.bind, "scanly-api listening");
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
