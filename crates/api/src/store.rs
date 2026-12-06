use scanly_core::Report;
use serde::Serialize;
use sqlx::{Row, SqlitePool};

pub async fn init(pool: &SqlitePool) -> sqlx::Result<()> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            target_id TEXT,
            target TEXT NOT NULL,
            started_at TEXT NOT NULL,
            duration_ms INTEGER NOT NULL,
            open_ports INTEGER NOT NULL,
            vulnerabilities INTEGER NOT NULL,
            critical INTEGER NOT NULL,
            high INTEGER NOT NULL,
            medium INTEGER NOT NULL,
            low INTEGER NOT NULL,
            report TEXT NOT NULL
        )",
    )
    .execute(pool)
    .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS scans_started_at ON scans (started_at DESC)").execute(pool).await?;
    Ok(())
}

/// `report.id` must be set.
pub async fn insert(pool: &SqlitePool, target_id: Option<&str>, report: &Report) -> anyhow::Result<()> {
    let id = report.id.as_deref().ok_or_else(|| anyhow::anyhow!("report has no id"))?;
    let started = time::OffsetDateTime::format(report.started_at, &time::format_description::well_known::Rfc3339)?;
    let s = &report.summary;
    sqlx::query(
        "INSERT OR REPLACE INTO scans
         (id, target_id, target, started_at, duration_ms, open_ports, vulnerabilities, critical, high, medium, low, report)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(id)
    .bind(target_id)
    .bind(&report.target)
    .bind(started)
    .bind(report.duration_ms as i64)
    .bind(s.open_ports as i64)
    .bind(s.vulnerabilities as i64)
    .bind(s.by_severity.critical as i64)
    .bind(s.by_severity.high as i64)
    .bind(s.by_severity.medium as i64)
    .bind(s.by_severity.low as i64)
    .bind(serde_json::to_string(report)?)
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct ScanSummary {
    pub id: String,
    pub target_id: Option<String>,
    pub target: String,
    pub started_at: String,
    pub duration_ms: i64,
    pub open_ports: i64,
    pub vulnerabilities: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
}

pub async fn list(pool: &SqlitePool, limit: i64) -> sqlx::Result<Vec<ScanSummary>> {
    let rows = sqlx::query(
        "SELECT id, target_id, target, started_at, duration_ms, open_ports, vulnerabilities,
                critical, high, medium, low
         FROM scans ORDER BY started_at DESC LIMIT ?",
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|r| ScanSummary {
            id: r.get("id"),
            target_id: r.get("target_id"),
            target: r.get("target"),
            started_at: r.get("started_at"),
            duration_ms: r.get("duration_ms"),
            open_ports: r.get("open_ports"),
            vulnerabilities: r.get("vulnerabilities"),
            critical: r.get("critical"),
            high: r.get("high"),
            medium: r.get("medium"),
            low: r.get("low"),
        })
        .collect())
}

/// The stored report as raw JSON text.
pub async fn get(pool: &SqlitePool, id: &str) -> sqlx::Result<Option<String>> {
    Ok(sqlx::query("SELECT report FROM scans WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .map(|r| r.get("report")))
}
