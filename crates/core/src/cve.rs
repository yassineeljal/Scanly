use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use tokio::sync::Mutex;
use tokio::time::{Instant, sleep};

use crate::error::{Error, Result};
use crate::report::{Severity, Vulnerability};

const NVD_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const CACHE_TTL_SECS: i64 = 7 * 24 * 3600;
/// Most severe CVEs kept per CPE; popular versions can match hundreds.
const MAX_PER_CPE: usize = 100;
const DESCRIPTION_LIMIT: usize = 400;

/// NVD CVE API 2.0 client with a SQLite cache and the public rate limits
/// (5 requests / 30 s anonymous, 50 / 30 s with an API key).
pub struct CveClient {
    http: reqwest::Client,
    pool: SqlitePool,
    base_url: String,
    api_key: Option<String>,
    min_interval: Duration,
    /// Serialises network calls and remembers when the last one started.
    gate: Mutex<Option<Instant>>,
}

impl CveClient {
    /// `database_url` is a sqlx SQLite URL, e.g. `sqlite://scanly.db` or `sqlite::memory:`.
    pub async fn connect(database_url: &str, api_key: Option<String>) -> Result<Self> {
        let opts = SqliteConnectOptions::from_str(database_url)?.create_if_missing(true);
        // One connection keeps `sqlite::memory:` coherent; the cache is tiny anyway.
        let pool = SqlitePoolOptions::new().max_connections(1).connect_with(opts).await?;
        Self::with_pool(pool, api_key).await
    }

    pub async fn with_pool(pool: SqlitePool, api_key: Option<String>) -> Result<Self> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS cve_cache (
                cpe TEXT PRIMARY KEY,
                fetched_at INTEGER NOT NULL,
                payload TEXT NOT NULL
            )",
        )
        .execute(&pool)
        .await?;
        let min_interval = if api_key.is_some() { Duration::from_millis(700) } else { Duration::from_millis(6_200) };
        let http = reqwest::Client::builder()
            .user_agent(concat!("scanly/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(Self { http, pool, base_url: NVD_URL.into(), api_key, min_interval, gate: Mutex::new(None) })
    }

    #[doc(hidden)]
    pub fn with_base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = url.into();
        self.min_interval = Duration::ZERO;
        self
    }

    /// CVEs affecting the product/version described by a CPE 2.3 name, most severe first.
    pub async fn lookup(&self, cpe: &str) -> Result<Vec<Vulnerability>> {
        if let Some(hit) = self.cached(cpe).await? {
            return Ok(hit);
        }
        let mut last = self.gate.lock().await;
        // Another task may have filled the cache while we waited for the gate.
        if let Some(hit) = self.cached(cpe).await? {
            return Ok(hit);
        }
        let vulns = self.fetch(cpe, &mut last).await?;
        self.store(cpe, &vulns).await?;
        Ok(vulns)
    }

    async fn fetch(&self, cpe: &str, last: &mut Option<Instant>) -> Result<Vec<Vulnerability>> {
        let mut backoff = Duration::from_secs(10);
        for attempt in 0..3 {
            if let Some(prev) = *last {
                let ready = prev + self.min_interval;
                if ready > Instant::now() {
                    sleep(ready - Instant::now()).await;
                }
            }
            *last = Some(Instant::now());

            let mut req = self
                .http
                .get(&self.base_url)
                .query(&[("virtualMatchString", cpe), ("resultsPerPage", "2000")]);
            if let Some(key) = &self.api_key {
                req = req.header("apiKey", key);
            }
            let resp = req.send().await?;
            let status = resp.status();
            // NVD answers 403 (not 429) when the rate limit is exceeded.
            if matches!(status.as_u16(), 403 | 429 | 503) && attempt < 2 {
                tracing::warn!(%status, ?backoff, "NVD rate limited, retrying");
                sleep(backoff).await;
                backoff *= 2;
                continue;
            }
            let resp = resp.error_for_status()?;
            return parse_nvd(&resp.text().await?);
        }
        Err(Error::Nvd("rate limited after retries".into()))
    }

    async fn cached(&self, cpe: &str) -> Result<Option<Vec<Vulnerability>>> {
        let row = sqlx::query("SELECT fetched_at, payload FROM cve_cache WHERE cpe = ?")
            .bind(cpe)
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else { return Ok(None) };
        if now_secs() - row.get::<i64, _>("fetched_at") > CACHE_TTL_SECS {
            return Ok(None);
        }
        let payload: String = row.get("payload");
        Ok(serde_json::from_str(&payload).ok())
    }

    async fn store(&self, cpe: &str, vulns: &[Vulnerability]) -> Result<()> {
        let payload = serde_json::to_string(vulns).map_err(|e| Error::Nvd(e.to_string()))?;
        sqlx::query(
            "INSERT INTO cve_cache (cpe, fetched_at, payload) VALUES (?, ?, ?)
             ON CONFLICT(cpe) DO UPDATE SET fetched_at = excluded.fetched_at, payload = excluded.payload",
        )
        .bind(cpe)
        .bind(now_secs())
        .bind(payload)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

#[derive(Deserialize)]
struct NvdResponse {
    #[serde(default)]
    vulnerabilities: Vec<NvdItem>,
}
#[derive(Deserialize)]
struct NvdItem {
    cve: NvdCve,
}
#[derive(Deserialize)]
struct NvdCve {
    id: String,
    published: Option<String>,
    #[serde(default)]
    descriptions: Vec<NvdText>,
    #[serde(default)]
    metrics: NvdMetrics,
}
#[derive(Deserialize)]
struct NvdText {
    lang: String,
    value: String,
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct NvdMetrics {
    cvss_metric_v40: Option<Vec<NvdMetric>>,
    cvss_metric_v31: Option<Vec<NvdMetric>>,
    cvss_metric_v30: Option<Vec<NvdMetric>>,
    cvss_metric_v2: Option<Vec<NvdMetric>>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdMetric {
    cvss_data: NvdCvssData,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdCvssData {
    base_score: f32,
}

impl NvdMetrics {
    /// Newest CVSS generation available wins.
    fn best_score(&self) -> Option<f32> {
        [&self.cvss_metric_v40, &self.cvss_metric_v31, &self.cvss_metric_v30, &self.cvss_metric_v2]
            .into_iter()
            .flatten()
            .find_map(|m| m.first())
            .map(|m| m.cvss_data.base_score)
    }
}

pub fn parse_nvd(body: &str) -> Result<Vec<Vulnerability>> {
    let resp: NvdResponse = serde_json::from_str(body).map_err(|e| Error::Nvd(e.to_string()))?;
    let mut out: Vec<Vulnerability> = resp
        .vulnerabilities
        .into_iter()
        .map(|item| {
            let cve = item.cve;
            let score = cve.metrics.best_score();
            let description = cve
                .descriptions
                .iter()
                .find(|d| d.lang == "en")
                .or(cve.descriptions.first())
                .map(|d| truncate(&d.value, DESCRIPTION_LIMIT))
                .unwrap_or_default();
            Vulnerability {
                url: format!("https://nvd.nist.gov/vuln/detail/{}", cve.id),
                severity: score.map_or(Severity::Unknown, Severity::from_cvss),
                id: cve.id,
                score,
                description,
                published: cve.published,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.id.cmp(&b.id))
    });
    out.truncate(MAX_PER_CPE);
    Ok(out)
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let cut: String = s.chars().take(max).collect();
    format!("{}…", cut.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"{
      "resultsPerPage": 3, "startIndex": 0, "totalResults": 3, "format": "NVD_CVE", "version": "2.0",
      "vulnerabilities": [
        {"cve": {"id": "CVE-2017-15906", "published": "2017-10-26T01:29:00.000",
          "descriptions": [{"lang": "es", "value": "hola"}, {"lang": "en", "value": "The process_open function ..."}],
          "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 5.0}}],
                      "cvssMetricV31": [{"cvssData": {"baseScore": 5.3}}]}}},
        {"cve": {"id": "CVE-2023-28531", "published": "2023-03-17T05:15:00.000",
          "descriptions": [{"lang": "en", "value": "ssh-add in OpenSSH"}],
          "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}], "ssvcV203": []}}},
        {"cve": {"id": "CVE-2099-0001", "descriptions": [], "metrics": {}}}
      ]}"#;

    #[test]
    fn parses_sorts_and_prefers_newest_cvss() {
        let v = parse_nvd(FIXTURE).unwrap();
        let ids: Vec<_> = v.iter().map(|v| v.id.as_str()).collect();
        assert_eq!(ids, ["CVE-2023-28531", "CVE-2017-15906", "CVE-2099-0001"]);
        assert_eq!(v[0].severity, Severity::Critical);
        assert_eq!(v[1].score, Some(5.3));
        assert_eq!(v[1].description, "The process_open function ...");
        assert_eq!(v[2].severity, Severity::Unknown);
        assert_eq!(v[0].url, "https://nvd.nist.gov/vuln/detail/CVE-2023-28531");
    }

    #[test]
    fn empty_and_malformed_bodies() {
        assert!(parse_nvd(r#"{"vulnerabilities": []}"#).unwrap().is_empty());
        assert!(parse_nvd("<html>").is_err());
    }

    #[test]
    fn long_descriptions_are_truncated() {
        let long = "x".repeat(1000);
        assert_eq!(truncate(&long, 400).chars().count(), 401);
    }

    #[tokio::test]
    async fn cache_serves_lookups_without_network() {
        // Base URL is unroutable: any network attempt would fail the test.
        let client = CveClient::connect("sqlite::memory:", None).await.unwrap().with_base_url("http://127.0.0.1:1");
        let cpe = "cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*";
        let vulns = parse_nvd(FIXTURE).unwrap();
        client.store(cpe, &vulns).await.unwrap();
        let got = client.lookup(cpe).await.unwrap();
        assert_eq!(got, vulns);
        assert!(client.lookup("cpe:2.3:a:other:thing:1.0:*:*:*:*:*:*:*").await.is_err());
    }
}
