use std::time::Duration;

use serde::{Deserialize, Serialize};

/// A scan target the public API is allowed to scan. Visitors only ever send the
/// `id`; the host never comes from the request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabTarget {
    pub id: String,
    pub label: String,
    pub host: String,
    pub ports: String,
}

/// What `GET /api/targets` exposes: no host.
#[derive(Debug, Serialize)]
pub struct PublicTarget<'a> {
    pub id: &'a str,
    pub label: &'a str,
    pub ports: &'a str,
}

impl LabTarget {
    pub fn public(&self) -> PublicTarget<'_> {
        PublicTarget { id: &self.id, label: &self.label, ports: &self.ports }
    }
}

pub struct Config {
    pub bind: String,
    pub database_url: String,
    pub nvd_api_key: Option<String>,
    pub targets: Vec<LabTarget>,
    pub cooldown: Duration,
    pub max_concurrent_scans: usize,
    pub trust_proxy: bool,
    pub cors_origins: Vec<String>,
}

fn default_targets() -> Vec<LabTarget> {
    let t = |id: &str, label: &str, ports: &str| LabTarget {
        id: id.into(),
        label: label.into(),
        host: "127.0.0.1".into(),
        ports: ports.into(),
    };
    vec![
        t("lab-all", "Full lab (nginx, Apache, OpenSSH, ProFTPD)", "2121,2222,8081,8082"),
        t("lab-nginx", "nginx 1.18.0", "8081"),
        t("lab-apache", "Apache httpd 2.4.49", "8082"),
        t("lab-ssh", "OpenSSH 8.4", "2222"),
        t("lab-ftp", "ProFTPD 1.3.5a", "2121"),
    ]
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let targets = match env("SCANLY_TARGETS") {
            Some(path) => serde_json::from_str(&std::fs::read_to_string(&path)?)?,
            None => default_targets(),
        };
        Ok(Self {
            bind: env("SCANLY_BIND").unwrap_or_else(|| "127.0.0.1:8787".into()),
            database_url: env("SCANLY_DB").unwrap_or_else(|| "sqlite://scanly.db".into()),
            nvd_api_key: env("NVD_API_KEY"),
            targets,
            cooldown: Duration::from_secs(env("SCANLY_COOLDOWN_SECS").and_then(|v| v.parse().ok()).unwrap_or(30)),
            max_concurrent_scans: env("SCANLY_MAX_SCANS").and_then(|v| v.parse().ok()).unwrap_or(2),
            trust_proxy: env("SCANLY_TRUST_PROXY").is_some_and(|v| v == "1" || v == "true"),
            cors_origins: env("SCANLY_CORS_ORIGINS")
                .map(|v| v.split(',').map(|s| s.trim().to_owned()).collect())
                .unwrap_or_default(),
        })
    }
}
