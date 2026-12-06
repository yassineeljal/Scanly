use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::fingerprint::Service;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// CVSS v3 qualitative scale: <4.0 low, <7.0 medium, <9.0 high, else critical.
    pub fn from_cvss(score: f32) -> Self {
        match score {
            s if s.is_nan() || s < 0.0 => Self::Unknown,
            s if s < 4.0 => Self::Low,
            s if s < 7.0 => Self::Medium,
            s if s < 9.0 => Self::High,
            _ => Self::Critical,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Vulnerability {
    pub id: String,
    pub score: Option<f32>,
    pub severity: Severity,
    pub description: String,
    pub published: Option<String>,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortReport {
    pub port: u16,
    pub protocol: String,
    pub banner: Option<String>,
    pub service: Option<Service>,
    pub vulnerabilities: Vec<Vulnerability>,
    /// Set when the CVE lookup failed, so an empty list is not mistaken for "safe".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lookup_error: Option<String>,
}

impl PortReport {
    pub fn highest_severity(&self) -> Option<Severity> {
        self.vulnerabilities.iter().map(|v| v.severity).max()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostReport {
    pub ip: String,
    pub ports: Vec<PortReport>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub unknown: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub hosts_with_open_ports: usize,
    pub open_ports: usize,
    pub vulnerabilities: usize,
    pub by_severity: SeverityCounts,
    /// Service name → number of open ports running it.
    pub services: BTreeMap<String, usize>,
}

impl Summary {
    pub fn compute(hosts: &[HostReport]) -> Self {
        let mut s = Summary::default();
        for host in hosts.iter().filter(|h| !h.ports.is_empty()) {
            s.hosts_with_open_ports += 1;
            for p in &host.ports {
                s.open_ports += 1;
                let name = p.service.as_ref().map_or("unknown", |svc| svc.name.as_str());
                *s.services.entry(name.to_owned()).or_default() += 1;
                for v in &p.vulnerabilities {
                    s.vulnerabilities += 1;
                    let c = &mut s.by_severity;
                    match v.severity {
                        Severity::Critical => c.critical += 1,
                        Severity::High => c.high += 1,
                        Severity::Medium => c.medium += 1,
                        Severity::Low => c.low += 1,
                        Severity::Unknown => c.unknown += 1,
                    }
                }
            }
        }
        s
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// Assigned by the API when the report is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub target: String,
    pub ports: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    pub duration_ms: u64,
    pub hosts: Vec<HostReport>,
    pub summary: Summary,
}

impl Report {
    pub fn new(
        target: impl Into<String>,
        ports: impl Into<String>,
        started_at: OffsetDateTime,
        duration_ms: u64,
        mut hosts: Vec<HostReport>,
    ) -> Self {
        hosts.retain(|h| !h.ports.is_empty());
        hosts.sort_by_key(|h| h.ip.parse::<std::net::IpAddr>().ok());
        for h in &mut hosts {
            h.ports.sort_by_key(|p| p.port);
        }
        let summary = Summary::compute(&hosts);
        Self { id: None, target: target.into(), ports: ports.into(), started_at, duration_ms, hosts, summary }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cvss_buckets_follow_the_v3_scale() {
        let cases = [
            (0.0, Severity::Low),
            (3.9, Severity::Low),
            (4.0, Severity::Medium),
            (6.9, Severity::Medium),
            (7.0, Severity::High),
            (8.9, Severity::High),
            (9.0, Severity::Critical),
            (10.0, Severity::Critical),
            (f32::NAN, Severity::Unknown),
        ];
        for (score, want) in cases {
            assert_eq!(Severity::from_cvss(score), want, "score {score}");
        }
    }

    #[test]
    fn severity_orders_by_gravity() {
        assert!(Severity::Critical > Severity::High && Severity::High > Severity::Unknown);
    }

    fn vuln(id: &str, score: f32) -> Vulnerability {
        Vulnerability {
            id: id.into(),
            score: Some(score),
            severity: Severity::from_cvss(score),
            description: String::new(),
            published: None,
            url: String::new(),
        }
    }

    #[test]
    fn summary_counts() {
        let ssh = Service { name: "ssh".into(), product: None, version: None, cpe: None };
        let hosts = vec![
            HostReport {
                ip: "10.0.0.2".into(),
                ports: vec![PortReport {
                    port: 22,
                    protocol: "tcp".into(),
                    banner: None,
                    service: Some(ssh),
                    vulnerabilities: vec![vuln("A", 9.8), vuln("B", 5.0), vuln("C", 5.1)],
                    lookup_error: None,
                }],
            },
            HostReport { ip: "10.0.0.3".into(), ports: vec![] },
        ];
        let s = Summary::compute(&hosts);
        assert_eq!((s.hosts_with_open_ports, s.open_ports, s.vulnerabilities), (1, 1, 3));
        assert_eq!((s.by_severity.critical, s.by_severity.medium), (1, 2));
        assert_eq!(s.services["ssh"], 1);
    }

    #[test]
    fn report_round_trips_through_json() {
        let r = Report::new("127.0.0.1", "1-10", OffsetDateTime::UNIX_EPOCH, 12, vec![]);
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("1970-01-01T00:00:00Z"));
        let back: Report = serde_json::from_str(&json).unwrap();
        assert_eq!(back.target, "127.0.0.1");
    }
}
