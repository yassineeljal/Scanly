use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::report::{PortReport, Report, STATE_OPEN, Severity};

/// A port in a diff. Identity is `(ip, port, protocol)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRef {
    pub ip: String,
    pub port: u16,
    pub protocol: String,
    /// `OpenSSH 8.4`, `http`… whatever identifies the service.
    pub service: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceChange {
    pub ip: String,
    pub port: u16,
    pub protocol: String,
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VulnChange {
    pub ip: String,
    pub port: u16,
    pub protocol: String,
    pub id: String,
    pub score: Option<f32>,
    pub severity: Severity,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanDiff {
    pub old_target: String,
    pub new_target: String,
    /// `false` when the two scans did not cover the same target and ports: the diff is then not meaningful.
    pub same_scope: bool,
    pub opened: Vec<PortRef>,
    pub closed: Vec<PortRef>,
    pub changed: Vec<ServiceChange>,
    pub new_vulns: Vec<VulnChange>,
    pub resolved_vulns: Vec<VulnChange>,
    /// A new open port, or a new high/critical CVE on an already open port.
    pub alert: bool,
}

type Key = (String, u16, String);

fn index(r: &Report) -> BTreeMap<Key, &PortReport> {
    r.hosts
        .iter()
        .flat_map(|h| h.ports.iter().map(move |p| ((h.ip.clone(), p.port, p.protocol.clone()), p)))
        .filter(|(_, p)| p.state == STATE_OPEN)
        .collect()
}

fn ids(r: &PortReport) -> BTreeSet<&str> {
    r.vulnerabilities.iter().map(|v| v.id.as_str()).collect()
}

fn label(p: &PortReport) -> String {
    match &p.service {
        Some(s) => match (&s.product, &s.version) {
            (Some(prod), Some(v)) => format!("{prod} {v}"),
            (Some(prod), None) => prod.clone(),
            _ => s.name.clone(),
        },
        None => "unknown".into(),
    }
}

fn port_ref(k: &Key, p: &PortReport) -> PortRef {
    PortRef { ip: k.0.clone(), port: k.1, protocol: k.2.clone(), service: label(p) }
}

/// Compares two reports. Only `open` ports take part: an `open|filtered` UDP port is
/// too uncertain to raise or clear an alert.
pub fn diff(old: &Report, new: &Report) -> ScanDiff {
    let (a, b) = (index(old), index(new));
    let mut out = ScanDiff {
        old_target: old.target.clone(),
        new_target: new.target.clone(),
        same_scope: old.target == new.target && old.ports == new.ports,
        opened: vec![],
        closed: vec![],
        changed: vec![],
        new_vulns: vec![],
        resolved_vulns: vec![],
        alert: false,
    };

    for (k, p) in &b {
        match a.get(k) {
            None => out.opened.push(port_ref(k, p)),
            Some(before) => {
                let (from, to) = (label(before), label(p));
                if from != to {
                    out.changed.push(ServiceChange { ip: k.0.clone(), port: k.1, protocol: k.2.clone(), from, to });
                }
                let (old_ids, new_ids) = (ids(before), ids(p));
                let change = |v: &crate::report::Vulnerability| VulnChange {
                    ip: k.0.clone(),
                    port: k.1,
                    protocol: k.2.clone(),
                    id: v.id.clone(),
                    score: v.score,
                    severity: v.severity,
                };
                out.new_vulns.extend(p.vulnerabilities.iter().filter(|v| !old_ids.contains(v.id.as_str())).map(change));
                out.resolved_vulns
                    .extend(before.vulnerabilities.iter().filter(|v| !new_ids.contains(v.id.as_str())).map(change));
            }
        }
    }
    for (k, p) in &a {
        if !b.contains_key(k) {
            out.closed.push(port_ref(k, p));
        }
    }

    out.alert = !out.opened.is_empty() || out.new_vulns.iter().any(|v| v.severity >= Severity::High);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::Service;
    use crate::report::{HostReport, Vulnerability};
    use time::OffsetDateTime;

    fn vuln(id: &str, sev: Severity) -> Vulnerability {
        Vulnerability { id: id.into(), score: None, severity: sev, description: String::new(), published: None, url: String::new() }
    }

    fn port(port: u16, version: &str, vulns: Vec<Vulnerability>) -> PortReport {
        PortReport {
            port,
            protocol: "tcp".into(),
            state: STATE_OPEN.into(),
            banner: None,
            service: Some(Service { name: "ssh".into(), product: Some("OpenSSH".into()), version: Some(version.into()), cpe: None }),
            vulnerabilities: vulns,
            lookup_error: None,
        }
    }

    fn report(ports: Vec<PortReport>) -> Report {
        Report::new(
            "10.0.0.5",
            "1-1024",
            OffsetDateTime::UNIX_EPOCH,
            1,
            vec![HostReport { ip: "10.0.0.5".into(), os: None, ports }],
        )
    }

    #[test]
    fn identical_scans_raise_nothing() {
        let r = report(vec![port(22, "8.4", vec![vuln("A", Severity::High)])]);
        let d = diff(&r, &r);
        assert!(!d.alert && d.opened.is_empty() && d.closed.is_empty() && d.changed.is_empty());
        assert!(d.same_scope);
    }

    #[test]
    fn new_open_port_alerts_and_closed_port_does_not() {
        let old = report(vec![port(22, "8.4", vec![])]);
        let new = report(vec![port(22, "8.4", vec![]), port(2222, "8.4", vec![])]);
        let d = diff(&old, &new);
        assert!(d.alert);
        assert_eq!(d.opened.len(), 1);
        assert_eq!(d.opened[0].port, 2222);

        let d = diff(&new, &old);
        assert!(!d.alert);
        assert_eq!(d.closed.len(), 1);
    }

    #[test]
    fn version_change_and_cve_deltas() {
        let old = report(vec![port(22, "7.4", vec![vuln("OLD", Severity::Critical), vuln("KEEP", Severity::Low)])]);
        let new = report(vec![port(22, "8.4", vec![vuln("KEEP", Severity::Low), vuln("NEW-MED", Severity::Medium)])]);
        let d = diff(&old, &new);
        assert_eq!(d.changed.len(), 1);
        assert_eq!((d.changed[0].from.as_str(), d.changed[0].to.as_str()), ("OpenSSH 7.4", "OpenSSH 8.4"));
        assert_eq!(d.new_vulns.iter().map(|v| v.id.as_str()).collect::<Vec<_>>(), ["NEW-MED"]);
        assert_eq!(d.resolved_vulns.iter().map(|v| v.id.as_str()).collect::<Vec<_>>(), ["OLD"]);
        assert!(!d.alert, "a medium CVE alone does not alert");

        let worse = report(vec![port(22, "8.4", vec![vuln("BAD", Severity::Critical)])]);
        assert!(diff(&new, &worse).alert);
    }

    #[test]
    fn same_port_number_on_tcp_and_udp_are_distinct() {
        let tcp = port(53, "1", vec![]);
        let mut udp = port(53, "1", vec![]);
        udp.protocol = "udp".into();
        let d = diff(&report(vec![tcp.clone()]), &report(vec![tcp, udp]));
        assert_eq!(d.opened.len(), 1);
        assert_eq!(d.opened[0].protocol, "udp");
    }

    #[test]
    fn open_filtered_ports_are_ignored_and_scope_mismatch_flagged() {
        let mut filtered = port(161, "1", vec![]);
        filtered.protocol = "udp".into();
        filtered.state = crate::report::STATE_OPEN_FILTERED.into();
        let old = report(vec![]);
        let new = report(vec![filtered]);
        assert!(!diff(&old, &new).alert);

        let mut other = report(vec![]);
        other.target = "10.0.0.9".into();
        assert!(!diff(&old, &other).same_scope);
    }
}
