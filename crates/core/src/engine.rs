use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::stream::{self, StreamExt};
use serde::Serialize;
use time::OffsetDateTime;

use crate::banner;
use crate::cve::CveClient;
use crate::fingerprint;
use crate::osdetect;
use crate::report::{HostReport, OsGuess, PortReport, Report, STATE_OPEN, STATE_OPEN_FILTERED};
use crate::syn::{self, SynEvent};
use crate::udp::{self, UdpState};
use crate::scanner::{self, ScanConfig};

/// How many open ports are fingerprinted at the same time.
const ENRICH_CONCURRENCY: usize = 32;

#[derive(Debug, Clone)]
pub struct ScanRequest {
    pub targets: Vec<IpAddr>,
    /// Human-readable target as typed by the user, stored in the report.
    pub target_label: String,
    pub ports: Vec<u16>,
    pub ports_label: String,
    /// UDP ports to probe after the TCP scan; empty disables UDP.
    pub udp_ports: Vec<u16>,
    /// Half-open scan over raw sockets (Linux, root). Also yields an OS guess per host.
    pub syn: bool,
    pub config: ScanConfig,
    pub detect_services: bool,
}

/// Progress notifications, serialisable so the API can stream them as-is.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    Started { probes: usize },
    Progress { done: usize, total: usize },
    PortOpen { ip: String, port: u16, protocol: String },
    PortDetails { ip: String, details: PortReport },
}

/// Runs the full pipeline: connect scan → banner grab → fingerprint → CVE lookup.
/// CVE lookups are skipped when `cve` is `None` or a service has no usable CPE.
pub async fn run(req: ScanRequest, cve: Option<Arc<CveClient>>, mut on_event: impl FnMut(Event)) -> Report {
    let started_at = OffsetDateTime::now_utc();
    let clock = Instant::now();

    let tcp_total = req.targets.len() * req.ports.len();
    let total = tcp_total + req.targets.len() * req.udp_ports.len();
    on_event(Event::Started { probes: total });

    let step = (total / 200).max(1);
    let mut done = 0usize;
    let mut os_by_host: BTreeMap<IpAddr, OsGuess> = BTreeMap::new();

    let syn_open = if req.syn && !req.ports.is_empty() {
        let wait = req.config.connect_timeout.max(Duration::from_millis(500));
        let outcome = syn::scan_syn(&req.targets, &req.ports, wait, |event| match event {
            SynEvent::Sent(n) => on_event(Event::Progress { done: *n, total }),
            SynEvent::Hit(hit) => on_event(Event::PortOpen {
                ip: hit.addr.ip().to_string(),
                port: hit.addr.port(),
                protocol: "tcp".into(),
            }),
        })
        .await;
        match outcome {
            Ok(hits) => {
                for hit in &hits {
                    os_by_host.entry(hit.addr.ip()).or_insert_with(|| osdetect::guess(hit.ttl, hit.window, &hit.options));
                }
                done = tcp_total;
                Some(hits.into_iter().map(|h| h.addr).collect::<Vec<_>>())
            }
            Err(e) => {
                tracing::error!(error = %e, "SYN scan failed, falling back to a connect scan");
                None
            }
        }
    } else {
        None
    };

    let open = match syn_open {
        Some(open) => open,
        None => {
            scanner::scan_tcp(&req.targets, &req.ports, &req.config, |probe| {
                done += 1;
                if probe.open {
                    on_event(Event::PortOpen {
                        ip: probe.addr.ip().to_string(),
                        port: probe.addr.port(),
                        protocol: "tcp".into(),
                    });
                }
                if done.is_multiple_of(step) || done == total {
                    on_event(Event::Progress { done, total });
                }
            })
            .await
        }
    };

    let mut hosts: BTreeMap<IpAddr, Vec<PortReport>> = BTreeMap::new();

    if !req.udp_ports.is_empty() {
        let hits = udp::scan_udp(&req.targets, &req.udp_ports, req.config.udp_concurrency, req.config.udp_timeout, |probe| {
            done += 1;
            if done.is_multiple_of(step) || done == total {
                on_event(Event::Progress { done, total });
            }
            let _ = probe;
        })
        .await;
        for hit in hits {
            let (state, banner) = match &hit.state {
                UdpState::Open(reply) => (STATE_OPEN, Some(banner::sanitize(reply)).filter(|b| !b.is_empty())),
                _ => (STATE_OPEN_FILTERED, None),
            };
            let report = PortReport {
                port: hit.addr.port(),
                protocol: "udp".into(),
                state: state.into(),
                banner,
                service: fingerprint::well_known_udp_name(hit.addr.port())
                    .map(|n| fingerprint::Service { name: n.into(), product: None, version: None, cpe: None }),
                vulnerabilities: Vec::new(),
                lookup_error: None,
            };
            let ip = hit.addr.ip().to_string();
            if state == STATE_OPEN {
                on_event(Event::PortOpen { ip: ip.clone(), port: report.port, protocol: "udp".into() });
            }
            on_event(Event::PortDetails { ip, details: report.clone() });
            hosts.entry(hit.addr.ip()).or_default().push(report);
        }
    }

    let cfg = req.config.clone();
    let detect = req.detect_services;
    let mut details = stream::iter(open)
        .map(move |addr| {
            let cve = cve.clone();
            let cfg = cfg.clone();
            async move { (addr, inspect(addr, &cfg, detect, cve.as_deref()).await) }
        })
        .buffer_unordered(ENRICH_CONCURRENCY);

    while let Some((addr, port_report)) = details.next().await {
        on_event(Event::PortDetails { ip: addr.ip().to_string(), details: port_report.clone() });
        hosts.entry(addr.ip()).or_default().push(port_report);
    }
    drop(details);

    let hosts = hosts.into_iter().map(|(ip, ports)| HostReport { ip: ip.to_string(), os: os_by_host.remove(&ip), ports }).collect();
    Report::new(req.target_label, req.ports_label, started_at, clock.elapsed().as_millis() as u64, hosts)
}

async fn inspect(addr: SocketAddr, cfg: &ScanConfig, detect: bool, cve: Option<&CveClient>) -> PortReport {
    let raw = if detect { banner::grab(addr, cfg.connect_timeout).await } else { None };
    let service = fingerprint::identify(addr.port(), raw.as_deref());

    let mut vulnerabilities = Vec::new();
    let mut lookup_error = None;
    if let (Some(client), Some(cpe)) = (cve, service.as_ref().and_then(|s| s.cpe.as_deref())) {
        match client.lookup(cpe).await {
            Ok(v) => vulnerabilities = v,
            Err(e) => {
                tracing::warn!(%addr, cpe, error = %e, "CVE lookup failed");
                lookup_error = Some(e.to_string());
            }
        }
    }

    PortReport {
        port: addr.port(),
        protocol: "tcp".into(),
        state: crate::report::STATE_OPEN.into(),
        banner: raw.as_deref().map(banner::sanitize).filter(|b| !b.is_empty()),
        service,
        vulnerabilities,
        lookup_error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn end_to_end_against_a_fake_ssh_server() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let _ = s.write_all(b"SSH-2.0-OpenSSH_7.4\r\n").await;
            }
        });

        let mut events = Vec::new();
        let report = run(
            ScanRequest {
                targets: vec!["127.0.0.1".parse().unwrap()],
                target_label: "127.0.0.1".into(),
                ports: vec![port],
                ports_label: port.to_string(),
                udp_ports: vec![],
                syn: false,
                config: ScanConfig::default(),
                detect_services: true,
            },
            None,
            |e| events.push(e),
        )
        .await;

        assert_eq!(report.summary.open_ports, 1);
        let p = &report.hosts[0].ports[0];
        assert_eq!(p.service.as_ref().unwrap().version.as_deref(), Some("7.4"));
        assert!(p.banner.as_deref().unwrap().starts_with("SSH-2.0-OpenSSH_7.4"));
        assert!(events.iter().any(|e| matches!(e, Event::PortOpen { .. })));
        assert!(events.iter().any(|e| matches!(e, Event::PortDetails { .. })));
    }
}
