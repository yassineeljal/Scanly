use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use futures::stream::{self, StreamExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;

pub const DEFAULT_UDP_PORTS: &str = "53,67,69,123,137,161,500,514,1900,5353,11211";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpState {
    /// The service replied.
    Open(Vec<u8>),
    /// ICMP port unreachable came back.
    Closed,
    /// Silence: the port is open, or a firewall dropped the probe.
    OpenFiltered,
}

#[derive(Debug, Clone, Copy)]
pub struct UdpProbe {
    pub addr: SocketAddr,
    pub open: bool,
}

#[derive(Debug, Clone)]
pub struct UdpHit {
    pub addr: SocketAddr,
    pub state: UdpState,
}

/// DNS query for `version.bind` CHAOS TXT: resolvers answer (even with REFUSED).
const DNS: &[u8] = b"\x13\x37\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03";
/// SNMPv1 GetRequest for sysDescr.0, community `public`.
const SNMP: &[u8] = b"\x30\x29\x02\x01\x00\x04\x06public\xa0\x1c\x02\x04\x00\x00\x00\x01\x02\x01\x00\x02\x01\x00\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00";
const SSDP: &[u8] = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
const MEMCACHED: &[u8] = b"\x00\x00\x00\x00\x00\x01\x00\x00stats\r\n";

/// Service specific payloads: most UDP services ignore anything that is not a valid request.
fn payload(port: u16) -> Vec<u8> {
    match port {
        53 => DNS.to_vec(),
        123 => {
            // NTP client request: LI=0, VN=3, mode=3.
            let mut p = vec![0u8; 48];
            p[0] = 0x1b;
            p
        }
        161 => SNMP.to_vec(),
        1900 => SSDP.to_vec(),
        11211 => MEMCACHED.to_vec(),
        _ => vec![0],
    }
}

/// Probes one UDP port. A connected socket surfaces the ICMP unreachable as `ECONNREFUSED`.
/// One retry: UDP packets get lost, and silence is otherwise indistinguishable from "open".
pub async fn probe(addr: SocketAddr, wait: Duration) -> UdpState {
    let bind: SocketAddr = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse().expect("valid bind address");
    let Ok(sock) = UdpSocket::bind(bind).await else { return UdpState::OpenFiltered };
    if sock.connect(addr).await.is_err() {
        return UdpState::OpenFiltered;
    }
    let data = payload(addr.port());
    let mut buf = [0u8; 2048];
    for _ in 0..2 {
        if sock.send(&data).await.is_err() {
            return UdpState::Closed;
        }
        match timeout(wait, sock.recv(&mut buf)).await {
            Ok(Ok(n)) => return UdpState::Open(buf[..n].to_vec()),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => return UdpState::Closed,
            _ => {}
        }
    }
    UdpState::OpenFiltered
}

/// Returns every port that answered or stayed silent (closed ports are dropped), sorted.
/// Keep `concurrency` modest: hosts rate-limit ICMP unreachable (Linux ~1/s per target by default
/// outside loopback, macOS 250/s) and a flood makes closed ports look `open|filtered`.
pub async fn scan_udp(
    targets: &[IpAddr],
    ports: &[u16],
    concurrency: usize,
    wait: Duration,
    mut on_probe: impl FnMut(UdpProbe),
) -> Vec<UdpHit> {
    let per_host = ports.len();
    let pairs = (0..targets.len() * per_host).map(move |i| SocketAddr::new(targets[i / per_host], ports[i % per_host]));
    let mut results = stream::iter(pairs)
        .map(|addr| async move { (addr, probe(addr, wait).await) })
        .buffer_unordered(concurrency.max(1));

    let mut hits = Vec::new();
    while let Some((addr, state)) = results.next().await {
        on_probe(UdpProbe { addr, open: !matches!(state, UdpState::Closed) });
        if state != UdpState::Closed {
            hits.push(UdpHit { addr, state });
        }
    }
    hits.sort_by_key(|h| h.addr);
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    const WAIT: Duration = Duration::from_millis(300);

    async fn echo_server() -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, from) = s.recv_from(&mut buf).await.unwrap();
                let _ = s.send_to(&buf[..n], from).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn replying_server_is_open() {
        let addr = echo_server().await;
        assert!(matches!(probe(addr, WAIT).await, UdpState::Open(r) if !r.is_empty()));
    }

    #[tokio::test]
    async fn unbound_port_is_closed_via_icmp() {
        let free = {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            s.local_addr().unwrap()
        };
        assert_eq!(probe(free, WAIT).await, UdpState::Closed);
    }

    #[tokio::test]
    async fn silent_server_is_open_filtered() {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        assert_eq!(probe(addr, WAIT).await, UdpState::OpenFiltered);
        drop(s);
    }

    #[tokio::test]
    async fn scan_drops_closed_ports_and_reports_the_rest() {
        let open = echo_server().await;
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let closed = {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            s.local_addr().unwrap().port()
        };
        let mut seen = 0;
        let hits = scan_udp(
            &["127.0.0.1".parse().unwrap()],
            &[open.port(), silent_addr.port(), closed],
            8,
            WAIT,
            |_| seen += 1,
        )
        .await;
        assert_eq!(seen, 3);
        assert_eq!(hits.len(), 2);
        let state = |port| hits.iter().find(|h| h.addr.port() == port).map(|h| h.state.clone());
        assert!(matches!(state(open.port()), Some(UdpState::Open(_))));
        assert_eq!(state(silent_addr.port()), Some(UdpState::OpenFiltered));
    }

    #[test]
    fn well_formed_payloads() {
        assert_eq!(payload(123).len(), 48);
        // SNMP: outer SEQUENCE length covers the remaining bytes.
        assert_eq!(SNMP[1] as usize, SNMP.len() - 2);
        assert_eq!(payload(53)[0..2], [0x13, 0x37]);
    }
}
