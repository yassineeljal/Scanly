//! Half-open ("SYN") scan over raw sockets. Linux only: other kernels do not hand incoming TCP
//! segments to raw sockets. It needs root or `CAP_NET_RAW`.
//!
//! Probes go out on a `Layer4` raw socket (the kernel adds the IP header); replies are read on a
//! `Layer3` socket so the IP header, hence the TTL used for OS guessing, is visible. The kernel
//! answers every SYN-ACK with a RST because it has no matching socket, which is what keeps the
//! scan half-open and never completes a handshake.

// Packet helpers are only used by the Linux raw-socket path (and tests) on other platforms.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::error::{Error, Result};

#[derive(Debug, Clone)]
pub struct SynHit {
    pub addr: SocketAddr,
    pub ttl: u8,
    pub window: u16,
    /// TCP option kinds of the SYN-ACK, in wire order.
    pub options: Vec<u8>,
}

pub enum SynEvent {
    /// Probes sent so far in the first pass.
    Sent(usize),
    Hit(SynHit),
}

// ---- Packet building and parsing: portable and unit tested. ----

pub(crate) const SYN: u8 = 0x02;
pub(crate) const ACK: u8 = 0x10;

/// Stateless validation: the SYN-ACK must acknowledge `cookie + 1`, so unrelated traffic that
/// happens to share a port number is ignored.
pub(crate) fn cookie(key: u64, ip: Ipv4Addr, port: u16) -> u32 {
    let mut x = key ^ (u64::from(u32::from(ip)) << 16) ^ u64::from(port);
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x as u32
}

fn sum16(data: &[u8], mut acc: u32) -> u32 {
    let (pairs, rest) = data.as_chunks::<2>();
    for c in pairs {
        acc += u32::from(u16::from_be_bytes(*c));
    }
    if let [last] = rest {
        acc += u32::from(*last) << 8;
    }
    acc
}

/// TCP checksum over the IPv4 pseudo-header plus the segment.
pub(crate) fn checksum(src: Ipv4Addr, dst: Ipv4Addr, segment: &[u8]) -> u16 {
    let mut acc = sum16(&src.octets(), 0);
    acc = sum16(&dst.octets(), acc);
    acc += 6; // protocol: TCP
    acc += segment.len() as u32;
    acc = sum16(segment, acc);
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// 40-byte SYN segment. A server only echoes the options the client offered, so the SYN offers
/// the full modern set (MSS, SACK, timestamps, window scale) to make each stack show its own layout.
pub(crate) fn build_syn(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, seq: u32) -> [u8; 40] {
    let mut s = [0u8; 40];
    s[0..2].copy_from_slice(&sport.to_be_bytes());
    s[2..4].copy_from_slice(&dport.to_be_bytes());
    s[4..8].copy_from_slice(&seq.to_be_bytes());
    s[12] = 10 << 4; // data offset: 10 words
    s[13] = SYN;
    s[14..16].copy_from_slice(&64240u16.to_be_bytes());
    let options: [u8; 20] = [
        2, 4, 0x05, 0xb4, // MSS 1460
        4, 2, // SACK permitted
        8, 10, 0, 0, 0, 1, 0, 0, 0, 0, // timestamps
        1, // NOP
        3, 3, 7, // window scale 7
    ];
    s[20..40].copy_from_slice(&options);
    let sum = checksum(src, dst, &s);
    s[16..18].copy_from_slice(&sum.to_be_bytes());
    s
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Reply {
    pub src: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub ttl: u8,
    pub options: Vec<u8>,
}

/// Parses a full IPv4 packet carrying TCP.
pub(crate) fn parse_reply(ip: &[u8]) -> Option<Reply> {
    if ip.len() < 20 || ip[0] >> 4 != 4 || ip[9] != 6 {
        return None;
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    let tcp = ip.get(ihl..)?;
    if tcp.len() < 20 {
        return None;
    }
    let off = usize::from(tcp[12] >> 4) * 4;
    let opts = tcp.get(20..off.max(20).min(tcp.len()))?;
    Some(Reply {
        src: Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]),
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
        window: u16::from_be_bytes([tcp[14], tcp[15]]),
        ttl: ip[8],
        options: option_kinds(opts),
    })
}

/// Option kinds in wire order; stops at EOL (kept as the last entry) or a malformed length.
fn option_kinds(mut opts: &[u8]) -> Vec<u8> {
    let mut kinds = Vec::new();
    while let Some(&k) = opts.first() {
        kinds.push(k);
        match k {
            0 => break,
            1 => opts = &opts[1..],
            _ => match opts.get(1) {
                Some(&len) if len >= 2 && usize::from(len) <= opts.len() => opts = &opts[usize::from(len)..],
                _ => break,
            },
        }
    }
    kinds
}

// ---- Raw socket I/O. ----

/// Fails early, with a message the user can act on, when a SYN scan cannot run.
pub fn check(targets: &[IpAddr]) -> Result<()> {
    if targets.iter().any(IpAddr::is_ipv6) {
        return Err(Error::SynUnavailable("SYN scan supports IPv4 targets only".into()));
    }
    imp::check()
}

/// Runs the scan on a blocking thread and streams events to the callbacks as they happen.
pub async fn scan_syn(
    targets: &[IpAddr],
    ports: &[u16],
    wait: Duration,
    mut on_event: impl FnMut(&SynEvent),
) -> Result<Vec<SynHit>> {
    check(targets)?;
    let v4: Vec<Ipv4Addr> = targets.iter().filter_map(|t| if let IpAddr::V4(a) = t { Some(*a) } else { None }).collect();
    let ports = ports.to_vec();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let worker = tokio::task::spawn_blocking(move || imp::run(v4, ports, wait, tx));

    let mut hits = Vec::new();
    while let Some(event) = rx.recv().await {
        on_event(&event);
        if let SynEvent::Hit(h) = event {
            hits.push(h);
        }
    }
    worker.await.map_err(|e| Error::SynUnavailable(e.to_string()))??;
    hits.sort_by_key(|h| h.addr);
    Ok(hits)
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub fn check() -> Result<()> {
        Err(Error::SynUnavailable(
            "raw TCP replies are only readable on Linux; run Scanly in a Linux container or VM (see README)".into(),
        ))
    }

    pub fn run(_: Vec<Ipv4Addr>, _: Vec<u16>, _: Duration, _: mpsc::UnboundedSender<SynEvent>) -> Result<()> {
        check()
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::collections::{HashMap, HashSet};
    use std::net::UdpSocket;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    use pnet::packet::Packet;
    use pnet::packet::ip::IpNextHeaderProtocols;
    use pnet::packet::tcp::TcpPacket;
    use pnet::transport::{TransportChannelType, TransportProtocol, ipv4_packet_iter, transport_channel};

    use super::*;

    const BUF: usize = 65_536;

    fn privilege_error(e: std::io::Error) -> Error {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            Error::SynUnavailable("raw sockets need root or CAP_NET_RAW (try `sudo`)".into())
        } else {
            Error::Io(e)
        }
    }

    pub fn check() -> Result<()> {
        transport_channel(BUF, TransportChannelType::Layer4(TransportProtocol::Ipv4(IpNextHeaderProtocols::Tcp)))
            .map(drop)
            .map_err(privilege_error)
    }

    /// Source address the kernel would pick for `dst`: connecting a UDP socket sends nothing.
    fn local_ip(dst: Ipv4Addr) -> Option<Ipv4Addr> {
        let s = UdpSocket::bind("0.0.0.0:0").ok()?;
        s.connect((dst, 9)).ok()?;
        match s.local_addr().ok()?.ip() {
            IpAddr::V4(a) => Some(a),
            IpAddr::V6(_) => None,
        }
    }

    pub fn run(targets: Vec<Ipv4Addr>, ports: Vec<u16>, wait: Duration, events: mpsc::UnboundedSender<SynEvent>) -> Result<()> {
        let (mut tx, _) =
            transport_channel(BUF, TransportChannelType::Layer4(TransportProtocol::Ipv4(IpNextHeaderProtocols::Tcp)))
                .map_err(privilege_error)?;
        let (_, mut rx) = transport_channel(BUF, TransportChannelType::Layer3(IpNextHeaderProtocols::Tcp)).map_err(privilege_error)?;

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
        let key = nanos ^ (u64::from(std::process::id()) << 32);
        let sport: u16 = 40_000 + (key % 20_000) as u16;

        let target_set: HashSet<Ipv4Addr> = targets.iter().copied().collect();
        let port_set: HashSet<u16> = ports.iter().copied().collect();
        let answered: Arc<Mutex<HashSet<(Ipv4Addr, u16)>>> = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));

        let receiver = {
            let (answered, stop, events) = (answered.clone(), stop.clone(), events.clone());
            thread::spawn(move || {
                let mut iter = ipv4_packet_iter(&mut rx);
                while !stop.load(Ordering::Relaxed) {
                    let Ok(next) = iter.next_with_timeout(Duration::from_millis(100)) else { break };
                    let Some((packet, _)) = next else { continue };
                    let Some(r) = parse_reply(packet.packet()) else { continue };
                    if r.dst_port != sport || !target_set.contains(&r.src) || !port_set.contains(&r.src_port) {
                        continue;
                    }
                    if r.ack != cookie(key, r.src, r.src_port).wrapping_add(1) {
                        continue;
                    }
                    let first = answered.lock().expect("answered lock").insert((r.src, r.src_port));
                    if first && r.flags & (SYN | ACK) == (SYN | ACK) {
                        let hit = SynHit { addr: SocketAddr::new(IpAddr::V4(r.src), r.src_port), ttl: r.ttl, window: r.window, options: r.options };
                        let _ = events.send(SynEvent::Hit(hit));
                    }
                    // RST: closed. Recorded in `answered` so it is not retried.
                }
            })
        };

        let mut sources: HashMap<Ipv4Addr, Ipv4Addr> = HashMap::new();
        let mut send_pass = |only_unanswered: bool, tx: &mut pnet::transport::TransportSender| {
            let mut sent = 0usize;
            for &dst in &targets {
                let src = *sources.entry(dst).or_insert_with(|| local_ip(dst).unwrap_or(Ipv4Addr::UNSPECIFIED));
                if src.is_unspecified() {
                    continue;
                }
                for &port in &ports {
                    if only_unanswered && answered.lock().expect("answered lock").contains(&(dst, port)) {
                        continue;
                    }
                    let seg = build_syn(src, dst, sport, port, cookie(key, dst, port));
                    if let Some(pkt) = TcpPacket::new(&seg) {
                        let _ = tx.send_to(pkt, IpAddr::V4(dst));
                    }
                    sent += 1;
                    if sent.is_multiple_of(64) {
                        // Pace to roughly 60k packets/s; NICs and small routers drop bursts.
                        thread::sleep(Duration::from_millis(1));
                    }
                    if !only_unanswered && sent.is_multiple_of(256) {
                        let _ = events.send(SynEvent::Sent(sent));
                    }
                }
            }
            if !only_unanswered {
                let _ = events.send(SynEvent::Sent(sent));
            }
        };

        send_pass(false, &mut tx);
        thread::sleep(wait);
        send_pass(true, &mut tx);
        thread::sleep(wait);

        stop.store(true, Ordering::Relaxed);
        let _ = receiver.join();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const DST: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);

    #[test]
    fn syn_has_valid_checksum_and_layout() {
        let seg = build_syn(SRC, DST, 40001, 22, 0xdead_beef);
        assert_eq!(u16::from_be_bytes([seg[0], seg[1]]), 40001);
        assert_eq!(u16::from_be_bytes([seg[2], seg[3]]), 22);
        assert_eq!(seg[13], SYN);
        assert_eq!(seg[12] >> 4, 10);
        assert_eq!(option_kinds(&seg[20..]), vec![2, 4, 8, 1, 3]);
        // A segment with a correct checksum sums (with the pseudo-header) to zero.
        assert_eq!(checksum(SRC, DST, &seg), 0);
    }

    #[test]
    fn checksum_matches_a_known_vector() {
        // RFC 1071 style sanity check: pseudo-header + empty-ish segment of zeros.
        let seg = [0u8; 20];
        let c = checksum(Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::new(0, 0, 0, 0), &seg);
        assert_eq!(c, !(6u16 + 20));
    }

    fn syn_ack_packet(ttl: u8, ack: u32) -> Vec<u8> {
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[8] = ttl;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&DST.octets());
        ip[16..20].copy_from_slice(&SRC.octets());
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&22u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&40001u16.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[13] = SYN | ACK;
        tcp[14..16].copy_from_slice(&65160u16.to_be_bytes());
        // MSS, SACK_PERMITTED, TIMESTAMPS, NOP, WSCALE: the Linux layout.
        tcp.extend_from_slice(&[2, 4, 5, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7]);
        tcp[12] = ((tcp.len() / 4) as u8) << 4;
        ip.extend_from_slice(&tcp);
        ip
    }

    #[test]
    fn parses_a_linux_syn_ack() {
        let r = parse_reply(&syn_ack_packet(63, 0x1234_5679)).unwrap();
        assert_eq!((r.src, r.src_port, r.dst_port, r.ttl, r.window), (DST, 22, 40001, 63, 65160));
        assert_eq!(r.flags & (SYN | ACK), SYN | ACK);
        assert_eq!(r.ack, 0x1234_5679);
        assert_eq!(r.options, vec![2, 4, 8, 1, 3]);
        let guess = crate::osdetect::guess(r.ttl, r.window, &r.options);
        assert_eq!(guess.family, "Linux");
    }

    #[test]
    fn rejects_malformed_packets() {
        assert!(parse_reply(&[]).is_none());
        assert!(parse_reply(&[0x45; 10]).is_none());
        let mut udp = syn_ack_packet(64, 1);
        udp[9] = 17;
        assert!(parse_reply(&udp).is_none());
        // Truncated options must not panic.
        let mut p = syn_ack_packet(64, 1);
        p.truncate(p.len() - 3);
        let _ = parse_reply(&p);
    }

    #[test]
    fn option_walker_handles_eol_and_bad_lengths() {
        assert_eq!(option_kinds(&[2, 4, 5, 0xb4, 1, 0, 9, 9]), vec![2, 1, 0]);
        assert_eq!(option_kinds(&[2, 0]), vec![2]);
        assert_eq!(option_kinds(&[8, 200]), vec![8]);
    }

    #[test]
    fn cookie_depends_on_every_input() {
        let a = cookie(1, DST, 22);
        assert_ne!(a, cookie(2, DST, 22));
        assert_ne!(a, cookie(1, SRC, 22));
        assert_ne!(a, cookie(1, DST, 23));
    }

    #[test]
    fn ipv6_targets_are_refused() {
        assert!(matches!(check(&["::1".parse().unwrap()]), Err(Error::SynUnavailable(_))));
    }
}
