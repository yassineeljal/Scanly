use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use futures::stream::{self, StreamExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Debug, Clone)]
pub struct ScanConfig {
    /// Maximum simultaneous connection attempts.
    pub concurrency: usize,
    pub connect_timeout: Duration,
    /// UDP is probed far more gently: hosts rate-limit the ICMP replies that signal closed ports.
    pub udp_concurrency: usize,
    pub udp_timeout: Duration,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            concurrency: 500,
            connect_timeout: Duration::from_millis(800),
            udp_concurrency: 64,
            udp_timeout: Duration::from_millis(1200),
        }
    }
}

impl ScanConfig {
    /// Lowers `concurrency` so it fits under the process file-descriptor limit,
    /// raising the soft limit first when the OS allows it (macOS defaults to 256).
    pub fn fit_to_fd_limit(mut self) -> Self {
        const RESERVED: u64 = 64;
        let wanted = self.concurrency as u64 + RESERVED;
        let limit = rlimit::increase_nofile_limit(wanted).unwrap_or(256);
        let usable = limit.saturating_sub(RESERVED).max(1) as usize;
        if usable < self.concurrency {
            tracing::warn!(requested = self.concurrency, usable, "lowering concurrency to fit ulimit -n");
            self.concurrency = usable;
        }
        self.concurrency = self.concurrency.max(1);
        self
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Probe {
    pub addr: SocketAddr,
    pub open: bool,
}

/// TCP connect scan. `on_probe` is called as every probe completes, so callers
/// can drive progress bars and live streams. Returns open sockets, sorted.
///
/// Probes are pulled lazily (`buffer_unordered`): a /24 × 1024 ports sweep never
/// materialises its ~262k futures at once.
pub async fn scan_tcp(
    targets: &[IpAddr],
    ports: &[u16],
    cfg: &ScanConfig,
    mut on_probe: impl FnMut(Probe),
) -> Vec<SocketAddr> {
    let connect_timeout = cfg.connect_timeout;
    let per_host = ports.len();
    let pairs = (0..targets.len() * per_host).map(move |i| SocketAddr::new(targets[i / per_host], ports[i % per_host]));

    let mut open = Vec::new();
    let mut results = stream::iter(pairs)
        .map(|addr| async move { Probe { addr, open: is_open(addr, connect_timeout).await } })
        .buffer_unordered(cfg.concurrency.max(1));

    while let Some(probe) = results.next().await {
        if probe.open {
            open.push(probe.addr);
        }
        on_probe(probe);
    }
    open.sort();
    open
}

pub async fn is_open(addr: SocketAddr, connect_timeout: Duration) -> bool {
    matches!(timeout(connect_timeout, TcpStream::connect(addr)).await, Ok(Ok(_)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn finds_open_listener_and_skips_closed() {
        let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (pa, pb) = (a.local_addr().unwrap().port(), b.local_addr().unwrap().port());
        // Reserve a port that is certainly closed.
        let closed = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };

        let mut seen = 0;
        let open = scan_tcp(
            &["127.0.0.1".parse().unwrap()],
            &[pa, pb, closed],
            &ScanConfig { concurrency: 8, ..Default::default() },
            |_| seen += 1,
        )
        .await;

        assert_eq!(seen, 3);
        let mut expect = vec![pa, pb];
        expect.sort();
        assert_eq!(open.iter().map(|s| s.port()).collect::<Vec<_>>(), expect);
    }

    #[test]
    fn concurrency_never_exceeds_fd_budget() {
        let cfg = ScanConfig { concurrency: 10_000_000, ..Default::default() }.fit_to_fd_limit();
        assert!(cfg.concurrency < 10_000_000);
        assert!(cfg.concurrency >= 1);
    }
}
