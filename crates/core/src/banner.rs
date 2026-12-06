use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const MAX_BANNER: usize = 2048;
/// How long a server gets to speak first (SSH, FTP, SMTP, MySQL do).
const PASSIVE_WINDOW: Duration = Duration::from_millis(700);
/// Idle gap after which we consider the response complete.
const IDLE_GAP: Duration = Duration::from_millis(250);
const HTTP_WINDOW: Duration = Duration::from_millis(1500);

/// Grabs a service banner. Waits for the server to speak first; when it stays
/// silent, sends an HTTP `HEAD` request (many ports speak HTTP and nothing else).
pub async fn grab(addr: SocketAddr, connect_timeout: Duration) -> Option<Vec<u8>> {
    let mut stream = timeout(connect_timeout, TcpStream::connect(addr)).await.ok()?.ok()?;

    let mut buf = read_burst(&mut stream, PASSIVE_WINDOW).await;
    if buf.is_empty() {
        let probe = format!(
            "HEAD / HTTP/1.0\r\nHost: {}\r\nUser-Agent: scanly\r\nConnection: close\r\n\r\n",
            addr.ip()
        );
        if stream.write_all(probe.as_bytes()).await.is_err() {
            return None;
        }
        buf = read_burst(&mut stream, HTTP_WINDOW).await;
    }
    (!buf.is_empty()).then_some(buf)
}

/// Reads until EOF, the buffer cap, or silence. `first` bounds the wait for the
/// first byte; afterwards only [`IDLE_GAP`] is tolerated between chunks.
async fn read_burst(stream: &mut TcpStream, first: Duration) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 1024];
    let mut wait = first;
    while out.len() < MAX_BANNER {
        match timeout(wait, stream.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => {
                out.extend_from_slice(&chunk[..n]);
                wait = IDLE_GAP;
            }
            _ => break,
        }
    }
    out.truncate(MAX_BANNER);
    out
}

/// Printable, single-purpose rendering of a raw banner for reports.
pub fn sanitize(raw: &[u8]) -> String {
    const LIMIT: usize = 256;
    let text: String = String::from_utf8_lossy(raw)
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .filter(|c| !c.is_control() && *c != '\u{fffd}')
        .collect();
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    text.chars().take(LIMIT).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn serve_once(reply_first: Option<&'static [u8]>, reply_to_request: &'static [u8]) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            if let Some(b) = reply_first {
                s.write_all(b).await.unwrap();
            } else {
                let mut tmp = [0u8; 256];
                let _ = s.read(&mut tmp).await;
                s.write_all(reply_to_request).await.unwrap();
            }
            let _ = s.shutdown().await;
        });
        addr
    }

    #[tokio::test]
    async fn reads_server_first_banner() {
        let addr = serve_once(Some(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu\r\n"), b"").await;
        let got = grab(addr, Duration::from_secs(1)).await.unwrap();
        assert!(got.starts_with(b"SSH-2.0-OpenSSH_8.9"));
    }

    #[tokio::test]
    async fn falls_back_to_http_head() {
        let addr = serve_once(None, b"HTTP/1.0 200 OK\r\nServer: nginx/1.18.0\r\n\r\n").await;
        let got = grab(addr, Duration::from_secs(1)).await.unwrap();
        assert!(String::from_utf8_lossy(&got).contains("nginx/1.18.0"));
    }

    #[test]
    fn sanitize_flattens_and_strips() {
        assert_eq!(sanitize(b"220 hi\r\n\x00\x01there\xff"), "220 hi there");
    }
}
