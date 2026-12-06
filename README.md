# Scanly

> **⚠️ Legal notice.** Scanning systems you do not own or have no written permission to test can be illegal
> (in Canada and elsewhere) and can get you banned from a school, employer or hosting network.
> Only scan your own machines, the Docker lab in this repository, or targets that explicitly allow it
> (for example `scanme.nmap.org`). Never scan a school or work network without written approval.
> The public API never accepts an IP address: see [Safety](#safety).

Scanly is a concurrent TCP port scanner written in Rust. It finds open ports, identifies the service and
version behind each one from its banner, and matches that version against the NIST NVD vulnerability
database to produce a risk report.

It ships as three front ends over a single engine:

| Crate | Role |
| --- | --- |
| `scanly-core` | The engine: target parsing, async scanner, banner grabbing, fingerprinting, NVD client + SQLite cache, report schema |
| `scanly-cli` | The `scanly` command, with progress bar and tables |
| `scanly-api` | An axum server: start scans, list/read reports, stream results live over SSE |
| `web/` | React + Vite + TypeScript site (FR/EN): landing page, live demo, dashboard, report viewer |

## Quick start

```sh
# 1. Start the lab: deliberately outdated services, bound to 127.0.0.1 only
docker compose -f docker/docker-compose.yml up -d

# 2. Scan it
cargo run --release -p scanly-cli -- scan 127.0.0.1 -p 2121,2222,8081,8082
```

```
PORT      SERVICE  PRODUCT       VERSION  CVEs  TOP RISK
2121/tcp  ftp      ProFTPD       1.3.5a   13    critical
2222/tcp  ssh      OpenSSH       8.4      35    critical
8081/tcp  http     nginx         1.18.0   6     high
8082/tcp  http     Apache httpd  2.4.49   88    critical
```

### CLI

```
scanly scan <TARGET> [OPTIONS]

  <TARGET>                IP, host name, CIDR (192.168.1.0/24) or a comma separated mix
  -p, --ports <PORTS>     22,80,443 | 1-1024 | mixed            [default: 1-1024]
  -c, --concurrency <N>   Simultaneous connections              [default: 500]
  -t, --timeout <MS>      Connect timeout                       [default: 800]
  -s, --syn               Half-open SYN scan + OS guess (Linux, root)
  -u, --udp [PORTS]       Also scan UDP (default: common UDP services)
      --no-tcp            Skip TCP (use with --udp)
      --pdf <FILE>        Also write a printable PDF report
      --no-services       Open ports only, no banner grabbing
      --no-cve            Skip the NVD lookup
  -o, --output <FILE>     Write the JSON report to a file
      --json              Print the JSON report on stdout
  -d, --details           List every CVE, not only counts
      --cache <FILE>      SQLite file caching NVD answers       [env: SCANLY_CACHE]
      --nvd-api-key <KEY> Raises the NVD rate limit 10x         [env: NVD_API_KEY]
```

Without an NVD API key the public limit is 5 requests per 30 s, so a first scan of several versions takes a
few seconds per service. Answers are cached for 7 days in SQLite. Request a free key at
<https://nvd.nist.gov/developers/request-an-api-key>.

### Bonus features

**UDP scan** — `scanly scan 127.0.0.1 --udp 53,123,161 --no-tcp`. Sends a service specific probe (DNS, NTP, SNMP, SSDP,
memcached) and classifies each port: `open` (a reply came back), closed (ICMP port unreachable, dropped from the report) or
`open|filtered` (silence). Silence is ambiguous by nature, so those ports are reported separately and never counted as open.
UDP is probed gently (64 at a time, one retry) because hosts rate-limit ICMP unreachable replies.

**SYN scan and OS guess** — `sudo scanly scan <ip> --syn`. Sends raw SYN packets and reads the replies without ever
completing a handshake. From each host's first SYN-ACK it guesses the OS from the IP TTL, the TCP window and the *order* of
TCP options, and reports the evidence with a confidence level (`high` only when option order and TTL agree).
Requirements and limits:

* Linux only, root or `CAP_NET_RAW`, IPv4 only. macOS does not deliver TCP segments to raw sockets, so on a Mac run it in a Linux container:
  ```sh
  docker run --rm -v "$PWD":/src -w /src -v scanly-target:/target -e CARGO_TARGET_DIR=/target rust:1 cargo build -p scanly-cli
  docker run --rm --network scanly-lab_default -v scanly-target:/target rust:1 /target/debug/scanly scan <lab-container-ip> --syn -p 1-1024
  ```
* Scan container IPs directly. Through Docker Desktop's published ports (`127.0.0.1:8081`) the SYN-ACK comes from the host proxy, so the OS guess would describe the proxy, not the service.
* The OS guess is a heuristic: NAT, proxies and tuned stacks distort it. A connect scan cannot do it at all, since it sees neither TTL nor TCP options.

**Compare scans** — `scanly diff old.json new.json` lists newly opened and closed ports, service/version changes and new or
resolved CVEs. It exits with status `2` when a port opened or a new high/critical CVE appeared, so it works from cron or CI:

```sh
scanly scan 192.168.1.10 -o monday.json   # ... a week later ...
scanly scan 192.168.1.10 -o monday2.json && scanly diff monday.json monday2.json || echo "ALERT"
```

**PDF export** — `scanly scan … --pdf report.pdf`, `scanly pdf report.json report.pdf`, or the *Download PDF* button on the site.
The renderer is a small hand-written PDF writer (standard Courier font, no dependencies).

### API and web site

```sh
cargo run --release -p scanly-api          # http://127.0.0.1:8787
cd web && npm install && npm run dev       # http://localhost:5173, proxies /api to the API
```

| Method | Path | |
| --- | --- | --- |
| `GET` | `/api/targets` | Whitelisted targets (id, label, ports; never the host) |
| `POST` | `/api/scans` | `{ "target_id": "lab-all" }` → `202 { "id": … }` |
| `GET` | `/api/scans` | Stored scans, newest first |
| `GET` | `/api/scans/{id}` | Full JSON report (`202` while still running) |
| `GET` | `/api/scans/{id}/report.pdf` | Printable PDF |
| `GET` | `/api/scans/{old}/diff/{new}` | What changed between two stored scans |
| `GET` | `/api/scans/{id}/events` | Server-Sent Events: `started`, `progress`, `port_open`, `port_details`, `done` |

Import CLI reports so the dashboard has data without scanning: `scanly-api import report.json`.

| Variable | Default | |
| --- | --- | --- |
| `SCANLY_BIND` | `127.0.0.1:8787` | Listen address |
| `SCANLY_DB` | `sqlite://scanly.db` | History and CVE cache |
| `NVD_API_KEY` | – | NVD API key |
| `SCANLY_TARGETS` | built-in lab list | Path to a JSON array of `{id, label, host, ports}` |
| `SCANLY_COOLDOWN_SECS` | `30` | Minimum delay between two scans from one visitor |
| `SCANLY_MAX_SCANS` | `2` | Concurrent scans server-wide |
| `SCANLY_TRUST_PROXY` | off | Read the client IP from the last `X-Forwarded-For` entry (only behind your own proxy) |
| `SCANLY_CORS_ORIGINS` | any | Comma separated allowed origins |

For the web build set `VITE_API_URL` to the public API URL (see `web/.env.example`).

## How it works

1. **Targets.** `22,80,443`, `1-1024` and CIDR blocks are expanded into a lazy list of sockets.
2. **Scan.** A TCP connect per socket, `buffer_unordered(concurrency)` on tokio, so a `/24 × 1024` sweep (≈262k probes) never
   materialises all its futures. The soft `ulimit -n` is raised at startup and concurrency is clamped to what the OS allows
   (macOS defaults to 256).
3. **Banner.** The server gets 700 ms to speak first (SSH, FTP, SMTP, MySQL do). If it stays silent, an HTTP `HEAD` is sent.
4. **Fingerprint.** Regex rules turn banners into product, version and a CPE 2.3 name; MySQL/MariaDB are parsed from the binary handshake.
5. **CVE.** The CPE goes to the NVD CVE API 2.0 (`virtualMatchString`), which returns every CVE whose affected range covers the version.
   Severity follows the CVSS v3 scale: `<4` low, `<7` medium, `<9` high, otherwise critical.

A failed CVE lookup is reported in the output (`lookup_error`) instead of silently showing "0 vulnerabilities".

### Measured performance

Release build, Apple silicon laptop, scanning `127.0.0.1` without CVE lookups:

| Ports | Time |
| --- | --- |
| 1–1024 | ~0.2 s |
| 1–65535 | ~1.6 s |

Loopback has no network latency, so expect closed ports on a LAN to be bounded by `--timeout` and `--concurrency`.

## Safety

* The API accepts a target **id**, never an address. The server maps ids to its own lab containers.
* One scan per visitor per cooldown window, and a global cap on concurrent scans.
* The public API only runs connect scans: SYN and UDP are CLI-only.
* The lab compose file binds every vulnerable container to `127.0.0.1` (including the DNS service on UDP 53).

## Development

```sh
cargo test --workspace && cargo clippy --workspace --all-targets
cd web && npm run build && npm run lint
```

Detection is unit tested against fake servers and recorded NVD payloads, so the test suite runs offline.

## Roadmap

WebAssembly report parser, HTTP security-header and TLS audit mode, SYN scan on macOS via BPF.

## License

MIT
