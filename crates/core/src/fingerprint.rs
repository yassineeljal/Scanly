use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    /// Protocol-level name: `ssh`, `http`, `ftp`…
    pub name: String,
    /// Software, e.g. `OpenSSH`, `nginx`.
    pub product: Option<String>,
    pub version: Option<String>,
    /// CPE 2.3 name usable for NVD lookups; only set when product *and* version are known.
    pub cpe: Option<String>,
}

struct Rule {
    re: Regex,
    name: &'static str,
    product: &'static str,
    /// `vendor:product` pair used to build the CPE.
    cpe: &'static str,
}

fn rule(pattern: &str, name: &'static str, product: &'static str, cpe: &'static str) -> Rule {
    Rule { re: Regex::new(pattern).expect("valid fingerprint regex"), name, product, cpe }
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    vec![
        rule(r"(?m)^SSH-\d\.\d+-OpenSSH_(\d+\.\d+)", "ssh", "OpenSSH", "openbsd:openssh"),
        rule(r"(?m)^SSH-\d\.\d+-dropbear_(\d+(?:\.\d+)+)", "ssh", "Dropbear", "dropbear_ssh_project:dropbear_ssh"),
        rule(r"(?mi)^220[ -].*vsftpd (\d+\.\d+\.\d+)", "ftp", "vsftpd", "vsftpd_project:vsftpd"),
        rule(r"(?mi)^220[ -].*proftpd (\d+\.\d+\.\d+[a-z]?)", "ftp", "ProFTPD", "proftpd:proftpd"),
        rule(r"(?mi)^220[ -].*exim (\d+\.\d+(?:\.\d+)?)", "smtp", "Exim", "exim:exim"),
        rule(r"(?mi)^220[ -].*sendmail (\d+\.\d+\.\d+)", "smtp", "Sendmail", "sendmail:sendmail"),
        rule(r"(?mi)^Server:\s*nginx/(\d+\.\d+\.\d+)", "http", "nginx", "f5:nginx"),
        rule(r"(?mi)^Server:\s*Apache/(\d+\.\d+\.\d+)", "http", "Apache httpd", "apache:http_server"),
        rule(r"(?mi)^Server:\s*lighttpd/(\d+\.\d+\.\d+)", "http", "lighttpd", "lighttpd:lighttpd"),
        rule(r"(?mi)^Server:\s*Microsoft-IIS/(\d+\.\d+)", "http", "Microsoft IIS", "microsoft:internet_information_services"),
    ]
});

/// Services that identify themselves without a version in the banner.
static NAME_ONLY: LazyLock<Vec<(Regex, &'static str, &'static str)>> = LazyLock::new(|| {
    [
        (r"(?m)^SSH-\d\.\d+-", "ssh", ""),
        (r"(?mi)^220[ -].*\bftp", "ftp", ""),
        (r"(?mi)^220[ -].*\b(smtp|esmtp|postfix)", "smtp", ""),
        (r"(?mi)^\+OK.*(pop3|dovecot)", "pop3", ""),
        (r"(?mi)^\* OK.*(imap|dovecot)", "imap", ""),
        (r"(?m)^HTTP/\d", "http", ""),
        (r"(?m)^-?(ERR|NOAUTH|DENIED)", "redis", ""),
    ]
    .into_iter()
    .map(|(p, n, prod)| (Regex::new(p).expect("valid regex"), n, prod))
    .collect()
});

pub fn well_known_name(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 | 587 => "smtp",
        53 => "domain",
        80 | 8000 | 8080 | 8888 => "http",
        110 => "pop3",
        111 => "rpcbind",
        139 | 445 => "smb",
        143 => "imap",
        443 | 8443 => "https",
        993 => "imaps",
        995 => "pop3s",
        1433 => "mssql",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgresql",
        5900 => "vnc",
        6379 => "redis",
        9200 => "elasticsearch",
        11211 => "memcached",
        27017 => "mongodb",
        _ => return None,
    })
}

pub fn well_known_udp_name(port: u16) -> Option<&'static str> {
    Some(match port {
        53 => "domain",
        67 | 68 => "dhcp",
        69 => "tftp",
        123 => "ntp",
        137 => "netbios-ns",
        161 => "snmp",
        500 => "isakmp",
        514 => "syslog",
        1900 => "upnp",
        5353 => "mdns",
        11211 => "memcached",
        _ => return None,
    })
}

/// Identifies the service behind `port` from its raw banner. Always returns
/// something for well-known ports, so the report is never empty-handed.
pub fn identify(port: u16, banner: Option<&[u8]>) -> Option<Service> {
    if let Some(raw) = banner {
        if let Some(svc) = identify_mysql(raw) {
            return Some(svc);
        }
        let text = String::from_utf8_lossy(raw);
        for r in RULES.iter() {
            if let Some(caps) = r.re.captures(&text) {
                let version = caps[1].to_owned();
                return Some(Service {
                    name: r.name.into(),
                    product: Some(r.product.into()),
                    cpe: Some(format!("cpe:2.3:a:{}:{}:*:*:*:*:*:*:*", r.cpe, version)),
                    version: Some(version),
                });
            }
        }
        for (re, name, _) in NAME_ONLY.iter() {
            if re.is_match(&text) {
                return Some(Service { name: (*name).into(), product: None, version: None, cpe: None });
            }
        }
    }
    well_known_name(port).map(|n| Service { name: n.into(), product: None, version: None, cpe: None })
}

/// MySQL/MariaDB speak first with a binary handshake: 3-byte length, sequence
/// id, protocol version `0x0a`, then a NUL-terminated server version string.
fn identify_mysql(raw: &[u8]) -> Option<Service> {
    if raw.len() < 7 || raw[3] != 0 || raw[4] != 10 {
        return None;
    }
    let end = raw[5..].iter().position(|&b| b == 0)?;
    let full = std::str::from_utf8(&raw[5..5 + end]).ok()?;
    if !full.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let maria = full.contains("MariaDB");
    let core = full.strip_prefix("5.5.5-").unwrap_or(full);
    let version: String = core.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    if version.is_empty() {
        return None;
    }
    let (product, cpe) = if maria { ("MariaDB", "mariadb:mariadb") } else { ("MySQL", "oracle:mysql") };
    Some(Service {
        name: "mysql".into(),
        product: Some(product.into()),
        cpe: Some(format!("cpe:2.3:a:{cpe}:{version}:*:*:*:*:*:*:*")),
        version: Some(version),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(port: u16, banner: &str) -> Service {
        identify(port, Some(banner.as_bytes())).expect("service")
    }

    #[test]
    fn openssh_drops_portable_suffix() {
        let s = id(22, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n");
        assert_eq!(s.name, "ssh");
        assert_eq!(s.product.as_deref(), Some("OpenSSH"));
        assert_eq!(s.version.as_deref(), Some("8.9"));
        assert_eq!(s.cpe.as_deref(), Some("cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*"));
    }

    #[test]
    fn ftp_servers() {
        let s = id(21, "220 (vsFTPd 2.3.4)\r\n");
        assert_eq!((s.product.as_deref(), s.version.as_deref()), (Some("vsftpd"), Some("2.3.4")));
        let s = id(21, "220 ProFTPD 1.3.5e Server (Debian) [::ffff:10.0.0.2]\r\n");
        assert_eq!(s.version.as_deref(), Some("1.3.5e"));
    }

    #[test]
    fn http_server_header() {
        let s = id(80, "HTTP/1.1 200 OK\r\nDate: x\r\nServer: nginx/1.18.0\r\n\r\n");
        assert_eq!(s.name, "http");
        assert_eq!(s.version.as_deref(), Some("1.18.0"));
        let s = id(80, "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n");
        assert_eq!(s.product.as_deref(), Some("Apache httpd"));
        assert_eq!(s.cpe.as_deref(), Some("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"));
    }

    #[test]
    fn http_without_version_has_no_cpe() {
        let s = id(8080, "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n");
        assert_eq!(s.name, "http");
        assert!(s.cpe.is_none() && s.version.is_none());
    }

    #[test]
    fn mysql_and_mariadb_handshake() {
        let mut raw = vec![0x4a, 0, 0, 0, 10];
        raw.extend_from_slice(b"5.7.31\0rest");
        let s = identify(3306, Some(&raw)).unwrap();
        assert_eq!((s.product.as_deref(), s.version.as_deref()), (Some("MySQL"), Some("5.7.31")));

        let mut raw = vec![0x4a, 0, 0, 0, 10];
        raw.extend_from_slice(b"5.5.5-10.3.39-MariaDB-log\0rest");
        let s = identify(3306, Some(&raw)).unwrap();
        assert_eq!((s.product.as_deref(), s.version.as_deref()), (Some("MariaDB"), Some("10.3.39")));
    }

    #[test]
    fn falls_back_to_port_name() {
        assert_eq!(identify(5432, None).unwrap().name, "postgresql");
        assert_eq!(identify(12345, Some(b"garbage")), None);
    }
}
