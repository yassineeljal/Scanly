use std::collections::BTreeSet;
use std::net::IpAddr;
use std::str::FromStr;

use ipnetwork::IpNetwork;

use crate::error::{Error, Result};

pub const MAX_TARGETS: usize = 65_536;

/// Parses `22,80,443`, `1-1024` or any mix such as `22,80,8000-8100`.
/// Returns a sorted, deduplicated list.
pub fn parse_ports(spec: &str) -> Result<Vec<u16>> {
    let bad = || Error::InvalidPorts(spec.to_owned());
    let mut ports = BTreeSet::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((lo, hi)) => {
                let lo: u16 = lo.trim().parse().map_err(|_| bad())?;
                let hi: u16 = hi.trim().parse().map_err(|_| bad())?;
                if lo == 0 || lo > hi {
                    return Err(bad());
                }
                ports.extend(lo..=hi);
            }
            None => {
                let p: u16 = part.parse().map_err(|_| bad())?;
                if p == 0 {
                    return Err(bad());
                }
                ports.insert(p);
            }
        }
    }
    if ports.is_empty() {
        return Err(bad());
    }
    Ok(ports.into_iter().collect())
}

/// Top ports used when the caller does not specify any.
pub const DEFAULT_PORTS: &str = "1-1024";

/// Expands IPs and CIDR blocks (comma separated) without any DNS lookup.
/// Anything that is not an IP or a CIDR is returned as `Err(InvalidTarget)`.
pub fn parse_targets(spec: &str) -> Result<Vec<IpAddr>> {
    let mut out = BTreeSet::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let net = IpNetwork::from_str(part).map_err(|_| Error::InvalidTarget(part.to_owned()))?;
        let size = match net {
            IpNetwork::V4(n) => 1u128 << (32 - n.prefix() as u32),
            IpNetwork::V6(n) => 1u128.checked_shl(128 - n.prefix() as u32).unwrap_or(u128::MAX),
        };
        if size > MAX_TARGETS as u128 {
            return Err(Error::TooManyTargets(size, MAX_TARGETS));
        }
        // A /24 yields 256 addresses; scanners conventionally keep them all.
        out.extend(net.iter());
        if out.len() > MAX_TARGETS {
            return Err(Error::TooManyTargets(out.len() as u128, MAX_TARGETS));
        }
    }
    if out.is_empty() {
        return Err(Error::InvalidTarget(spec.to_owned()));
    }
    Ok(out.into_iter().collect())
}

/// Like [`parse_targets`] but falls back to a DNS lookup for host names.
pub async fn resolve_targets(spec: &str) -> Result<Vec<IpAddr>> {
    let mut out = BTreeSet::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        match parse_targets(part) {
            Ok(ips) => out.extend(ips),
            Err(Error::InvalidTarget(_)) => {
                let addrs = tokio::net::lookup_host((part, 0))
                    .await
                    .map_err(|_| Error::InvalidTarget(part.to_owned()))?;
                let before = out.len();
                // Prefer IPv4: most lab targets are v4 and v6 would double the work.
                out.extend(addrs.map(|a| a.ip()).filter(IpAddr::is_ipv4));
                if out.len() == before {
                    return Err(Error::InvalidTarget(part.to_owned()));
                }
            }
            Err(e) => return Err(e),
        }
    }
    if out.is_empty() {
        return Err(Error::InvalidTarget(spec.to_owned()));
    }
    Ok(out.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_list_and_ranges() {
        assert_eq!(parse_ports("22,80,443").unwrap(), vec![22, 80, 443]);
        assert_eq!(parse_ports("1-3").unwrap(), vec![1, 2, 3]);
        assert_eq!(parse_ports("80, 22,80,20-22").unwrap(), vec![20, 21, 22, 80]);
    }

    #[test]
    fn ports_rejects_garbage() {
        for bad in ["", "0", "70000", "5-1", "a", "1-", "-5", "1,,x"] {
            assert!(parse_ports(bad).is_err(), "{bad:?} should fail");
        }
    }

    #[test]
    fn single_ip_and_cidr() {
        assert_eq!(parse_targets("192.168.1.10").unwrap().len(), 1);
        assert_eq!(parse_targets("192.168.1.0/24").unwrap().len(), 256);
        assert_eq!(parse_targets("10.0.0.1,10.0.0.1,10.0.0.2").unwrap().len(), 2);
        assert!(parse_targets("::1").is_ok());
    }

    #[test]
    fn rejects_hostnames_and_huge_networks() {
        assert!(matches!(parse_targets("example.com"), Err(Error::InvalidTarget(_))));
        assert!(matches!(parse_targets("10.0.0.0/8"), Err(Error::TooManyTargets(..))));
        assert!(matches!(parse_targets("::/0"), Err(Error::TooManyTargets(..))));
    }

    #[tokio::test]
    async fn resolve_accepts_ips_and_localhost() {
        assert_eq!(resolve_targets("127.0.0.1").await.unwrap().len(), 1);
        assert!(resolve_targets("localhost").await.unwrap().contains(&"127.0.0.1".parse().unwrap()));
    }
}
