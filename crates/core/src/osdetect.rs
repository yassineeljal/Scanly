//! Passive OS guessing from the first SYN-ACK a host sends back: IP TTL, TCP window and the
//! order of TCP options. It is a heuristic, not a verdict: hops, middleboxes and port-forwarding
//! proxies all distort it, which is why every guess carries its evidence and a confidence level.

use crate::report::{Confidence, OsGuess};

/// TCP option kinds, as they appear on the wire.
pub mod kind {
    pub const EOL: u8 = 0;
    pub const NOP: u8 = 1;
    pub const MSS: u8 = 2;
    pub const WSCALE: u8 = 3;
    pub const SACK_PERMITTED: u8 = 4;
    pub const TIMESTAMPS: u8 = 8;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Linux,
    Windows,
    Apple,
    FreeBsd,
}

impl Family {
    fn name(self) -> &'static str {
        match self {
            Family::Linux => "Linux",
            Family::Windows => "Windows",
            Family::Apple => "macOS / iOS (BSD stack)",
            Family::FreeBsd => "FreeBSD",
        }
    }

    /// Initial TTL each family ships with.
    fn initial_ttl(self) -> u8 {
        if self == Family::Windows { 128 } else { 64 }
    }
}

/// Rounds an observed TTL up to the usual initial values (32, 64, 128, 255).
pub fn initial_ttl(observed: u8) -> u8 {
    match observed {
        0..=32 => 32,
        33..=64 => 64,
        65..=128 => 128,
        _ => 255,
    }
}

/// Option order of a SYN-ACK is a stack fingerprint: each OS lays out its options differently.
fn from_options(opts: &[u8]) -> Option<Family> {
    use kind::*;
    let starts = |p: &[u8]| opts.starts_with(p);
    if starts(&[MSS, SACK_PERMITTED, TIMESTAMPS, NOP, WSCALE]) {
        Some(Family::Linux)
    } else if starts(&[MSS, NOP, WSCALE, NOP, NOP, SACK_PERMITTED]) && !opts.contains(&TIMESTAMPS) {
        Some(Family::Windows)
    } else if starts(&[MSS, NOP, WSCALE, NOP, NOP, TIMESTAMPS, SACK_PERMITTED]) {
        Some(Family::Apple)
    } else if starts(&[MSS, NOP, WSCALE, SACK_PERMITTED, TIMESTAMPS]) {
        Some(Family::FreeBsd)
    } else {
        None
    }
}

fn from_ttl(initial: u8) -> Option<&'static str> {
    match initial {
        64 => Some("Linux / macOS / BSD family"),
        128 => Some("Windows"),
        255 => Some("network device or Solaris-like"),
        _ => None,
    }
}

/// `options` are the TCP option kinds of the SYN-ACK in wire order.
pub fn guess(ttl: u8, window: u16, options: &[u8]) -> OsGuess {
    let initial = initial_ttl(ttl);
    let mut evidence = vec![format!("TTL {ttl} (initial {initial}, about {} hop(s) away)", initial - ttl)];
    evidence.push(format!("TCP window {window}"));
    if !options.is_empty() {
        let names: Vec<String> = options.iter().map(|k| option_name(*k)).collect();
        evidence.push(format!("TCP options: {}", names.join(", ")));
    }

    let by_options = from_options(options);
    let (family, confidence) = match by_options {
        Some(f) if f.initial_ttl() == initial => {
            evidence.push("option order and TTL agree".into());
            (f.name().to_owned(), Confidence::High)
        }
        Some(f) => {
            evidence.push("option order and TTL disagree (NAT, proxy or tuned stack?)".into());
            (f.name().to_owned(), Confidence::Medium)
        }
        None => match from_ttl(initial) {
            Some(label) => (label.to_owned(), Confidence::Low),
            None => ("Unknown".to_owned(), Confidence::Low),
        },
    };
    OsGuess { family, confidence, evidence }
}

fn option_name(k: u8) -> String {
    match k {
        kind::EOL => "EOL".into(),
        kind::NOP => "NOP".into(),
        kind::MSS => "MSS".into(),
        kind::WSCALE => "WS".into(),
        kind::SACK_PERMITTED => "SACK".into(),
        kind::TIMESTAMPS => "TS".into(),
        other => format!("kind{other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kind::*;

    #[test]
    fn ttl_rounds_to_initial_values() {
        assert_eq!([initial_ttl(1), initial_ttl(60), initial_ttl(64), initial_ttl(65), initial_ttl(120), initial_ttl(200)], [32, 64, 64, 128, 128, 255]);
    }

    #[test]
    fn linux_signature_with_matching_ttl_is_high_confidence() {
        let g = guess(63, 65160, &[MSS, SACK_PERMITTED, TIMESTAMPS, NOP, WSCALE]);
        assert_eq!(g.family, "Linux");
        assert_eq!(g.confidence, Confidence::High);
        assert!(g.evidence[0].contains("1 hop"));
    }

    #[test]
    fn windows_signature() {
        let g = guess(120, 64240, &[MSS, NOP, WSCALE, NOP, NOP, SACK_PERMITTED]);
        assert_eq!(g.family, "Windows");
        assert_eq!(g.confidence, Confidence::High);
    }

    #[test]
    fn apple_and_freebsd_signatures() {
        assert!(guess(64, 65535, &[MSS, NOP, WSCALE, NOP, NOP, TIMESTAMPS, SACK_PERMITTED, EOL]).family.starts_with("macOS"));
        assert_eq!(guess(64, 65535, &[MSS, NOP, WSCALE, SACK_PERMITTED, TIMESTAMPS]).family, "FreeBSD");
    }

    #[test]
    fn disagreeing_signals_drop_to_medium() {
        let g = guess(250, 29200, &[MSS, SACK_PERMITTED, TIMESTAMPS, NOP, WSCALE]);
        assert_eq!((g.family.as_str(), g.confidence), ("Linux", Confidence::Medium));
    }

    #[test]
    fn ttl_only_is_low_confidence() {
        let g = guess(60, 8192, &[]);
        assert_eq!(g.confidence, Confidence::Low);
        assert!(g.family.contains("Linux"));
        assert_eq!(guess(20, 1, &[]).family, "Unknown");
    }
}
