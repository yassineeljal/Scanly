//! Scanly engine: concurrent TCP scanning, service fingerprinting and CVE matching.
//! The CLI and the API are thin wrappers around [`engine::run`].

pub mod banner;
pub mod cve;
pub mod diff;
pub mod engine;
pub mod error;
pub mod fingerprint;
pub mod osdetect;
pub mod pdf;
pub mod report;
pub mod scanner;
pub mod syn;
pub mod target;
pub mod udp;

pub use cve::CveClient;
pub use engine::{Event, ScanRequest, run};
pub use error::{Error, Result};
pub use report::{Report, Severity};
pub use scanner::ScanConfig;
