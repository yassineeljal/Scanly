use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid port specification: {0}")]
    InvalidPorts(String),
    #[error("invalid target: {0}")]
    InvalidTarget(String),
    #[error("target list is too large ({0} addresses, max {1})")]
    TooManyTargets(u128, usize),
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("invalid NVD response: {0}")]
    Nvd(String),
    #[error("SYN scan is not available: {0}")]
    SynUnavailable(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
