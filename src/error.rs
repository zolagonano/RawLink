pub use crate::carrier::errors::CarrierError;
use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    Protocol(String),
    Crypto(String),
    Auth(String),
    Replay(String),
    FlowControl(String),
    Transport(String),
    Carrier(CarrierError),
    Timeout(String),
    ResourceLimit(String),
    Application(String),
    Malformed(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(m) => write!(f, "protocol: {m}"),
            Self::Crypto(m) => write!(f, "crypto: {m}"),
            Self::Auth(m) => write!(f, "auth: {m}"),
            Self::Replay(m) => write!(f, "replay: {m}"),
            Self::FlowControl(m) => write!(f, "flow: {m}"),
            Self::Transport(m) => write!(f, "transport: {m}"),
            Self::Carrier(c) => write!(f, "{c}"),
            Self::Timeout(m) => write!(f, "timeout: {m}"),
            Self::ResourceLimit(m) => write!(f, "resource: {m}"),
            Self::Application(m) => write!(f, "app: {m}"),
            Self::Malformed(m) => write!(f, "malformed: {m}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Carrier(CarrierError::new("?", "io", format!("{e}")))
    }
}
impl From<CarrierError> for Error {
    fn from(c: CarrierError) -> Self {
        Self::Carrier(c)
    }
}
