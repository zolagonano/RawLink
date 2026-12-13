//! RawLink v0.2.0 — a reliable, encrypted, multiplexed transport with a
//! pluggable carrier, plus the SOCKS5/TCP-bridge proxy edges.
//!
//! Layer map (WHITEPAPER §4):
//!
//! ```text
//! L4   application edge      socks (client) / server (dial+bridge)
//! L3   session               session — multiplexing, backpressure, keepalive
//! L2.5 codec primitives      packet, frame, crypto, session::replay
//! L2   carrier              carrier — the "dumb pipe" (tcp, sim)
//!      client               TunnelManager — reconnect + scale-out policy
//!      bridge               shared socket ↔ stream pump
//! ```
pub mod carrier;
pub mod config;
pub mod error;
pub mod obfs;
pub mod protocol;
pub mod proxy;
pub mod session;

pub use config::Config;
pub use error::Error;
pub use obfs::ssh::SshObfsConfig;
pub use obfs::{ObfsConfig, ObfsMode, mask, ssh as obfs_ssh};
pub use protocol::{crypto, frame, packet};
pub use proxy::{bridge, client, server, socks};
pub use session::{Session, Stream, stream};
