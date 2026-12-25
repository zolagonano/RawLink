//! rawlink CLI — a SOCKS5 front-end (client) and a TCP-bridge back-end
//! (server) around the RawLink protocol.
//!
//!   client:  SOCKS5 listener → TunnelManager (auto-reconnect, auto-scale)
//!            → [optional obfs] → server
//!   server:  carrier listener → admission → session → dial + bridge
//!
//! All actual proxy logic lives in the library (`rawlink::socks`,
//! `rawlink::server`, `rawlink::client`); this file is wiring only.
use clap::{Parser, Subcommand};
use rawlink::carrier::TcpListenerCarrier;
use rawlink::client::{TunnelConfig, TunnelManager};
use rawlink::config::Config;
use std::net::{SocketAddr, TcpListener};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(
    name = "rawlink",
    version,
    about = "RawLink encrypted transport + SOCKS5 proxy"
)]
struct Cli {
    #[arg(long, default_value = "info", global = true)]
    log_level: String,
    #[command(subcommand)]
    cmd: Cmd,
}
#[derive(Subcommand)]
enum Cmd {
    Client(ClientArgs),
    Server(ServerArgs),
}

#[derive(clap::Args)]
struct ClientArgs {
    /// Local SOCKS5 listen address (what applications point at).
    #[arg(long, default_value = "127.0.0.1:1080")]
    socks_listen: String,
    /// RawLink server address (the tunnel's other end).
    #[arg(long)]
    server: String,
    #[command(flatten)]
    common: CommonArgs,
    /// Maximum concurrent SOCKS5 connections. Each holds 2 file descriptors
    /// for its lifetime; the default stays under the common 1024 ulimit.
    #[arg(long, default_value_t = 256)]
    max_conn: u32,
    /// Maximum parallel tunnels to the server (auto scale-out cap).
    /// 1 = single tunnel.
    #[arg(long, default_value_t = 4)]
    max_tunnels: usize,
    /// Aggregate upload pacing across all tunnels, in bytes/s. Examples:
    /// 50000, 50K, 50KiB, 1M. Default off. Start below your usable uplink.
    #[arg(long, default_value = "off")]
    upload_rate: String,
}

#[derive(clap::Args)]
struct ServerArgs {
    /// Listen address for RawLink carrier connections.
    #[arg(long, default_value = "127.0.0.1:6123")]
    listen: String,
    #[command(flatten)]
    common: CommonArgs,
}
#[derive(clap::Args)]
struct CommonArgs {
    /// 32-byte pre-shared key, 64 hex chars.
    #[arg(long)]
    psk: Option<String>,
    #[arg(long, default_value = "balanced")]
    mode: String,
    /// Per-tunnel stream cap. When every tunnel approaches this limit the
    /// client AUTOMATICALLY dials more tunnels (up to --max-tunnels) and
    /// spreads new connections across them, instead of rejecting streams.
    #[arg(long, default_value_t = 256)]
    max_streams: u32,
    /// Obfuscation layer (MUST match the server). Values:
    ///   rand — high-entropy masking (wire looks like uniform random)
    ///   ssh  — OpenSSH mimicry (looks like an ordinary ssh session)
    ///   off  — plain mode (same as omitting the flag)
    #[arg(long, num_args = 0..=1, default_missing_value = "rand")]
    obfs: Option<String>,
    /// SSH identification string both ends present in obfs ssh mode
    /// (without CRLF). Match an ordinary deployment on your network.
    #[arg(long, default_value = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")]
    ssh_banner: String,
    /// Max random padding per frame in bytes (0-127, default 64).
    #[arg(long, default_value_t = 64)]
    obfs_padding: u8,
    /// Idle interval before a dummy (cover) frame is sent, "min-max" in ms.
    /// Use "off" to disable dummy traffic.
    #[arg(long, default_value = "700-2200")]
    obfs_dummy: String,
    /// Max dummy frame payload in bytes (0-8192, default 384).
    #[arg(long, default_value_t = 384)]
    obfs_dummy_size: u16,
}

const DEV_PSK: [u8; 32] = *b"RawLink dev-psk do not use in!!!";

fn main() {
    let cli = Cli::parse();
    let _ = env_logger::Builder::new()
        .filter_level(match cli.log_level.as_str() {
            "error" => log::LevelFilter::Error,
            "warn" => log::LevelFilter::Warn,
            "info" => log::LevelFilter::Info,
            "debug" => log::LevelFilter::Debug,
            _ => log::LevelFilter::Info,
        })
        .format_timestamp_millis()
        .try_init();
    match cli.cmd {
        Cmd::Client(a) => std::process::exit(run_client(a)),
        Cmd::Server(a) => std::process::exit(run_server(a)),
    }
}

// ---------------------------------------------------------------------------
// Shared argument helpers
// ---------------------------------------------------------------------------

fn parse_psk(hex_str: &Option<String>) -> [u8; 32] {
    if let Some(h) = hex_str {
        let mut out = [0u8; 32];
        if h.len() != 64 {
            eprintln!("--psk must be 64 hex chars");
            std::process::exit(2);
        }
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap_or_else(|_| {
                eprintln!("bad hex");
                std::process::exit(2)
            });
        }
        out
    } else {
        log::warn!("using dev PSK — DO NOT USE IN PRODUCTION");
        DEV_PSK
    }
}

fn parse_mode(s: &str) -> rawlink::config::TransportMode {
    match s.to_ascii_lowercase().as_str() {
        "low-latency" | "lowlatency" => rawlink::config::TransportMode::LowLatency,
        "throughput" => rawlink::config::TransportMode::Throughput,
        _ => rawlink::config::TransportMode::Balanced,
    }
}

fn parse_upload_rate(value: &str) -> Result<Option<NonZeroU64>, String> {
    let value = value.trim().to_ascii_lowercase();
    if value == "off" {
        return Ok(None);
    }
    let (number, multiplier) = [
        ("kib", 1024u64),
        ("mib", 1024 * 1024),
        ("kb", 1000),
        ("mb", 1_000_000),
        ("k", 1000),
        ("m", 1_000_000),
    ]
    .into_iter()
    .find_map(|(suffix, multiplier)| {
        value
            .strip_suffix(suffix)
            .map(|number| (number, multiplier))
    })
    .unwrap_or((&value, 1));
    number
        .parse::<u64>()
        .ok()
        .and_then(|number| number.checked_mul(multiplier))
        .and_then(NonZeroU64::new)
        .map(Some)
        .ok_or_else(|| {
            "--upload-rate must be off or a positive bytes/s rate (e.g. 50000, 50K, 50KiB)".into()
        })
}

fn build_config(mode: &str, max_streams: u32) -> Config {
    if max_streams == 0 {
        eprintln!("--max-streams must be > 0");
        std::process::exit(2);
    }
    Config {
        mode: parse_mode(mode),
        max_streams_per_session: max_streams,
        ..Default::default()
    }
}

fn build_obfs_mode(args: &CommonArgs) -> Result<Option<rawlink::ObfsMode>, String> {
    let Some(obfs) = &args.obfs else {
        return Ok(None);
    };
    let padding = args.obfs_padding;
    let dummy = &args.obfs_dummy;
    let dummy_size = args.obfs_dummy_size;
    let ssh_banner = &args.ssh_banner;
    let mode = obfs.to_ascii_lowercase();
    if mode.is_empty() || mode == "off" || mode == "none" {
        return Ok(None);
    }
    if mode == "ssh" {
        let cfg = rawlink::obfs_ssh::SshObfsConfig {
            banner: ssh_banner.to_string(),
            padding_max: padding,
        };
        cfg.validate()
            .map_err(|e| format!("invalid obfs-ssh config: {e}"))?;
        return Ok(Some(rawlink::ObfsMode::Ssh(cfg)));
    }
    if mode != "rand" {
        return Err(format!(
            "unknown --obfs mode '{obfs}' (expected rand|ssh|off)"
        ));
    }
    let off = dummy.trim().eq_ignore_ascii_case("off");
    let (dmin, dmax) = if off {
        (Ok(700u32), Ok(700u32)) // size 0 below disables dummies
    } else {
        match dummy.split_once('-') {
            Some((a, b)) => (a.trim().parse::<u32>(), b.trim().parse::<u32>()),
            None => {
                let v = dummy
                    .trim()
                    .parse::<u32>()
                    .map_err(|_| "bad --obfs-dummy".to_string())?;
                (Ok(v), Ok(v))
            }
        }
    };
    let dmin = dmin.map_err(|_| "bad --obfs-dummy min".to_string())?;
    let dmax = dmax.map_err(|_| "bad --obfs-dummy max".to_string())?;
    let cfg = rawlink::ObfsConfig {
        padding_max: padding,
        dummy_min_ms: dmin.max(50),
        dummy_max_ms: dmax.max(dmin.max(50)),
        dummy_size_max: if off { 0 } else { dummy_size },
    };
    cfg.validate()
        .map_err(|e| format!("invalid obfs config: {e}"))?;
    Ok(Some(rawlink::ObfsMode::Rand(cfg)))
}

fn parse_addr(s: &str, what: &str) -> SocketAddr {
    match s.parse() {
        Ok(a) => a,
        Err(_) => {
            eprintln!("bad {what}: {s}");
            std::process::exit(2);
        }
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

fn run_server(args: ServerArgs) -> i32 {
    let psk = parse_psk(&args.common.psk);
    let config = build_config(&args.common.mode, args.common.max_streams);
    let obfs = match build_obfs_mode(&args.common) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let listen_addr = parse_addr(&args.listen, "--listen");

    let listener = match &obfs {
        Some(m) => TcpListenerCarrier::bind_obfs(listen_addr, &psk, m),
        None => TcpListenerCarrier::bind(listen_addr, &psk),
    };
    let listener = match listener {
        Ok(l) => l,
        Err(e) => {
            log::error!("carrier init failed: {e}");
            return 4;
        }
    };
    let listener = Arc::new(listener);
    match &obfs {
        Some(rawlink::ObfsMode::Ssh(_)) => log::info!(
            "RawLink server listening on {} (tcp carrier, obfs=ssh '{}')",
            listener.local_addr(),
            args.common.ssh_banner
        ),
        Some(_) => log::info!(
            "RawLink server listening on {} (tcp carrier, obfuscation ON)",
            listener.local_addr()
        ),
        None => log::info!(
            "RawLink server listening on {} (tcp carrier)",
            listener.local_addr()
        ),
    }

    let pending = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let active = Arc::new(std::sync::atomic::AtomicU32::new(0));

    struct PendingGuard<'a>(&'a Arc<std::sync::atomic::AtomicU32>);
    impl Drop for PendingGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    loop {
        let (stream, remote) = match listener.accept_raw() {
            Ok(x) => x,
            Err(e) => {
                log::warn!("accept: {e}");
                // Backoff: a persistent accept error (EMFILE, hiccup) must
                // not become a hot loop.
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let peer = remote.to_string();
        let current = pending.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if current >= rawlink::server::MAX_PENDING {
            pending.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            log::warn!(
                "pending limit {} reached, rejecting {}",
                rawlink::server::MAX_PENDING,
                peer
            );
            continue;
        }
        let psk_copy = psk;
        let config_clone = config.clone();
        let p = Arc::clone(&pending);
        let a = Arc::clone(&active);
        let l = Arc::clone(&listener);
        let spawned = thread::Builder::new()
            .name(format!("rl-srv-{peer}"))
            .spawn(move || {
                let pending_guard = PendingGuard(&p);
                let carrier = match l.handshake(stream, remote) {
                    Ok(c) => c,
                    Err(e) => {
                        log::debug!("handshake from {peer}: {e}");
                        return;
                    }
                };
                drop(pending_guard);
                rawlink::server::handle_connection(carrier, peer, psk_copy, config_clone, &p, &a)
            });
        if let Err(e) = spawned {
            pending.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            log::error!("spawn session thread: {e}");
        }
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

fn run_client(args: ClientArgs) -> i32 {
    let upload_rate = match parse_upload_rate(&args.upload_rate) {
        Ok(rate) => rate,
        Err(error) => {
            eprintln!("{error}");
            return 2;
        }
    };
    let psk = parse_psk(&args.common.psk);
    let config = build_config(&args.common.mode, args.common.max_streams);
    let obfs = match build_obfs_mode(&args.common) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let server_addr = parse_addr(&args.server, "--server");
    let socks_addr = parse_addr(&args.socks_listen, "--socks-listen");

    let listener = match TcpListener::bind(socks_addr) {
        Ok(l) => l,
        Err(e) => {
            log::error!("SOCKS5 bind {socks_addr}: {e}");
            return 3;
        }
    };
    log::info!("SOCKS5 listening on {socks_addr}");

    // The tunnel set: auto-reconnect with backoff, auto scale-out/in.
    let manager = TunnelManager::start(TunnelConfig {
        server: server_addr,
        psk,
        session: config,
        obfs,
        max_tunnels: args.max_tunnels.max(1),
        upload_rate,
        ..Default::default()
    });
    if let Some(rate) = upload_rate {
        log::info!(
            "upload pacing: {rate} bytes/s shared across all tunnels (post-handshake wire bytes)"
        );
    }
    log::info!(
        "tunnel set: max {} tunnel(s) x {} streams each (auto scale-out)",
        args.max_tunnels.max(1),
        args.common.max_streams
    );

    // Load shed: each SOCKS5 connection holds 2 fds for its whole lifetime.
    // Without a cap, the fd table fills under load and accept() starts
    // failing with EMFILE — every new connection rejected by the OS.
    let max_conn = args.max_conn;
    let active_conns = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let last_shed_warn = Arc::new(std::sync::Mutex::new(
        Instant::now() - Duration::from_secs(10),
    ));

    for stream in listener.incoming() {
        match stream {
            Ok(io) => {
                // fetch_add admission: overshoot under concurrency is
                // impossible because the increment is atomic.
                let current = active_conns.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if current >= max_conn {
                    active_conns.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                    // Rate-limited so a connect flood cannot become a log
                    // flood (EMFILE hot-loop lesson).
                    let mut last = last_shed_warn.lock().unwrap();
                    if last.elapsed() > Duration::from_secs(1) {
                        *last = Instant::now();
                        log::warn!(
                            "connection limit {max_conn} reached — shedding new SOCKS5 connections (consider raising --max-conn and ulimit -n)"
                        );
                    }
                    drop(io); // close immediately; peer sees EOF
                    continue;
                }
                let mgr = Arc::clone(&manager);
                let ac = Arc::clone(&active_conns);
                let spawned = thread::Builder::new().name("socks5".into()).spawn(move || {
                    struct DecConn(Arc<std::sync::atomic::AtomicU32>);
                    impl Drop for DecConn {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    let _dec = DecConn(ac);
                    rawlink::socks::serve_connection(io, &mgr);
                });
                if let Err(e) = spawned {
                    active_conns.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                    log::error!("spawn socks5 thread: {e}");
                }
            }
            Err(e) => {
                log::warn!("accept: {e}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_rate_units_and_validation() {
        assert_eq!(parse_upload_rate("off").unwrap(), None);
        for (value, expected) in [
            ("50000", 50_000),
            ("50K", 50_000),
            ("50KB", 50_000),
            ("50KiB", 51_200),
            ("1M", 1_000_000),
            ("1MiB", 1_048_576),
        ] {
            assert_eq!(parse_upload_rate(value).unwrap().unwrap().get(), expected);
        }
        for value in [
            "0",
            "0K",
            "-1",
            "",
            "50Mbps",
            "1.5M",
            "18446744073709551615M",
        ] {
            assert!(parse_upload_rate(value).is_err(), "accepted {value:?}");
        }
    }
}
