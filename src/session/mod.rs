use crate::carrier::Carrier;
use crate::config::{Config, HEADER_LEN};
use crate::crypto::{self, Direction, TrafficKey, TrafficKeySet};
use crate::error::Error;
use crate::frame::*;
use crate::packet::PacketHeader;
mod driver;
mod packer;
pub use driver::SendWaker;
use driver::{handle_packet, recv_loop, sender_loop};
use rand::RngCore;
use std::collections::VecDeque;
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Condvar, Mutex, Weak, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use stream::{DriverStream, RecvStatus, StreamId};
pub use stream::{Stream, StreamCommand};

mod replay;
pub mod stream;
use replay::ReplayWindow;

pub const MAX_FRAMES_PER_PACKET: usize = 1024;

pub const MAX_DATA_FRAME: usize = 16384;

/// Credit is replenished only as the application consumes bytes.
pub const STREAM_RECV_WINDOW: u64 = 4 << 20;

const OPEN_TCP_RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
const SUSPECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}
impl Role {
    fn send_dir(self) -> Direction {
        match self {
            Self::Client => Direction::ClientToServer,
            Self::Server => Direction::ServerToClient,
        }
    }
    fn recv_dir(self) -> Direction {
        self.send_dir().opposite()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownReason {
    PeerShutdown,
    PeerEof,
    CarrierRecvError,
    CarrierSendError,
    KeepaliveTimeout,
    ApplicationDrop,
    InternalError,
    None,
}
impl ShutdownReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::PeerShutdown => "peer_shutdown",
            Self::PeerEof => "peer_eof",
            Self::CarrierRecvError => "carrier_error",
            Self::CarrierSendError => "carrier_send_error",
            Self::KeepaliveTimeout => "timeout",
            Self::ApplicationDrop => "shutdown",
            Self::InternalError => "internal_error",
            Self::None => "none",
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionId(pub [u8; 8]);
impl SessionId {
    pub fn generate() -> Self {
        let mut b = [0u8; 8];
        rand::rng().fill_bytes(&mut b);
        Self(b)
    }
    pub fn from_u64(v: u64) -> Self {
        Self(v.to_le_bytes())
    }
    pub fn as_u64(&self) -> u64 {
        u64::from_le_bytes(self.0)
    }
    pub fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }
}
struct SessionInner {
    role: Role,
    session_id: SessionId,
    config: Config,
    streams: std::collections::BTreeMap<StreamId, DriverStream>,
    send_cursor: Option<StreamId>,
    open_tcp_tx: mpsc::Sender<(StreamId, OpenTcpFrame)>,
    next_pn: u64,
    next_stream_num: u32,
    closing: bool,
    outgoing: VecDeque<Frame>,
    last_recv: Instant,
    last_send: Instant,
    last_ping_sent: Instant,
    last_pong: Instant,
    next_ping_at: Instant,
    first_unanswered_ping: Option<Instant>,
    stats: SessionStats,
    shutdown_reason: ShutdownReason,
    outgoing_added: bool,
    waker: Arc<SendWaker>,
}
#[derive(Debug, Clone, Default)]
pub struct SessionStats {
    pub packets_sent: u64,
    pub packets_recv: u64,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub pings_sent: u64,
    pub pongs_recv: u64,
    pub streams_open: u32,
    pub streams_total: u32,
    pub session_uptime_ms: u64,
}
#[derive(Debug, Clone, Default)]
pub struct SessionMetrics {
    pub session_id: u64,
    pub role: &'static str,
    pub transport_mode: &'static str,
    pub uptime_ms: u64,
    pub alive: bool,
    pub shutdown_reason: &'static str,

    pub packets_sent: u64,
    pub packets_recv: u64,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub pings_sent: u64,
    pub pongs_recv: u64,

    pub streams_open: u32,
    pub streams_total: u32,

    pub last_recv_ago_ms: u64,
    pub last_send_ago_ms: u64,
    pub last_ping_ago_ms: u64,
    pub last_pong_ago_ms: u64,

    pub outgoing_depth: u64,
    pub outgoing_capacity: u64,

    pub send_buf_total_bytes: u64,
    pub recv_buf_total_bytes: u64,
    pub recv_capacity_per_stream: u64,
    pub streams_at_send_cap: u32,
    pub streams_at_recv_cap: u32,
}
pub struct Session {
    inner: Arc<Mutex<SessionInner>>,
    tx_cmd: mpsc::Sender<SessionCommand>,
    open_tcp_rx: Mutex<mpsc::Receiver<(StreamId, OpenTcpFrame)>>,
    alive: Arc<std::sync::atomic::AtomicBool>,
    started_at: Instant,
}
enum SessionCommand {
    OpenStream {
        reply: mpsc::Sender<Result<Stream, Error>>,
    },
    CloseSession,
}
impl Session {
    pub fn connect_pre_shared<C: Carrier + 'static>(
        carrier: C,
        psk: [u8; 32],
        config: Config,
    ) -> Result<Self, Error> {
        let sid = SessionId::generate();
        Self::start(carrier, psk, Role::Client, sid, config, false, None)
    }
    pub fn connect_pre_shared_with_sid<C: Carrier + 'static>(
        carrier: C,
        psk: [u8; 32],
        config: Config,
        sid: SessionId,
    ) -> Result<Self, Error> {
        Self::start(carrier, psk, Role::Client, sid, config, false, None)
    }
    pub fn connect_pre_shared_preamble<C: Carrier + 'static>(
        carrier: C,
        psk: [u8; 32],
        config: Config,
        sid: SessionId,
    ) -> Result<Self, Error> {
        Self::start(carrier, psk, Role::Client, sid, config, true, None)
    }
    pub fn accept_pre_shared<C: Carrier + 'static>(
        carrier: C,
        session_id: SessionId,
        psk: [u8; 32],
        config: Config,
    ) -> Result<Self, Error> {
        Self::start(carrier, psk, Role::Server, session_id, config, false, None)
    }
    pub(crate) fn start<C: Carrier + 'static>(
        carrier: C,
        psk: [u8; 32],
        role: Role,
        sid: SessionId,
        config: Config,
        preamble: bool,
        first_packet: Option<Vec<u8>>,
    ) -> Result<Self, Error> {
        config.validate()?;
        let (open_tcp_tx, open_tcp_rx) = mpsc::channel();
        let (tx_cmd, rx_cmd) = mpsc::channel();
        let waker = Arc::new(SendWaker::new());
        let now = Instant::now();
        let inner = Arc::new(Mutex::new(SessionInner {
            role,
            session_id: sid.clone(),
            config,
            streams: Default::default(),
            send_cursor: None,
            open_tcp_tx,
            next_pn: if preamble && role == Role::Client {
                2
            } else {
                1
            },
            next_stream_num: 0,
            closing: false,
            outgoing: VecDeque::new(),
            last_recv: now,
            last_send: now,
            last_ping_sent: now,
            last_pong: now,
            next_ping_at: now + driver::jittered_ping_interval(),
            first_unanswered_ping: None,
            stats: SessionStats::default(),
            shutdown_reason: ShutdownReason::None,
            outgoing_added: false,
            waker: Arc::clone(&waker),
        }));
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        if role == Role::Client && !preamble {
            inner
                .lock()
                .unwrap()
                .outgoing
                .push_back(Frame::Ping(PingFrame { echo: 0 }));
        }
        let carrier = Arc::new(carrier);
        let keys = Arc::new(crypto::derive_keys(sid.as_bytes(), &psk));
        let mut replay = ReplayWindow::new();
        if let Some(mut packet) = first_packet {
            if handle_packet(
                &inner,
                sid.as_u64(),
                keys.for_dir(role.recv_dir()),
                &mut replay,
                &mut packet,
            )? {
                return Err(Error::Application("session closed".into()));
            }
        }
        let recv_keys = Arc::clone(&keys);
        let session_id = sid.as_u64();
        let rc = Arc::clone(&carrier);
        let ri = Arc::clone(&inner);
        let ra = Arc::clone(&alive);
        let j = thread::Builder::new()
            .name(format!("rl-{}", sid.as_u64()))
            .spawn(move || recv_loop(rc, ri, ra, session_id, recv_keys, role, replay))
            .map_err(|e| Error::Transport(format!("spawn recv: {e}")))?;
        drop(j); // detached recv thread; exits via the alive flag
        let sc = Arc::clone(&carrier);
        let si = Arc::clone(&inner);
        let sa = Arc::clone(&alive);
        let sw = Arc::clone(&waker);
        let j2 = thread::Builder::new()
            .name(format!("rl-send-{}", sid.as_u64()))
            .spawn(move || sender_loop(sc, si, rx_cmd, sa, sw, keys, role))
            .map_err(|e| Error::Transport(format!("spawn sender: {e}")))?;
        drop(j2); // detached sender thread; exits via the alive flag
        waker.notify(); // the pre-queued hello Ping must leave immediately
        Ok(Self {
            inner,
            tx_cmd,
            open_tcp_rx: Mutex::new(open_tcp_rx),
            alive,
            started_at: now,
        })
    }
    pub fn open_stream(&self) -> Result<Stream, Error> {
        let (tx, rx) = mpsc::channel();
        self.tx_cmd
            .send(SessionCommand::OpenStream { reply: tx })
            .map_err(|_| Error::Application("closed".into()))?;
        self.inner.lock().unwrap().waker.notify();
        rx.recv().map_err(|_| Error::Application("closed".into()))?
    }
    pub fn accept_open_tcp(&self) -> Result<(Stream, OpenTcpFrame), Error> {
        loop {
            if !self.is_alive() {
                return Err(Error::Application("session closed".into()));
            }
            match self
                .open_tcp_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_millis(100))
            {
                Ok((sid, otc)) => {
                    let mut g = self.inner.lock().unwrap();
                    let waker = Arc::clone(&g.waker);
                    if let Some(stream) = g
                        .streams
                        .get_mut(&sid)
                        .and_then(|ds| ds.claim(sid, waker, &self.inner))
                    {
                        return Ok((stream, otc));
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(Error::Application("closed".into()));
                }
            }
        }
    }
    pub fn session_id(&self) -> u64 {
        self.inner.lock().unwrap().session_id.as_u64()
    }
    pub fn role(&self) -> Role {
        self.inner.lock().unwrap().role
    }
    pub fn is_alive(&self) -> bool {
        self.alive.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub fn wait_ready(&self, timeout: Duration) -> Result<(), Error> {
        let deadline = Instant::now() + timeout;
        loop {
            if !self.is_alive() {
                return Err(Error::Application("session closed".into()));
            }
            if self.inner.lock().unwrap().stats.packets_recv > 0 {
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::Timeout("session readiness timed out".into()));
            }
            thread::sleep(Duration::from_millis(5).min(deadline.duration_since(now)));
        }
    }
    pub fn is_suspect(&self) -> bool {
        self.is_alive()
            && self
                .inner
                .lock()
                .unwrap()
                .first_unanswered_ping
                .is_some_and(|ping| ping.elapsed() >= SUSPECT_TIMEOUT)
    }
    pub fn stats(&self) -> SessionStats {
        let g = self.inner.lock().unwrap();
        let mut s = g.stats.clone();
        s.streams_open = g.streams.len() as u32;
        s.session_uptime_ms = self.started_at.elapsed().as_millis() as u64;
        s
    }
    pub fn metrics(&self) -> SessionMetrics {
        let g = self.inner.lock().unwrap();
        let now = Instant::now();
        let send_cap = g.config.windows.stream_send_window;
        let mut send_buf_total_bytes: u64 = 0;
        let mut recv_buf_total_bytes: u64 = 0;
        let mut streams_at_send_cap = 0u32;
        let mut streams_at_recv_cap = 0u32;
        for ds in g.streams.values() {
            let bytes: u64 = ds.send_buf.len() as u64;
            send_buf_total_bytes += bytes;
            let depth = ds.recv.0.lock().unwrap().buf.len() as u64;
            recv_buf_total_bytes += depth;
            if bytes >= send_cap {
                streams_at_send_cap += 1;
            }
            if depth >= STREAM_RECV_WINDOW {
                streams_at_recv_cap += 1;
            }
        }
        let mode_str = match g.config.mode {
            crate::config::TransportMode::LowLatency => "low-latency",
            crate::config::TransportMode::Balanced => "balanced",
            crate::config::TransportMode::Throughput => "throughput",
        };
        let role_str = match g.role {
            Role::Client => "client",
            Role::Server => "server",
        };
        SessionMetrics {
            session_id: g.session_id.as_u64(),
            role: role_str,
            transport_mode: mode_str,
            uptime_ms: self.started_at.elapsed().as_millis() as u64,
            alive: self.alive.load(std::sync::atomic::Ordering::Relaxed),
            shutdown_reason: g.shutdown_reason.as_str(),
            packets_sent: g.stats.packets_sent,
            packets_recv: g.stats.packets_recv,
            bytes_sent: g.stats.bytes_sent,
            bytes_recv: g.stats.bytes_recv,
            pings_sent: g.stats.pings_sent,
            pongs_recv: g.stats.pongs_recv,
            streams_open: g.streams.len() as u32,
            streams_total: g.stats.streams_total,
            last_recv_ago_ms: now.duration_since(g.last_recv).as_millis() as u64,
            last_send_ago_ms: now.duration_since(g.last_send).as_millis() as u64,
            last_ping_ago_ms: now.duration_since(g.last_ping_sent).as_millis() as u64,
            last_pong_ago_ms: now.duration_since(g.last_pong).as_millis() as u64,
            outgoing_depth: g.outgoing.len() as u64,
            outgoing_capacity: 512,
            send_buf_total_bytes,
            recv_buf_total_bytes,
            recv_capacity_per_stream: STREAM_RECV_WINDOW,
            streams_at_send_cap,
            streams_at_recv_cap,
        }
    }
    pub fn shutdown_reason(&self) -> ShutdownReason {
        self.inner.lock().unwrap().shutdown_reason
    }
    pub fn alive_flag(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.alive)
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.tx_cmd.send(SessionCommand::CloseSession);
    }
}

pub fn build_first_packet(psk: &[u8; 32]) -> Result<(SessionId, Vec<u8>), Error> {
    let sid = SessionId::generate();
    let keys = crypto::derive_keys(sid.as_bytes(), psk);
    let header = PacketHeader::new(sid.as_u64(), 1, false);
    let aad = header.to_bytes();
    let mut body = Vec::new();
    Frame::Ping(PingFrame {
        echo: rand::random(),
    })
    .encode_into(&mut body);
    let ct = crypto::encrypt(&keys.c2s, 1, &body, &aad)?;
    let mut wire = Vec::with_capacity(HEADER_LEN + ct.len());
    wire.extend_from_slice(&aad);
    wire.extend_from_slice(&ct);
    let mut m = crate::mask::HeaderMasker::first_flight(psk);
    m.apply(&mut wire[..HEADER_LEN]);
    Ok((sid, wire))
}

pub fn verify_psk(first_packet: &[u8], psk: [u8; 32]) -> Result<SessionId, Error> {
    let header = PacketHeader::parse(first_packet)?;
    let session_id = SessionId::from_u64(header.session_id);
    let keys = crypto::derive_keys(session_id.as_bytes(), &psk);
    let aad = &first_packet[..HEADER_LEN];
    match crypto::decrypt(
        &keys.c2s,
        header.packet_number,
        &first_packet[HEADER_LEN..],
        aad,
    ) {
        Ok(_) => Ok(session_id),
        Err(_) => Err(Error::Auth("RawLink authentication failed".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::{
        driver::{DROPPED_STALL_TIMEOUT, dispatch_frame, drain_stream_commands},
        packer::build_body_locked,
    };
    use crate::carrier::{LossPattern, SimCarrier, SimConfig};
    use crate::config::TransportMode;

    fn session() -> Session {
        let carrier = SimCarrier::new(SimConfig {
            loss: LossPattern::EveryNth(1),
            ..Default::default()
        });
        Session::connect_pre_shared(carrier, [0x42; 32], Config::default()).unwrap()
    }

    fn queue_data(g: &mut SessionInner, sid: StreamId, len: usize) {
        let ds = g.streams.get_mut(&sid).unwrap();
        ds.send_buf.resize(len, 0x5a);
        ds.next_offset = len as u64;
    }

    #[test]
    fn packet_fill_and_round_robin_continue_across_packets() {
        let session = session();
        let streams: Vec<_> = (0..8).map(|_| session.open_stream().unwrap()).collect();
        let mut g = session.inner.lock().unwrap();
        g.outgoing.clear();
        for stream in &streams {
            queue_data(&mut g, stream.stream_id, 65536);
        }
        let mut served = Vec::new();
        for _ in 0..2 {
            let packet = build_body_locked(&mut g, 65535, TransportMode::Balanced)
                .unwrap()
                .unwrap();
            assert_eq!(
                packet.body.len() - HEADER_LEN,
                65535 - HEADER_LEN - crate::config::AEAD_TAG_LEN
            );
            let (frames, _) =
                Frame::parse_many(&packet.body[HEADER_LEN..], MAX_FRAMES_PER_PACKET).unwrap();
            for frame in frames {
                if let Frame::Data(d) = frame {
                    assert!(d.payload.len() <= MAX_DATA_FRAME);
                    assert_eq!(
                        d.offset, 0,
                        "stream served twice before all streams got a turn"
                    );
                    served.push(d.stream_id);
                }
            }
        }
        served.sort_unstable();
        assert_eq!(
            served,
            streams.iter().map(|s| s.stream_id.0).collect::<Vec<_>>()
        );
    }

    #[test]
    fn absolute_credit_limits_data_and_stale_updates_do_not_shrink_it() {
        let session = session();
        let stream = session.open_stream().unwrap();
        let sid = stream.stream_id;
        let mut g = session.inner.lock().unwrap();
        g.outgoing.clear();
        queue_data(&mut g, sid, 64);
        g.streams.get_mut(&sid).unwrap().send_limit = 17;
        let packet = build_body_locked(&mut g, 65535, TransportMode::Balanced)
            .unwrap()
            .unwrap();
        let (frames, _) =
            Frame::parse_many(&packet.body[HEADER_LEN..], MAX_FRAMES_PER_PACKET).unwrap();
        assert!(matches!(&frames[..], [Frame::Data(d)] if d.offset == 0 && d.payload.len() == 17));
        assert!(
            build_body_locked(&mut g, 65535, TransportMode::Balanced)
                .unwrap()
                .is_none()
        );
        for limit in [32, 32, 20] {
            dispatch_frame(
                &mut g,
                Frame::MaxStreamData(MaxStreamDataFrame {
                    stream_id: sid.0,
                    limit,
                }),
            );
        }
        let packet = build_body_locked(&mut g, 65535, TransportMode::Balanced)
            .unwrap()
            .unwrap();
        let (frames, _) =
            Frame::parse_many(&packet.body[HEADER_LEN..], MAX_FRAMES_PER_PACKET).unwrap();
        assert!(matches!(&frames[..], [Frame::Data(d)] if d.offset == 17 && d.payload.len() == 15));
    }

    #[test]
    fn data_exceeding_receive_credit_resets_only_offending_stream() {
        let session = session();
        let stream = session.open_stream().unwrap();
        let sibling = session.open_stream().unwrap();
        let mut g = session.inner.lock().unwrap();
        g.streams.get_mut(&stream.stream_id).unwrap().recv_limit = 3;
        dispatch_frame(
            &mut g,
            Frame::Data(DataFrame {
                stream_id: stream.stream_id.0,
                offset: 0,
                payload: vec![0; 4],
            }),
        );
        assert!(!g.streams.contains_key(&stream.stream_id));
        assert!(g.streams.contains_key(&sibling.stream_id));
    }

    #[test]
    fn out_of_order_data_resets_the_stream() {
        let session = session();
        let stream = session.open_stream().unwrap();
        let sid = stream.stream_id;
        let mut g = session.inner.lock().unwrap();
        dispatch_frame(
            &mut g,
            Frame::Data(DataFrame {
                stream_id: sid.0,
                offset: 1,
                payload: vec![42],
            }),
        );
        assert!(!g.streams.contains_key(&sid));
        assert!(matches!(
            g.outgoing.back(),
            Some(Frame::ResetStream(r)) if r.code == 2
        ));
    }

    #[test]
    fn local_drop_resets_stream_blocked_on_credit() {
        let session = session();
        let stream = session.open_stream().unwrap();
        let sid = stream.stream_id;
        {
            let mut g = session.inner.lock().unwrap();
            let ds = g.streams.get_mut(&sid).unwrap();
            ds.send_buf.resize(1024, 0x5a);
            ds.send_offset = ds.send_limit;
        }
        drop(stream);
        drain_stream_commands(&session.inner);
        {
            let mut g = session.inner.lock().unwrap();
            assert!(g.streams.contains_key(&sid));
            assert!(!g.outgoing.iter().any(|f| matches!(
                f,
                Frame::ResetStream(r) if r.stream_id == sid.0
            )));
            g.streams.get_mut(&sid).unwrap().credit_stalled_since =
                Some(Instant::now() - DROPPED_STALL_TIMEOUT);
        }
        drain_stream_commands(&session.inner);
        let g = session.inner.lock().unwrap();
        assert!(!g.streams.contains_key(&sid));
        assert!(g.outgoing.iter().any(|f| matches!(
            f,
            Frame::ResetStream(r) if r.stream_id == sid.0
        )));
    }

    #[test]
    fn connection_close_requests_peer_shutdown() {
        let session = session();
        let mut g = session.inner.lock().unwrap();
        assert!(dispatch_frame(
            &mut g,
            Frame::ConnectionClose(ConnectionCloseFrame {
                code: 0,
                reason: "done".into(),
            }),
        ));
        assert!(g.closing);
        assert_eq!(g.shutdown_reason, ShutdownReason::PeerShutdown);
    }

    #[test]
    fn readiness_and_suspect_state_are_observable() {
        let session = session();
        assert!(matches!(
            session.wait_ready(Duration::from_millis(10)),
            Err(Error::Timeout(_))
        ));
        {
            let mut g = session.inner.lock().unwrap();
            g.stats.packets_recv = 1;
            g.first_unanswered_ping = Some(Instant::now() - SUSPECT_TIMEOUT);
        }
        assert!(session.wait_ready(Duration::ZERO).is_ok());
        assert!(session.is_suspect());
        session.inner.lock().unwrap().first_unanswered_ping = None;
        assert!(!session.is_suspect());
    }

    #[test]
    fn control_frames_limit_bulk_data_in_the_same_packet() {
        let session = session();
        let stream = session.open_stream().unwrap();
        let sid = stream.stream_id;
        let mut g = session.inner.lock().unwrap();
        g.outgoing.clear();
        queue_data(&mut g, sid, 65536);
        g.outgoing.push_back(Frame::Ping(PingFrame { echo: 7 }));
        let packet = build_body_locked(&mut g, 65535, TransportMode::Balanced)
            .unwrap()
            .unwrap();
        let (frames, _) =
            Frame::parse_many(&packet.body[HEADER_LEN..], MAX_FRAMES_PER_PACKET).unwrap();
        assert!(frames.iter().any(|f| matches!(f, Frame::Ping(_))));
        let data_len: usize = frames
            .iter()
            .map(|f| match f {
                Frame::Data(d) => d.payload.len(),
                _ => 0,
            })
            .sum();
        assert!(data_len > 0 && data_len <= 4 * 1024);

        let packet = build_body_locked(&mut g, 65535, TransportMode::Balanced)
            .unwrap()
            .unwrap();
        let (frames, _) =
            Frame::parse_many(&packet.body[HEADER_LEN..], MAX_FRAMES_PER_PACKET).unwrap();
        let data_len: usize = frames
            .iter()
            .map(|f| match f {
                Frame::Data(d) => d.payload.len(),
                _ => 0,
            })
            .sum();
        assert!(data_len > 4 * 1024);
    }

    #[test]
    fn tiny_pending_data_is_coalesced_and_accounted() {
        let session = session();
        let stream = session.open_stream().unwrap();
        let sid = stream.stream_id;
        {
            let mut g = session.inner.lock().unwrap();
            for offset in 0..4096 {
                dispatch_frame(
                    &mut g,
                    Frame::Data(DataFrame {
                        stream_id: sid.0,
                        offset,
                        payload: vec![(offset % 251) as u8],
                    }),
                );
            }
            assert_eq!(g.streams[&sid].recv.0.lock().unwrap().buf.len(), 4096);
        }
        assert_eq!(
            stream.read().unwrap(),
            (0..4096).map(|i| (i % 251) as u8).collect::<Vec<_>>()
        );
        assert_eq!(session.metrics().recv_buf_total_bytes, 0);
    }

    #[test]
    fn response_wait_preserves_data_and_fin() {
        let session = session();
        let stream = session.open_stream().unwrap();
        let stream_id = stream.stream_id.0;
        {
            let mut g = session.inner.lock().unwrap();
            dispatch_frame(
                &mut g,
                Frame::Data(DataFrame {
                    stream_id,
                    offset: 0,
                    payload: vec![42],
                }),
            );
            dispatch_frame(
                &mut g,
                Frame::OpenTcpResponse(OpenTcpResponseFrame {
                    stream_id,
                    status: 0,
                    reason: String::new(),
                }),
            );
            dispatch_frame(
                &mut g,
                Frame::CloseStream(CloseStreamFrame {
                    stream_id,
                    final_offset: 1,
                }),
            );
            dispatch_frame(
                &mut g,
                Frame::ResetStream(ResetStreamFrame {
                    stream_id,
                    code: 0,
                    final_offset: 1,
                }),
            );
        }
        assert_eq!(stream.wait_for_open_tcp_response().unwrap().status, 0);
        assert_eq!(stream.read().unwrap(), [42]);
        assert!(stream.read().unwrap().is_empty());
    }
    #[test]
    fn credit_frame_round_trip_and_length_validation() {
        let frame = Frame::MaxStreamData(MaxStreamDataFrame {
            stream_id: 123,
            limit: u64::MAX,
        });
        let encoded = frame.encode();
        assert_eq!(encoded.len(), frame.encoded_len());
        assert_eq!(Frame::parse(&encoded).unwrap(), (frame, encoded.len()));
        assert!(Frame::parse(&[2, 0, 0]).is_err());
    }

    #[test]
    fn pre_flow_control_protocol_versions_are_rejected() {
        let mut header = PacketHeader::new(1, 1, false).to_bytes();
        assert!(PacketHeader::parse(&header).is_ok());
        for version in 0..4 {
            header[0] = version << 4;
            assert!(PacketHeader::parse(&header).is_err());
        }
    }
}
