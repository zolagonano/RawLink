use crate::carrier::pacing::UploadPacer;
use crate::carrier::{Carrier, CarrierAddress};
use crate::error::{CarrierError, Error};
use crate::mask::{ClientRecvMasker, ClientSendMasker, ServerRecvMasker, ServerSendMasker};
use crate::obfs::{self, ObfsMode};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const TCP_MTU: usize = 65535;
/// Outbound TCP connect timeout — without it a black-holed address parks
/// the calling thread for the OS default (~130s) and stalls the client
/// reconnection manager or a server-side dial.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DATA_READ_TIMEOUT: Duration = Duration::from_millis(5);
const DATA_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Stack buffer for the length-prefixed single write. A max-size packet
/// is 2 + 65535 bytes; writing prefix and payload as ONE syscall avoids
/// a stray 2-byte segment per packet (extra skb + delayed-ACK interaction
/// with TCP_NODELAY).
const WRITE_BUF: usize = 65537;

/// Room for a complete maximum-size frame, including the length prefix.
const RECV_CHUNK: usize = TCP_MTU + 2;

fn tune_socket(s: &TcpStream) {
    // SOCKET BUFFERS: deliberately NOT set. Explicit SO_RCVBUF/SO_SNDBUF is
    // silently clamped to net.core.rmem_max/wmem_max on stock kernels AND
    // locks the buffer, disabling TCP autotuning — a clamped receive window
    // collapses multi-stream throughput. The kernel's autotuning adapts to
    // the real path and is strictly better. TCP_NODELAY (set by the caller)
    // plus autotuning is the correct combination for a tunnel like this.
    let _ = s;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpAddr(pub SocketAddr);
impl CarrierAddress for TcpAddr {}

/// Read directly into reusable storage. Compact only when full.
struct ReadBuffer {
    buf: Vec<u8>,
    pos: usize,
    end: usize,
}
impl ReadBuffer {
    fn new() -> Self {
        Self {
            buf: vec![0; RECV_CHUNK],
            pos: 0,
            end: 0,
        }
    }
    fn available(&self) -> usize {
        self.end - self.pos
    }
    fn read_space(&mut self) -> &mut [u8] {
        if self.end == self.buf.len() {
            self.buf.copy_within(self.pos..self.end, 0);
            self.end -= self.pos;
            self.pos = 0;
        }
        &mut self.buf[self.end..]
    }
    /// Extract the next length-prefixed packet if fully buffered.
    fn take_packet(&mut self, mtu: usize) -> Result<Option<Vec<u8>>, Error> {
        if self.available() < 2 {
            return Ok(None);
        }
        let len = u16::from_le_bytes([self.buf[self.pos], self.buf[self.pos + 1]]) as usize;
        if len > mtu {
            return Err(Error::Carrier(CarrierError::new(
                "tcp",
                "recv",
                format!("declared len {len} > MTU"),
            )));
        }
        if self.available() < 2 + len {
            return Ok(None);
        }
        let pkt = self.buf[self.pos + 2..self.pos + 2 + len].to_vec();
        self.pos += 2 + len;
        if self.pos == self.end {
            self.end = 0;
            self.pos = 0;
        }
        Ok(Some(pkt))
    }
}

/// Packet-header masks (see `mask.rs`): every packet's 17-byte header is
/// XOR-masked before it goes on the wire, keyed by PSK + session id +
/// direction. The SERVER side learns the session id lazily off the first
/// received packet (shared cell), the CLIENT side knows it from dial().
pub(crate) enum SendMask {
    Client(ClientSendMasker),
    Server(ServerSendMasker),
}
impl SendMask {
    fn apply(&mut self, header: &mut [u8]) -> Result<(), Error> {
        match self {
            Self::Client(m) => {
                m.apply(header);
                Ok(())
            }
            Self::Server(m) => m.apply(header),
        }
    }
}
pub(crate) enum RecvMask {
    Client(ClientRecvMasker),
    Server(ServerRecvMasker),
}
impl RecvMask {
    fn apply(&mut self, header: &mut [u8]) {
        match self {
            Self::Client(m) => m.apply(header),
            Self::Server(m) => m.apply(header),
        }
    }
}

/// Read half of the underlying byte stream. `Plain` is the historical
/// path (unchanged semantics); `Obfs` decodes masked frames and
/// yields the SAME `[u16 len][packet]` byte stream to the ReadBuffer, so
/// everything above this layer is identical in all modes.
pub(crate) enum StreamReadHalf {
    Plain(TcpStream, RecvMask),
    Obfs(Box<obfs::ObfReadHalf>, RecvMask),
}
impl StreamReadHalf {
    fn socket(&self) -> &TcpStream {
        match self {
            Self::Plain(s, _) => s,
            Self::Obfs(o, _) => o.socket(),
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s, _) => s.read(buf),
            Self::Obfs(o, _) => o.read(buf),
        }
    }
    /// Unmask one extracted packet header.
    fn unmask(&mut self, header: &mut [u8]) {
        match self {
            Self::Plain(_, m) | Self::Obfs(_, m) => m.apply(header),
        }
    }
}

/// Write half. `Plain` writes the historical `[u16 len][pkt]` framing;
/// `Obfs` replaces it on the wire with masked framing and re-adds the
/// prefix on the receive side.
pub(crate) enum StreamWriteHalf {
    Plain(TcpStream, SendMask, Option<Arc<UploadPacer>>),
    Obfs(Box<obfs::ObfWriteHalf>, SendMask),
}
impl StreamWriteHalf {
    fn write_frame(&mut self, pkt: &[u8]) -> std::io::Result<()> {
        // The packet header is masked first (in a scratch copy — the
        // caller's packet is immutable). Plain mode folds this into its
        // single stack-copy write; obfs modes use the two-slice frame API.
        debug_assert!(pkt.len() >= crate::config::HEADER_LEN);
        match self {
            Self::Plain(s, mask, pacer) => {
                // ONE write syscall for any packet size: prefix + payload
                // leave together, so no stray 2-byte segment rides in front
                // of every packet (an extra skb per packet and a delayed-ACK
                // interaction under TCP_NODELAY).
                debug_assert!(pkt.len() + 2 <= WRITE_BUF);
                let mut buf = [0u8; WRITE_BUF];
                buf[..2].copy_from_slice(&(pkt.len() as u16).to_le_bytes());
                buf[2..2 + pkt.len()].copy_from_slice(pkt);
                if let Err(e) = mask.apply(&mut buf[2..2 + crate::config::HEADER_LEN]) {
                    return Err(io_error(e));
                }
                match pacer {
                    Some(pacer) => pacer.write_all(s, &buf[..2 + pkt.len()], None),
                    None => s.write_all(&buf[..2 + pkt.len()]),
                }
            }
            Self::Obfs(o, mask) => {
                let mut hdr = [0u8; crate::config::HEADER_LEN];
                hdr.copy_from_slice(&pkt[..crate::config::HEADER_LEN]);
                if let Err(e) = mask.apply(&mut hdr) {
                    return Err(io_error(e));
                }
                o.write_frame2(&hdr, &pkt[crate::config::HEADER_LEN..])
            }
        }
    }
    fn maybe_send_dummy(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(..) => Ok(()),
            Self::Obfs(o, _) => o.maybe_send_dummy(),
        }
    }
}

/// Map a library error into an io error with the right flavor.
fn io_error(e: Error) -> std::io::Error {
    std::io::Error::other(format!("{e}"))
}

pub struct TcpCarrier {
    /// Separate mutexes for read and write halves: with a single
    /// `Mutex<TcpStream>`, the writer's write_all() can block (up to the 30s
    /// SO_SNDTIMEO) holding the lock, preventing the recv_loop from calling
    /// read() — a bilateral deadlock under heavy traffic. try_clone() gives
    /// two independent handles to the same full-duplex socket.
    read_stream: Mutex<StreamReadHalf>,
    write_stream: Mutex<StreamWriteHalf>,
    local: TcpAddr,
    remote: TcpAddr,
    mtu: usize,
    send_mtu: std::sync::atomic::AtomicUsize,
    read_buf: Mutex<ReadBuffer>,
    eof: std::sync::atomic::AtomicBool,
}

impl TcpCarrier {
    /// Install before starting the session, so the first data packet is paced.
    /// Handshake flights are deliberately unchanged.
    pub(crate) fn set_upload_pacer(&self, pacer: Option<Arc<UploadPacer>>) {
        self.send_mtu.store(
            pacer.as_ref().map_or(TCP_MTU, |pacer| pacer.packet_size()),
            std::sync::atomic::Ordering::Relaxed,
        );
        match &mut *self.write_stream.lock().unwrap() {
            StreamWriteHalf::Plain(_, _, current) => *current = pacer,
            StreamWriteHalf::Obfs(writer, _) => writer.set_upload_pacer(pacer),
        }
    }
    /// Plain connect with header masking. `sid` is the session id the
    /// session above WILL use (the mask keys depend on it — the client
    /// generates the id before dialing; see `client::dial`).
    pub fn connect(remote: SocketAddr, psk: &[u8; 32], sid: &[u8; 8]) -> Result<Self, Error> {
        let s = TcpStream::connect_timeout(&remote, CONNECT_TIMEOUT).map_err(|e| {
            Error::Carrier(CarrierError::new(
                "tcp",
                "connect",
                format!("TCP connect to {remote} failed: {e}"),
            ))
        })?;
        self_from_connected(s, remote, *psk, None, Some(*sid), None)
    }
    /// Connect with the obfuscation layer enabled (client role).
    pub fn connect_obfs(
        remote: SocketAddr,
        psk: &[u8; 32],
        sid: &[u8; 8],
        mode: &ObfsMode,
    ) -> Result<Self, Error> {
        let s = TcpStream::connect_timeout(&remote, CONNECT_TIMEOUT).map_err(|e| {
            Error::Carrier(CarrierError::new(
                "tcp",
                "connect",
                format!("TCP connect to {remote} failed: {e}"),
            ))
        })?;
        self_from_connected(s, remote, *psk, Some(mode.clone()), Some(*sid), None)
    }
    /// Connect with the SSH-mimicry layer and post-NEWKEYS early data:
    /// `early` is the first-flight-masked RawLink hello that rides the
    /// client's NEWKEYS flight (one RTT after the emulated DH exchange —
    /// the earliest point a real SSH client could send data).
    pub fn connect_obfs_ssh_early(
        remote: SocketAddr,
        psk: &[u8; 32],
        cfg: &crate::obfs_ssh::SshObfsConfig,
        early: &[u8],
        sid: &[u8; 8],
    ) -> Result<Self, Error> {
        let s = TcpStream::connect_timeout(&remote, CONNECT_TIMEOUT).map_err(|e| {
            Error::Carrier(CarrierError::new(
                "tcp",
                "connect",
                format!("TCP connect to {remote} failed: {e}"),
            ))
        })?;
        self_from_connected(
            s,
            remote,
            *psk,
            Some(ObfsMode::Ssh(cfg.clone())),
            Some(*sid),
            Some(early.to_vec()),
        )
    }
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote.0
    }
    fn mark_eof(&self) {
        self.eof.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn finish_write(
        &self,
        op: &'static str,
        started: Instant,
        result: std::io::Result<()>,
    ) -> Result<(), Error> {
        result.map_err(|e| {
            use std::io::ErrorKind as K;
            let detail = match e.kind() {
                K::TimedOut | K::WouldBlock => {
                    self.mark_eof();
                    format!("write stalled for {:?}: {e}", started.elapsed())
                }
                K::BrokenPipe | K::ConnectionReset | K::ConnectionAborted | K::NotConnected => {
                    self.mark_eof();
                    e.to_string()
                }
                _ => e.to_string(),
            };
            Error::Carrier(CarrierError::new("tcp", op, detail))
        })
    }
}

/// Shared constructor body for every connect/accept path. `client_ctx`
/// (PSK + session id) is present for CLIENT dials — the server side learns
/// the session id lazily off the first received packet (see `mask.rs`).
fn self_from_connected(
    s: TcpStream,
    remote: SocketAddr,
    psk: [u8; 32],
    obfs: Option<ObfsMode>,
    client_sid: Option<[u8; 8]>,
    early: Option<Vec<u8>>,
) -> Result<TcpCarrier, Error> {
    let local = s
        .local_addr()
        .map_err(|e| Error::Carrier(CarrierError::new("tcp", "local_addr", format!("{e}"))))?;
    s.set_nodelay(true).ok();
    // Deep kernel buffers FIRST — the whole pipeline's throughput
    // depends on how much data can be in flight while the receiver's
    // event loop is between polls.
    tune_socket(&s);
    // ---- header masks ----
    let (send_mask, recv_mask) = match client_sid {
        Some(sid) => (
            if early.is_some() {
                SendMask::Client(ClientSendMasker::new_preamble(&psk, &sid))
            } else {
                SendMask::Client(ClientSendMasker::new(&psk, &sid))
            },
            RecvMask::Client(ClientRecvMasker::new(&psk, &sid)),
        ),
        None => {
            let sid_cell: std::sync::Arc<std::sync::Mutex<Option<[u8; 8]>>> =
                std::sync::Arc::new(std::sync::Mutex::new(None));
            (
                SendMask::Server(ServerSendMasker::new(&psk, sid_cell.clone())),
                RecvMask::Server(ServerRecvMasker::new(&psk, sid_cell)),
            )
        }
    };
    let (read_half, write_half) = match obfs {
        None => {
            let write_stream = s
                .try_clone()
                .map_err(|e| Error::Carrier(CarrierError::new("tcp", "clone", format!("{e}"))))?;
            (
                StreamReadHalf::Plain(s, recv_mask),
                StreamWriteHalf::Plain(write_stream, send_mask, None),
            )
        }
        Some(mode) => {
            // The obfs handshake runs with its own deadlines.
            match mode {
                ObfsMode::Rand(cfg) => {
                    let (rh, wh) = if client_sid.is_some() {
                        obfs::client_handshake(s, &psk, &cfg)?
                    } else {
                        obfs::server_handshake(s, &psk, &cfg)?
                    };
                    (
                        StreamReadHalf::Obfs(Box::new(rh), recv_mask),
                        StreamWriteHalf::Obfs(Box::new(wh), send_mask),
                    )
                }
                // The SSH mode's data phase IS the rand codec (masked
                // framing) with keys derived from the emulated DH exchange —
                // on the wire: uniform random bytes, i.e. encrypted SSH.
                ObfsMode::Ssh(cfg) => {
                    let (rh, wh) = if client_sid.is_some() {
                        crate::obfs_ssh::client_handshake(s, &psk, &cfg, early.as_deref())?
                    } else {
                        crate::obfs_ssh::server_handshake(s, &psk, &cfg)?
                    };
                    (
                        StreamReadHalf::Obfs(Box::new(rh), recv_mask),
                        StreamWriteHalf::Obfs(Box::new(wh), send_mask),
                    )
                }
            }
        }
    };
    // Both halves share the same socket options. Set the data timeouts
    // after the handshake so it cannot leave its shorter write limit behind.
    let socket = read_half.socket();
    socket
        .set_read_timeout(Some(DATA_READ_TIMEOUT))
        .and_then(|()| socket.set_write_timeout(Some(DATA_WRITE_TIMEOUT)))
        .map_err(|e| {
            Error::Carrier(CarrierError::new("tcp", "set data timeouts", e.to_string()))
        })?;
    Ok(TcpCarrier {
        read_stream: Mutex::new(read_half),
        write_stream: Mutex::new(write_half),
        local: TcpAddr(local),
        remote: TcpAddr(remote),
        mtu: TCP_MTU,
        send_mtu: std::sync::atomic::AtomicUsize::new(TCP_MTU),
        read_buf: Mutex::new(ReadBuffer::new()),
        eof: std::sync::atomic::AtomicBool::new(false),
    })
}

impl Carrier for TcpCarrier {
    type Address = TcpAddr;

    fn send(&self, _dst: TcpAddr, pkt: &[u8]) -> Result<(), Error> {
        if self.eof.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(Error::Carrier(CarrierError::new(
                "tcp",
                "send",
                "EOF: peer closed connection",
            )));
        }
        if pkt.len() > self.mtu {
            return Err(Error::Carrier(CarrierError::new(
                "tcp",
                "send",
                format!("pkt too large: {}", pkt.len()),
            )));
        }
        // Use write_stream (separate from read_stream) so the recv_loop
        // can read concurrently even when we're blocked on write_all.
        let started = Instant::now();
        let result = self.write_stream.lock().unwrap().write_frame(pkt);
        self.finish_write("write", started, result)
    }
    fn recv(&self) -> Result<Option<(TcpAddr, Vec<u8>)>, Error> {
        if self.eof.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(Error::Carrier(CarrierError::new(
                "tcp",
                "read",
                "EOF: peer closed connection",
            )));
        }
        let mut rb = self.read_buf.lock().unwrap();
        loop {
            if let Some(mut pkt) = rb.take_packet(self.mtu)? {
                // Unmask the packet header (position-based, see mask.rs).
                if pkt.len() >= crate::config::HEADER_LEN {
                    self.read_stream
                        .lock()
                        .unwrap()
                        .unmask(&mut pkt[..crate::config::HEADER_LEN]);
                }
                return Ok(Some((self.remote, pkt)));
            }
            // Use read_stream (separate from write_stream) so the
            // writer's write_all doesn't block us.
            let read_res = self.read_stream.lock().unwrap().read(rb.read_space());
            match read_res {
                Ok(0) => {
                    self.mark_eof();
                    return Err(Error::Carrier(CarrierError::new(
                        "tcp",
                        "read",
                        "EOF: peer closed connection",
                    )));
                }
                Ok(n) => rb.end += n,
                Err(e) => match e.kind() {
                    std::io::ErrorKind::Interrupted => continue,
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                        return Ok(None);
                    }
                    std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::NotConnected => {
                        return Err(Error::Carrier(CarrierError::new(
                            "tcp",
                            "read",
                            format!("{e}"),
                        )));
                    }
                    _ => {
                        return Err(Error::Carrier(CarrierError::new(
                            "tcp",
                            "read",
                            format!("{e}"),
                        )));
                    }
                },
            }
        }
    }
    fn mtu(&self) -> usize {
        self.mtu
    }
    fn send_mtu(&self) -> usize {
        self.send_mtu.load(std::sync::atomic::Ordering::Relaxed)
    }
    fn local_addr(&self) -> TcpAddr {
        self.local
    }

    /// Writer-idle tick (~every 100ms with an empty send queue): dummy cover
    /// frames + coalescing tail flush, on the WRITER thread where blocking
    /// is safe. Runs under the full write lock — the only competitors are
    /// send() on this same thread, so the lock is uncontended.
    ///
    /// (The recv thread performs NO socket writes, by design: a blocked
    /// recv thread stops reading, which under bidirectional backpressure
    /// deadlocks both peers — the class the separate read/write mutexes
    /// exist to prevent. A writer blocking on write_all is ordinary TCP
    /// backpressure and is safe.)
    fn idle_tick(&self) -> Result<(), Error> {
        let started = Instant::now();
        let result = self.write_stream.lock().unwrap().maybe_send_dummy();
        self.finish_write("idle_tick", started, result)
    }
}

pub struct TcpListenerCarrier {
    listener: TcpListener,
    local: TcpAddr,
    /// PSK used for the header masks on every accepted connection (and
    /// by the obfs handshake when enabled).
    psk: [u8; 32],
    /// When set, every accepted connection must complete the obfs
    /// handshake (server role) before becoming a carrier. Mismatched
    /// peers (plain clients, scanners, probes) get the mode's uniform
    /// probe response (rand: 40 random bytes; ssh: an sshd-style
    /// banner+KEXINIT then close) and are dropped.
    obfs: Option<ObfsMode>,
}
impl TcpListenerCarrier {
    /// Plain bind with header masking (the PSK feeds the mask keys).
    pub fn bind(addr: SocketAddr, psk: &[u8; 32]) -> Result<Self, Error> {
        Self::bind_inner(addr, (*psk, None))
    }
    /// Bind with the obfuscation layer required for all incoming
    /// connections. `psk` is the same pre-shared key the session uses;
    /// the obfs handshake keys are derived from it (domain-separated
    /// labels, see obfs::obfs_prk / obfs_ssh::ssh_prk).
    pub fn bind_obfs(addr: SocketAddr, psk: &[u8; 32], mode: &ObfsMode) -> Result<Self, Error> {
        match mode {
            ObfsMode::Rand(cfg) => cfg.validate()?,
            ObfsMode::Ssh(cfg) => cfg.validate()?,
        }
        Self::bind_inner(addr, (*psk, Some(mode.clone())))
    }
    fn bind_inner(addr: SocketAddr, args: ([u8; 32], Option<ObfsMode>)) -> Result<Self, Error> {
        let l = TcpListener::bind(addr).map_err(|e| {
            Error::Carrier(CarrierError::new(
                "tcp",
                "bind",
                format!("bind to {addr} failed: {e}"),
            ))
        })?;
        let local = l.local_addr().map_err(|e| {
            Error::Carrier(CarrierError::new("tcp", "bind", format!("local_addr: {e}")))
        })?;
        let (psk, obfs) = args;
        Ok(Self {
            listener: l,
            local: TcpAddr(local),
            psk,
            obfs,
        })
    }
    pub fn accept(&self) -> Result<TcpCarrier, Error> {
        let (s, _peer) = self
            .listener
            .accept()
            .map_err(|e| Error::Carrier(CarrierError::new("tcp", "accept", format!("{e}"))))?;
        let remote = s
            .peer_addr()
            .map_err(|e| Error::Carrier(CarrierError::new("tcp", "peer_addr", format!("{e}"))))?;
        let obfs = self.obfs.clone();
        self_from_connected(s, remote, self.psk, obfs, None, None)
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.local.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_prefix_then_maximum_frame() {
        let mut rb = ReadBuffer::new();
        let dst = rb.read_space();
        dst[..2].copy_from_slice(&65534u16.to_le_bytes());
        dst[65536] = 0xff;
        rb.end = RECV_CHUNK;
        assert_eq!(rb.take_packet(TCP_MTU).unwrap().unwrap().len(), 65534);
        assert!(rb.take_packet(TCP_MTU).unwrap().is_none());
        let dst = rb.read_space();
        dst[0] = 0xff;
        dst[1..].fill(42);
        rb.end += 1 + TCP_MTU;
        assert_eq!(rb.take_packet(TCP_MTU).unwrap().unwrap(), vec![42; TCP_MTU]);
        assert_eq!(rb.available(), 0);
    }

    fn receive(carrier: &TcpCarrier) -> Vec<u8> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(Instant::now() < deadline, "carrier receive timed out");
            if let Some((_, bytes)) = carrier.recv().unwrap() {
                return bytes;
            }
        }
    }

    #[test]
    fn upload_pacing_preserves_all_wire_modes_and_does_not_block_receiving() {
        let psk = [0x42; 32];
        let sid = 1234u64;
        for mode in [
            None,
            Some(ObfsMode::Rand(obfs::ObfsConfig::default())),
            Some(ObfsMode::Ssh(crate::obfs_ssh::SshObfsConfig::default())),
        ] {
            let listener = match &mode {
                None => TcpListenerCarrier::bind("127.0.0.1:0".parse().unwrap(), &psk),
                Some(mode) => {
                    TcpListenerCarrier::bind_obfs("127.0.0.1:0".parse().unwrap(), &psk, mode)
                }
            }
            .unwrap();
            let addr = listener.local_addr();
            let accept = std::thread::spawn(move || listener.accept().unwrap());
            let client = match &mode {
                None => TcpCarrier::connect(addr, &psk, &sid.to_le_bytes()),
                Some(mode) => TcpCarrier::connect_obfs(addr, &psk, &sid.to_le_bytes(), mode),
            }
            .unwrap();
            let server = accept.join().unwrap();
            assert_eq!(client.send_mtu(), TCP_MTU);
            client.set_upload_pacer(Some(Arc::new(UploadPacer::new(
                std::num::NonZeroU64::new(32_000).unwrap(),
            ))));
            assert_eq!(client.send_mtu(), crate::config::MIN_MTU);
            assert_eq!(client.mtu(), TCP_MTU, "pacing must not shrink receive MTU");
            let header = crate::packet::PacketHeader::new(sid, 1, false)
                .to_bytes()
                .to_vec();
            client.send(client.local_addr(), &header).unwrap();
            assert_eq!(receive(&server), header);

            let client = Arc::new(client);
            let sending = Arc::clone(&client);
            let mut data = header.clone();
            data.extend((0..64_000).map(|i| (i % 251) as u8));
            let expected = data.clone();
            let start = Instant::now();
            let sender =
                std::thread::spawn(move || sending.send(sending.local_addr(), &data).unwrap());
            std::thread::sleep(Duration::from_millis(20));
            // A large unpaced response must remain readable during a paced
            // upload, including when it exceeds the sender's smaller budget.
            server.send(server.local_addr(), &expected).unwrap();
            let read_start = Instant::now();
            assert_eq!(receive(&client), expected);
            assert!(
                read_start.elapsed() < Duration::from_secs(1),
                "paced writer blocked receiving"
            );
            assert!(
                !sender.is_finished(),
                "paced upload finished before receive check"
            );
            sender.join().unwrap();
            assert!(start.elapsed() >= Duration::from_millis(1900));
            assert_eq!(receive(&server), expected);
            client.set_upload_pacer(None);
            assert_eq!(client.send_mtu(), TCP_MTU);
        }
    }

    #[test]
    fn obfs_handshake_restores_socket_data_timeouts() {
        let psk = [0x42; 32];
        for mode in [
            ObfsMode::Rand(obfs::ObfsConfig::default()),
            ObfsMode::Ssh(crate::obfs_ssh::SshObfsConfig::default()),
        ] {
            let listener =
                TcpListenerCarrier::bind_obfs("127.0.0.1:0".parse().unwrap(), &psk, &mode).unwrap();
            let addr = listener.local_addr();
            let accept = std::thread::spawn(move || listener.accept().unwrap());
            let client = TcpCarrier::connect_obfs(addr, &psk, &[0; 8], &mode).unwrap();
            let server = accept.join().unwrap();

            for carrier in [client, server] {
                let read = carrier.read_stream.lock().unwrap();
                assert_eq!(
                    read.socket().read_timeout().unwrap(),
                    Some(DATA_READ_TIMEOUT)
                );
                assert_eq!(
                    read.socket().write_timeout().unwrap(),
                    Some(DATA_WRITE_TIMEOUT)
                );
            }
        }
    }
}
