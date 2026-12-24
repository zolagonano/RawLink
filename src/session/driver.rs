//! The receiver never writes to the carrier. Only the sender can block on writes.
use super::packer::pack_one;
use super::*;
const PING_MIN: Duration = Duration::from_millis(1200);
const PING_MAX: Duration = Duration::from_millis(3600);

pub(super) fn jittered_ping_interval() -> Duration {
    let lo = PING_MIN.as_millis() as u64;
    let hi = PING_MAX.as_millis() as u64;
    Duration::from_millis(lo + (rand::RngCore::next_u64(&mut rand::rng()) % (hi - lo + 1)))
}
const PONG_TIMEOUT: Duration = Duration::from_secs(30);

const SEND_IDLE_TICK: Duration = Duration::from_millis(100);

const MAX_PACKS_PER_WAKE: usize = 8;

pub struct SendWaker {
    flag: Mutex<bool>,
    cv: Condvar,
}
impl SendWaker {
    pub(super) fn new() -> Self {
        Self {
            flag: Mutex::new(false),
            cv: Condvar::new(),
        }
    }
    pub fn notify(&self) {
        let mut f = self.flag.lock().unwrap();
        *f = true;
        self.cv.notify_one();
    }
    fn wait(&self, timeout: Duration) {
        let mut f = self.flag.lock().unwrap();
        if !*f {
            let (guard, _) = self.cv.wait_timeout(f, timeout).unwrap();
            f = guard;
        }
        *f = false;
    }
}

fn signal_shutdown(
    inner: &Arc<Mutex<SessionInner>>,
    alive: &Arc<std::sync::atomic::AtomicBool>,
    reason: ShutdownReason,
) {
    alive.store(false, std::sync::atomic::Ordering::Relaxed);
    let mut g = inner.lock().unwrap();
    g.closing = true;
    if g.shutdown_reason == ShutdownReason::None {
        g.shutdown_reason = reason;
    }
    log::warn!(
        "session={} closing reason={} role={} uptime_ms={} streams_open={} packets_sent={} packets_recv={} bytes_sent={} bytes_recv={}",
        g.session_id.as_u64(),
        g.shutdown_reason.as_str(),
        match g.role {
            Role::Client => "client",
            Role::Server => "server",
        },
        g.stats.session_uptime_ms,
        g.streams.len(),
        g.stats.packets_sent,
        g.stats.packets_recv,
        g.stats.bytes_sent,
        g.stats.bytes_recv,
    );
    let drained = std::mem::take(&mut g.streams);
    drop(g); // release lock before doing anything else
    for (_, ds) in drained {
        ds.finish(RecvStatus::SessionClosed);
        ds.shutdown_socket();
    }
}

pub(super) fn recv_loop<C: Carrier>(
    carrier: Arc<C>,
    inner: Arc<Mutex<SessionInner>>,
    alive: Arc<std::sync::atomic::AtomicBool>,
    session_id: u64,
    keys: Arc<TrafficKeySet>,
    role: Role,
    mut replay: ReplayWindow,
) {
    let key = keys.for_dir(role.recv_dir());
    loop {
        if !alive.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let mut read_count = 0;
        for _ in 0..64 {
            match carrier.recv() {
                Ok(Some((_, mut bytes))) => {
                    read_count += 1;
                    if let Err(e) = handle_packet(&inner, session_id, key, &mut replay, &mut bytes)
                    {
                        log::warn!("handle_packet: {e}");
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    log::warn!("carrier recv fatal: {e}");
                    signal_shutdown(&inner, &alive, ShutdownReason::CarrierRecvError);
                    return;
                }
            }
        }
        if read_count > 1 {
            thread::yield_now();
        } else {
            thread::sleep(Duration::from_micros(200));
        }
    }
}

pub(super) fn sender_loop<C: Carrier>(
    carrier: Arc<C>,
    inner: Arc<Mutex<SessionInner>>,
    rx_cmd: mpsc::Receiver<SessionCommand>,
    alive: Arc<std::sync::atomic::AtomicBool>,
    waker: Arc<SendWaker>,
    keys: Arc<TrafficKeySet>,
    role: Role,
) {
    let key = keys.for_dir(role.send_dir());
    let carrier_mtu = carrier.send_mtu();
    let mode = {
        let g = inner.lock().unwrap();
        g.config.mode
    };
    loop {
        if !alive.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        match rx_cmd.try_recv() {
            Ok(SessionCommand::OpenStream { reply }) => {
                let _ = reply.send(handle_open_stream(&inner));
            }
            Ok(SessionCommand::CloseSession) => {
                pack_and_send_all(&carrier, &inner, &alive, carrier_mtu, mode, key);
                {
                    let mut g = inner.lock().unwrap();
                    g.outgoing
                        .push_back(Frame::ConnectionClose(ConnectionCloseFrame {
                            code: 0,
                            reason: "shutdown".into(),
                        }));
                }
                pack_and_send_all(&carrier, &inner, &alive, carrier_mtu, mode, key);
                thread::sleep(Duration::from_millis(50));
                signal_shutdown(&inner, &alive, ShutdownReason::ApplicationDrop);
                return;
            }
            Err(mpsc::TryRecvError::Empty) => {}
            Err(mpsc::TryRecvError::Disconnected) => {
                signal_shutdown(&inner, &alive, ShutdownReason::ApplicationDrop);
                return;
            }
        }
        drain_stream_commands(&inner);
        {
            let mut g = inner.lock().unwrap();
            let now = Instant::now();
            let since_recv = now.duration_since(g.last_recv);
            if let Some(first_ping) = g.first_unanswered_ping
                && now.duration_since(first_ping) >= PONG_TIMEOUT
            {
                log::warn!(
                    "keepalive: session={} no authenticated traffic for {since_recv:?}; first probe unanswered for {:?} (streams_open={})",
                    g.session_id.as_u64(),
                    now.duration_since(first_ping),
                    g.streams.len(),
                );
                drop(g);
                signal_shutdown(&inner, &alive, ShutdownReason::KeepaliveTimeout);
                return;
            }
            if since_recv > PING_MIN && now >= g.next_ping_at {
                let echo: u64 = rand::random();
                g.outgoing.push_front(Frame::Ping(PingFrame { echo }));
                g.next_ping_at = now + jittered_ping_interval();
            }
        }
        let sent = pack_and_send_all(&carrier, &inner, &alive, carrier_mtu, mode, key);
        if sent > 0 {
            thread::yield_now();
            continue;
        }
        if let Err(e) = carrier.idle_tick() {
            log::warn!("sender: carrier idle tick fatal: {e}");
            signal_shutdown(&inner, &alive, ShutdownReason::CarrierSendError);
            return;
        }
        waker.wait(SEND_IDLE_TICK);
    }
}

fn pack_and_send_all<C: Carrier>(
    carrier: &Arc<C>,
    inner: &Arc<Mutex<SessionInner>>,
    alive: &Arc<std::sync::atomic::AtomicBool>,
    carrier_mtu: usize,
    mode: crate::config::TransportMode,
    key: &TrafficKey,
) -> usize {
    let mut budget = MAX_PACKS_PER_WAKE;
    let mut sent = 0usize;
    while budget > 0 {
        match pack_one(inner, carrier_mtu, mode, key) {
            Ok(Some((packet, pings))) => {
                budget -= 1;
                let probe_started_at = (pings > 0).then(Instant::now);
                match carrier.send(carrier.local_addr(), &packet) {
                    Ok(()) => {
                        sent += 1;
                        let mut g = inner.lock().unwrap();
                        g.last_send = Instant::now();
                        g.stats.packets_sent += 1;
                        g.stats.bytes_sent += packet.len() as u64;
                        if let Some(started_at) = probe_started_at {
                            let sent_at = g.last_send;
                            g.last_ping_sent = sent_at;
                            g.stats.pings_sent += pings;
                            if g.last_recv < started_at {
                                g.first_unanswered_ping.get_or_insert(sent_at);
                            }
                        }
                    }
                    Err(e) => {
                        log::warn!("sender: carrier send fatal: {e}");
                        signal_shutdown(inner, alive, ShutdownReason::CarrierSendError);
                        return sent;
                    }
                }
            }
            Ok(None) => break,
            Err(e) => {
                log::warn!("pack: {e}");
                break;
            }
        }
    }
    sent
}

fn handle_open_stream(inner: &Arc<Mutex<SessionInner>>) -> Result<Stream, Error> {
    let mut g = inner.lock().unwrap();
    if g.closing {
        return Err(Error::Application("closed".into()));
    }
    if g.streams.len() >= g.config.max_streams_per_session as usize {
        return Err(Error::ResourceLimit(format!(
            "max streams per session ({}) reached",
            g.config.max_streams_per_session
        )));
    }
    let side = if g.role == Role::Client {
        0
    } else {
        1u32 << 31
    };
    const STREAM_NUM_LIMIT: u32 = 1 << 31;
    if g.next_stream_num >= STREAM_NUM_LIMIT - 1 {
        return Err(Error::ResourceLimit("stream number space exhausted".into()));
    }
    let num = g.next_stream_num;
    g.next_stream_num += 1;
    let sid = StreamId(side | num);
    let mut ds = DriverStream::new();
    let stream = ds.claim(sid, Arc::clone(&g.waker), inner).unwrap();
    g.streams.insert(sid, ds);
    g.outgoing
        .push_back(Frame::OpenStream(OpenStreamFrame { stream_id: sid.0 }));
    g.stats.streams_total += 1;
    Ok(stream)
}
fn drain_stream_commands(inner: &Arc<Mutex<SessionInner>>) {
    let mut g = inner.lock().unwrap();
    let send_window = g.config.windows.stream_send_window;
    let SessionInner {
        streams, outgoing, ..
    } = &mut *g;
    streams.retain(|sid, ds| {
        let peer_finished = {
            let mut recv = ds.recv.0.lock().unwrap();
            if recv.consumed >= STREAM_RECV_WINDOW / 4 {
                ds.recv_limit = ds
                    .recv_limit
                    .saturating_add(std::mem::take(&mut recv.consumed));
                outgoing.push_back(Frame::MaxStreamData(MaxStreamDataFrame {
                    stream_id: sid.0,
                    limit: ds.recv_limit,
                }));
            }
            recv.status != RecvStatus::Open
        };
        while (ds.send_buf.len() as u64) < send_window {
            match ds.rx_cmd.try_recv() {
                Ok(StreamCommand::Write(data)) => {
                    ds.next_offset += data.len() as u64;
                    ds.send_buf.extend(data);
                }
                Ok(StreamCommand::OpenTcp(atyp, addr, port)) => {
                    outgoing.push_back(Frame::OpenTcp(OpenTcpFrame {
                        stream_id: sid.0,
                        atyp,
                        addr,
                        port,
                    }))
                }
                Ok(StreamCommand::SendOpenTcpResponse(status, reason)) => {
                    outgoing.push_back(Frame::OpenTcpResponse(OpenTcpResponseFrame {
                        stream_id: sid.0,
                        status,
                        reason,
                    }))
                }
                Ok(StreamCommand::Reset(code)) => {
                    ds.finish(RecvStatus::PeerReset(code));
                    ds.shutdown_socket();
                    outgoing.push_back(Frame::ResetStream(ResetStreamFrame {
                        stream_id: sid.0,
                        code,
                        final_offset: ds.next_offset,
                    }));
                    return false;
                }
                Ok(StreamCommand::Close) => ds.fin_sent = true,
                Ok(StreamCommand::Drop) | Err(mpsc::TryRecvError::Disconnected) => {
                    ds.handle_dropped = true;
                    ds.fin_sent = true;
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
            }
        }
        if !ds.close_stream_sent || !ds.send_buf.is_empty() {
            return true;
        }
        if peer_finished {
            return false;
        }
        if ds.handle_dropped {
            outgoing.push_back(Frame::ResetStream(ResetStreamFrame {
                stream_id: sid.0,
                code: 0,
                final_offset: ds.next_offset,
            }));
            return false;
        }
        true
    });
}

pub(super) fn reset_stream(g: &mut SessionInner, sid: StreamId, code: u8) {
    if let Some(ds) = g.streams.remove(&sid) {
        ds.finish(RecvStatus::PeerReset(code));
        ds.shutdown_socket();
        g.outgoing.push_back(Frame::ResetStream(ResetStreamFrame {
            stream_id: sid.0,
            code,
            final_offset: ds.next_offset,
        }));
        g.outgoing_added = true;
    }
}
pub(super) fn handle_packet(
    inner: &Arc<Mutex<SessionInner>>,
    session_id: u64,
    key: &TrafficKey,
    replay: &mut ReplayWindow,
    bytes: &mut [u8],
) -> Result<(), Error> {
    let header = PacketHeader::parse(bytes)?;
    let pn = header.packet_number;
    let (aad, payload) = bytes.split_at_mut(HEADER_LEN);
    let decoded = (|| {
        if session_id != header.session_id {
            return Err(Error::Auth("session_id mismatch".into()));
        }
        if replay.is_duplicate(pn) {
            return Err(Error::Replay(format!("replayed packet pn={pn}")));
        }
        let plaintext = crypto::decrypt_in_place(key, pn, payload, aad)?;
        Frame::parse_many(plaintext, MAX_FRAMES_PER_PACKET)
    })();
    let mut g = inner.lock().unwrap();
    g.stats.packets_recv += 1;
    let (frames, _) = decoded?;
    replay.mark(pn);
    g.last_recv = Instant::now();
    g.first_unanswered_ping = None;
    g.stats.bytes_recv += bytes.len() as u64;
    for frame in frames {
        dispatch_frame(&mut g, frame);
    }
    let waker = std::mem::take(&mut g.outgoing_added).then(|| Arc::clone(&g.waker));
    drop(g);
    if let Some(waker) = waker {
        waker.notify();
    }
    Ok(())
}

pub(super) fn dispatch_frame(g: &mut SessionInner, frame: Frame) {
    match frame {
        Frame::MaxStreamData(update) => {
            if let Some(ds) = g.streams.get_mut(&StreamId(update.stream_id)) {
                ds.send_limit = ds.send_limit.max(update.limit);
                g.outgoing_added = true; // Wake sender blocked on stream credit.
            }
        }
        Frame::Data(d) => {
            let sid = StreamId(d.stream_id);
            let Some(ds) = g.streams.get_mut(&sid) else {
                return;
            };
            let mut recv = ds.recv.0.lock().unwrap();
            if recv.status != RecvStatus::Open
                || d.offset
                    .checked_add(d.payload.len() as u64)
                    .is_none_or(|end| end > ds.recv_limit)
            {
                drop(recv);
                reset_stream(g, sid, 2);
            } else if !d.payload.is_empty() && d.offset == ds.recv_next_offset {
                ds.recv_next_offset += d.payload.len() as u64;
                let wake = recv.buf.is_empty();
                recv.buf.extend(d.payload);
                if wake {
                    ds.recv.1.notify_all();
                }
            }
        }
        Frame::OpenStream(o) => {
            let sid = StreamId(o.stream_id);
            let peer_bit = match g.role {
                Role::Server => 0u32,
                Role::Client => 1u32 << 31,
            };
            if (sid.0 >> 31) != (peer_bit >> 31) {
                log::warn!("OPEN_STREAM with wrong role bit sid={sid:?} — ignoring");
            } else if g.streams.contains_key(&sid) {
            } else if g.streams.len() >= g.config.max_streams_per_session as usize {
                log::warn!(
                    "OPEN_STREAM rejected: max_streams_per_session ({}) reached",
                    g.config.max_streams_per_session
                );
                g.outgoing.push_back(Frame::ResetStream(ResetStreamFrame {
                    stream_id: sid.0,
                    code: 1,
                    final_offset: 0,
                }));
                g.outgoing_added = true;
            } else {
                g.streams.insert(sid, DriverStream::new());
                g.stats.streams_total += 1;
            }
        }
        Frame::CloseStream(c) => {
            if let Some(ds) = g.streams.get(&StreamId(c.stream_id)) {
                ds.finish(RecvStatus::PeerFin);
            }
        }
        Frame::ResetStream(r) => {
            if let Some(ds) = g.streams.remove(&StreamId(r.stream_id)) {
                ds.finish(RecvStatus::PeerReset(r.code));
                ds.shutdown_socket();
            }
        }
        Frame::OpenTcp(o) => {
            let sid = StreamId(o.stream_id);
            if g.streams.contains_key(&sid) {
                let _ = g.open_tcp_tx.send((sid, o));
            }
        }
        Frame::OpenTcpResponse(r) => {
            let sid = StreamId(r.stream_id);
            if let Some(ds) = g.streams.get_mut(&sid) {
                ds.recv.0.lock().unwrap().open_tcp_resp.get_or_insert(r);
                ds.recv.1.notify_all();
            }
        }
        Frame::Ping(p) => {
            g.outgoing
                .push_front(Frame::Pong(PongFrame { echo: p.echo }));
            g.outgoing_added = true;
        }
        Frame::Pong(_) => {
            g.last_pong = Instant::now();
            g.stats.pongs_recv += 1;
        }
        Frame::ConnectionClose(_) => {
            g.closing = true;
            if g.shutdown_reason == ShutdownReason::None {
                g.shutdown_reason = ShutdownReason::PeerShutdown;
            }
            for ds in g.streams.values() {
                ds.finish(RecvStatus::SessionClosed);
            }
        }
    }
}
