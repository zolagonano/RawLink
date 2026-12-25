use super::*;
/// The high bit identifies the side that opened the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(pub u32);
impl StreamId {
    pub fn from_u32(v: u32) -> Self {
        Self(v)
    }
    pub fn as_u32(&self) -> u32 {
        self.0
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum RecvStatus {
    #[default]
    Open,
    PeerFin,
    PeerReset(u8),
    SessionClosed,
}
#[derive(Default)]
pub(super) struct StreamRecvState {
    pub(super) buf: VecDeque<u8>,
    pub(super) open_tcp_resp: Option<OpenTcpResponseFrame>,
    pub(super) status: RecvStatus,
    pub(super) consumed: u64,
}
pub struct Stream {
    pub stream_id: StreamId,
    tx_cmd: mpsc::SyncSender<StreamCommand>,
    recv: Arc<(Mutex<StreamRecvState>, Condvar)>,
    inner: Weak<Mutex<SessionInner>>,
    waker: Arc<SendWaker>,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}
#[derive(Debug)]
pub enum StreamCommand {
    Write(Vec<u8>),
    Close,
    Reset(u8),
    OpenTcp(u8, Vec<u8>, u16),
    SendOpenTcpResponse(u8, String),
    Drop,
}

impl Stream {
    pub fn write(&self, data: &[u8]) -> Result<usize, Error> {
        if data.is_empty() {
            return Ok(0);
        }
        self.tx_cmd
            .send(StreamCommand::Write(data.to_vec()))
            .map_err(|_| Error::Application("closed".into()))?;
        self.waker.notify();
        Ok(data.len())
    }

    pub fn read(&self) -> Result<Vec<u8>, Error> {
        let (lock, cv) = &*self.recv;
        let mut state = cv
            .wait_while(lock.lock().unwrap(), |r| {
                r.buf.is_empty() && r.status == RecvStatus::Open
            })
            .unwrap();
        // A terminal event follows all bytes already received.
        if state.buf.is_empty() {
            return match state.status {
                RecvStatus::PeerFin => Ok(Vec::new()),
                RecvStatus::PeerReset(_) => Err(Error::Application("reset".into())),
                _ => Err(Error::Application("session closed".into())),
            };
        }
        let n = state.buf.len().min(64 * 1024);
        let data = state.buf.drain(..n).collect();
        let before = state.consumed;
        state.consumed += n as u64;
        let wake = before < STREAM_RECV_WINDOW / 4 && state.consumed >= STREAM_RECV_WINDOW / 4;
        drop(state);
        if wake {
            self.waker.notify();
        }
        Ok(data)
    }
    pub fn wait_for_open_tcp_response(&self) -> Result<OpenTcpResponseFrame, Error> {
        let (lock, cv) = &*self.recv;
        let (mut state, _) = cv
            .wait_timeout_while(lock.lock().unwrap(), OPEN_TCP_RESPONSE_TIMEOUT, |r| {
                r.open_tcp_resp.is_none() && r.status == RecvStatus::Open
            })
            .unwrap();
        state
            .open_tcp_resp
            .take()
            .ok_or_else(|| match state.status {
                RecvStatus::Open => Error::Timeout("open_tcp response timed out".into()),
                RecvStatus::PeerReset(_) => Error::Application("reset".into()),
                RecvStatus::PeerFin => Error::Application("closed".into()),
                RecvStatus::SessionClosed => Error::Application("session closed".into()),
            })
    }
    pub fn close(&self) -> Result<(), Error> {
        self.tx_cmd
            .send(StreamCommand::Close)
            .map_err(|_| Error::Application("closed".into()))?;
        self.waker.notify();
        Ok(())
    }
    pub(crate) fn abort(&self) {
        if let Some(inner) = self.inner.upgrade() {
            driver::reset_stream(&mut inner.lock().unwrap(), self.stream_id, 0);
            self.waker.notify();
        }
    }

    pub(crate) fn attach_socket(&self, socket: &Arc<TcpStream>) -> bool {
        let Some(inner) = self.inner.upgrade() else {
            return false;
        };
        let mut g = inner.lock().unwrap();
        if let Some(ds) = g.streams.get_mut(&self.stream_id) {
            ds.socket = Arc::downgrade(socket);
            true
        } else {
            false
        }
    }

    pub fn open_tcp(&self, atyp: u8, addr: Vec<u8>, port: u16) -> Result<(), Error> {
        self.tx_cmd
            .send(StreamCommand::OpenTcp(atyp, addr, port))
            .map_err(|_| Error::Application("closed".into()))?;
        self.waker.notify();
        Ok(())
    }
    pub fn send_open_tcp_response(
        &self,
        status: u8,
        reason: impl Into<String>,
    ) -> Result<(), Error> {
        self.tx_cmd
            .send(StreamCommand::SendOpenTcpResponse(status, reason.into()))
            .map_err(|_| Error::Application("closed".into()))?;
        self.waker.notify();
        Ok(())
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        self.dropped
            .store(true, std::sync::atomic::Ordering::Release);
        let _ = self.tx_cmd.try_send(StreamCommand::Drop);
        self.waker.notify();
    }
}

pub(super) struct DriverStream {
    pub(super) recv: Arc<(Mutex<StreamRecvState>, Condvar)>,
    unclaimed: Option<mpsc::SyncSender<StreamCommand>>,
    pub(super) rx_cmd: mpsc::Receiver<StreamCommand>,
    pub(super) send_buf: VecDeque<u8>,
    pub(super) send_offset: u64,
    pub(super) next_offset: u64,
    pub(super) fin_sent: bool,
    pub(super) close_stream_sent: bool,
    pub(super) handle_dropped: bool,
    pub(super) dropped: Arc<std::sync::atomic::AtomicBool>,
    pub(super) credit_stalled_since: Option<Instant>,
    socket: Weak<TcpStream>,
    pub(super) recv_next_offset: u64,
    pub(super) send_limit: u64,
    pub(super) recv_limit: u64,
}
impl DriverStream {
    pub(super) fn new() -> Self {
        let (tx, rx_cmd) = mpsc::sync_channel(64);
        Self {
            recv: Arc::default(),
            unclaimed: Some(tx),
            rx_cmd,
            send_buf: VecDeque::new(),
            send_offset: 0,
            next_offset: 0,
            fin_sent: false,
            close_stream_sent: false,
            handle_dropped: false,
            dropped: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            credit_stalled_since: None,
            socket: Weak::new(),
            recv_next_offset: 0,
            send_limit: STREAM_RECV_WINDOW,
            recv_limit: STREAM_RECV_WINDOW,
        }
    }
    pub(super) fn claim(
        &mut self,
        stream_id: StreamId,
        waker: Arc<SendWaker>,
        inner: &Arc<Mutex<SessionInner>>,
    ) -> Option<Stream> {
        Some(Stream {
            stream_id,
            tx_cmd: self.unclaimed.take()?,
            recv: Arc::clone(&self.recv),
            inner: Arc::downgrade(inner),
            waker,
            dropped: Arc::clone(&self.dropped),
        })
    }
    pub(super) fn finish(&self, status: RecvStatus) {
        let mut state = self.recv.0.lock().unwrap();
        // A reset after FIN cancels the reverse direction, not the completed read.
        if state.status == RecvStatus::Open {
            state.status = status;
            self.recv.1.notify_all();
        }
    }
    pub(super) fn shutdown_socket(&self) {
        if let Some(socket) = self.socket.upgrade() {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
}
