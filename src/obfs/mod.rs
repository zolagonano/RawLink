//! Rand framing: masked [len16 | pad7 | dummy1][payload], then raw padding.
//! Only header and payload advance the per-direction XChaCha20 stream.

pub mod mask;
pub mod ssh;

use crate::crypto::{hkdf_expand, hmac_sha256};
use chacha20::{Key as ChachaKey, XChaCha20, XNonce};
use cipher::{KeyIvInit, StreamCipher};
use rand::Rng;
use rand::RngCore;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// ClientHello / ServerHello wire size: 8-byte tag + 32 random bytes.
pub const HELLO_LEN: usize = 40;
/// Obfuscated frame header size: 3 bytes (u24: len16 | pad7 | dummy1), masked.
pub const FRAME_HDR_LEN: usize = 3;
/// Maximum frame payload = the RawLink packet itself (carrier MTU bound).
pub const MAX_FRAME_PAYLOAD: usize = 65535;
/// Maximum random padding per frame (7-bit field).
pub const MAX_PADDING: usize = 127;
/// Maximum dummy (cover) frame payload.
pub const MAX_DUMMY_PAYLOAD: usize = 8192;
/// Deadline for the obfs handshake exchange.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

// 24-bit header layout (little-endian u32, top byte only carries the flag):
//   bits 0..15  payload length (0..=65535)
//   bits 16..22 pad length (0..=127)
//   bit  23     dummy flag
const LEN_MASK: u32 = 0xFFFF;
const PAD_SHIFT: u32 = 16;
const DUMMY_BIT: u32 = 1 << 23;

/// Which obfuscation a connection uses.
///
/// * `Rand` — everything on the wire is indistinguishable from uniformly
///   random bytes (masked framing, padding, dummy cover traffic).
/// * `Ssh` — SSH transport mimicry (`obfs_ssh`): a byte-faithful OpenSSH
///   handshake whose emulated key exchange derives the data-phase keys.
#[derive(Debug, Clone)]
pub enum ObfsMode {
    Rand(ObfsConfig),
    Ssh(crate::obfs_ssh::SshObfsConfig),
}

/// Obfuscation tunables. Present (as `Option<ObfsConfig>`) => enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObfsConfig {
    /// Max random padding appended to every frame (0..=127). Padding bytes
    /// are pure random and skipped by the receiver; they decorrelate wire
    /// frame sizes from payload sizes.
    pub padding_max: u8,
    /// Lower bound of the randomized idle interval before a dummy frame is
    /// sent (milliseconds). Keeps long-lived tunnels from showing dead air.
    pub dummy_min_ms: u32,
    /// Upper bound of the randomized idle interval (milliseconds).
    pub dummy_max_ms: u32,
    /// Max payload size of a dummy frame (0..=8192).
    pub dummy_size_max: u16,
}
impl Default for ObfsConfig {
    fn default() -> Self {
        Self {
            padding_max: 64,
            dummy_min_ms: 700,
            dummy_max_ms: 2200,
            dummy_size_max: 384,
        }
    }
}
impl ObfsConfig {
    pub fn validate(&self) -> Result<(), crate::Error> {
        if self.padding_max as usize > MAX_PADDING {
            return Err(crate::Error::Malformed("obfs: padding_max > 127".into()));
        }
        if self.dummy_size_max as usize > MAX_DUMMY_PAYLOAD {
            return Err(crate::Error::Malformed(
                "obfs: dummy_size_max > 8192".into(),
            ));
        }
        if self.dummy_min_ms < 50 {
            return Err(crate::Error::Malformed(
                "obfs: dummy_min_ms < 50 (don't spin)".into(),
            ));
        }
        if self.dummy_min_ms > self.dummy_max_ms {
            return Err(crate::Error::Malformed(
                "obfs: dummy_min_ms > dummy_max_ms".into(),
            ));
        }
        Ok(())
    }
    fn dummy_interval(&self) -> Duration {
        let lo = self.dummy_min_ms;
        let hi = self.dummy_max_ms.max(lo);
        Duration::from_millis(rand::rng().random_range(lo..=hi) as u64)
    }
}

// ---------------------------------------------------------------------------
// Key derivation
// ---------------------------------------------------------------------------

/// Long-lived obfs PRK: extracted once from the PSK (same pattern as the
/// session key derivation in crypto::derive_keys).
fn obfs_prk(psk: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(psk, &[b"rawlink-obfs-v1/salt"])
}

fn hmac8(key: &[u8; 32], data: &[u8]) -> [u8; 8] {
    let digest = hmac_sha256(key, &[data]);
    let out = digest;
    [
        out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
    ]
}

fn hello_key(prk: &[u8; 32]) -> [u8; 32] {
    hkdf_expand(prk, b"rawlink-obfs-v1 hello-tag")
}

/// Per-connection traffic keys for one direction. The 24-byte nonces are
/// freshly derived per connection (from both randoms), so keystream reuse
/// across connections is impossible even for a fixed PSK.
pub(crate) struct DirectionKeys {
    pub(crate) key: [u8; 32],
    pub(crate) nonce: [u8; 24],
}

fn derive_stream_keys(
    prk: &[u8; 32],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> (DirectionKeys, DirectionKeys) {
    let kp = hmac_sha256(prk, &[b"rawlink-obfs-v1/ks", client_random, server_random]);
    let ck = hkdf_expand(&kp, b"rawlink-obfs-v1 c2s key");
    let cn = hkdf_expand(&kp, b"rawlink-obfs-v1 c2s nonce");
    let sk = hkdf_expand(&kp, b"rawlink-obfs-v1 s2c key");
    let sn = hkdf_expand(&kp, b"rawlink-obfs-v1 s2c nonce");
    (
        DirectionKeys { key: ck, nonce: cn },
        DirectionKeys { key: sk, nonce: sn },
    )
}

// ---------------------------------------------------------------------------
// Handshake
// ---------------------------------------------------------------------------

/// Client side: send ClientHello (tag ++ 32 random bytes), read + verify
/// ServerHello, return the masked stream halves.
pub fn client_handshake(
    mut stream: TcpStream,
    psk: &[u8; 32],
    cfg: &ObfsConfig,
) -> Result<(ObfReadHalf, ObfWriteHalf), crate::Error> {
    cfg.validate()?;
    stream
        .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(io_err("set hs rtimeout"))?;
    stream
        .set_write_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(io_err("set hs wtimeout"))?;

    let hk = hello_key(&obfs_prk(psk));

    let mut client_random = [0u8; 32];
    rand::rng().fill_bytes(&mut client_random);
    let mut tag_data = Vec::with_capacity(20 + 32);
    tag_data.extend_from_slice(b"rawlink-obfs-v1/ch");
    tag_data.extend_from_slice(&client_random);
    let tag = hmac8(&hk, &tag_data);

    stream.write_all(&tag).map_err(io_err("send ch tag"))?;
    stream
        .write_all(&client_random)
        .map_err(io_err("send ch random"))?;

    let mut hello = [0u8; HELLO_LEN];
    stream.read_exact(&mut hello).map_err(io_err("read sh"))?;
    let mut tag_data = Vec::with_capacity(20 + 64);
    tag_data.extend_from_slice(b"rawlink-obfs-v1/sh");
    tag_data.extend_from_slice(&client_random);
    tag_data.extend_from_slice(&hello[8..]);
    let expect = hmac8(&hk, &tag_data);
    if expect != hello[..8] {
        return Err(crate::Error::Auth(
            "obfs: server hello verification failed".into(),
        ));
    }
    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&hello[8..]);

    let (c2s, s2c) = derive_stream_keys(&obfs_prk(psk), &client_random, &server_random);
    build_halves(stream, cfg, c2s, s2c, true)
}

/// Server side: read + verify ClientHello, answer with ServerHello.
/// On ANY failure the peer still receives exactly 40 random bytes before
/// close — a failed handshake is wire-indistinguishable from a success up to
/// the point where the data phase begins (which only key holders can tell).
pub fn server_handshake(
    mut stream: TcpStream,
    psk: &[u8; 32],
    cfg: &ObfsConfig,
) -> Result<(ObfReadHalf, ObfWriteHalf), crate::Error> {
    cfg.validate()?;
    stream
        .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(io_err("set hs rtimeout"))?;
    stream
        .set_write_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(io_err("set hs wtimeout"))?;

    let hk = hello_key(&obfs_prk(psk));

    let mut hello = [0u8; HELLO_LEN];
    if let Err(e) = stream.read_exact(&mut hello) {
        probe_fail(stream);
        return Err(io_err("read ch")(e));
    }
    let mut tag_data = Vec::with_capacity(20 + 32);
    tag_data.extend_from_slice(b"rawlink-obfs-v1/ch");
    tag_data.extend_from_slice(&hello[8..]);
    let expect = hmac8(&hk, &tag_data);
    if expect != hello[..8] {
        probe_fail(stream);
        return Err(crate::Error::Auth(
            "obfs: client hello verification failed".into(),
        ));
    }
    let client_random: [u8; 32] = hello[8..].try_into().unwrap();

    let mut server_random = [0u8; 32];
    rand::rng().fill_bytes(&mut server_random);
    let mut tag_data = Vec::with_capacity(20 + 64);
    tag_data.extend_from_slice(b"rawlink-obfs-v1/sh");
    tag_data.extend_from_slice(&client_random);
    tag_data.extend_from_slice(&server_random);
    let tag = hmac8(&hk, &tag_data);

    stream.write_all(&tag).map_err(io_err("send sh tag"))?;
    stream
        .write_all(&server_random)
        .map_err(io_err("send sh random"))?;

    let (c2s, s2c) = derive_stream_keys(&obfs_prk(psk), &client_random, &server_random);
    build_halves(stream, cfg, c2s, s2c, false)
}

fn probe_fail(mut s: TcpStream) {
    let mut junk = [0u8; HELLO_LEN];
    rand::rng().fill_bytes(&mut junk);
    let _ = s.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = s.write_all(&junk);
    let _ = s.shutdown(std::net::Shutdown::Both);
}

/// Construct the codec halves from explicit direction keys. Shared by the
/// rand handshake and the SSH-mimicry layer (which derives its keys from
/// the emulated DH exchange randoms instead of the obfs hello randoms —
/// the frame CODEC is mode-independent, only the key schedule differs).
pub(crate) fn build_halves(
    stream: TcpStream,
    cfg: &ObfsConfig,
    c2s: DirectionKeys,
    s2c: DirectionKeys,
    is_client: bool,
) -> Result<(ObfReadHalf, ObfWriteHalf), crate::Error> {
    let (my, peer) = if is_client {
        (&c2s, &s2c)
    } else {
        (&s2c, &c2s)
    };
    let mk_cipher = |k: &DirectionKeys| {
        XChaCha20::new(ChachaKey::from_slice(&k.key), XNonce::from_slice(&k.nonce))
    };
    let write = ObfWriteHalf {
        pacer: None,
        stream: stream.try_clone().map_err(io_err("clone wr"))?,
        cipher: mk_cipher(my),
        frame: Vec::new(),
        pad_max: cfg.padding_max as usize,
        dummy_min_ms: cfg.dummy_min_ms,
        dummy_max_ms: cfg.dummy_max_ms,
        dummy_size_max: cfg.dummy_size_max,
        last_send: Instant::now(),
        next_dummy: Instant::now() + cfg.dummy_interval(),
    };
    let read = ObfReadHalf {
        stream: io::BufReader::with_capacity(65536, stream),
        cipher: mk_cipher(peer),
        header: [0; FRAME_HDR_LEN],
        got: 0,
        decoded: None,
        body: Vec::new(),
    };
    Ok((read, write))
}

fn io_err(op: &'static str) -> impl Fn(io::Error) -> crate::Error {
    move |e| crate::Error::Carrier(crate::error::CarrierError::new("obfs", op, e.to_string()))
}
pub struct ObfWriteHalf {
    stream: TcpStream,
    pacer: Option<std::sync::Arc<crate::carrier::pacing::UploadPacer>>,
    cipher: XChaCha20,
    frame: Vec<u8>,
    pad_max: usize,
    dummy_min_ms: u32,
    dummy_max_ms: u32,
    dummy_size_max: u16,
    last_send: Instant,
    next_dummy: Instant,
}

impl ObfWriteHalf {
    pub(crate) fn set_upload_pacer(
        &mut self,
        pacer: Option<std::sync::Arc<crate::carrier::pacing::UploadPacer>>,
    ) {
        self.pacer = pacer;
    }
    pub(crate) fn write_slices(&mut self, slices: &[&[u8]], is_dummy: bool) -> io::Result<()> {
        let mut rng = rand::rng();
        let size = if is_dummy {
            rng.random_range(0..=self.dummy_size_max as usize)
        } else {
            slices.iter().map(|s| s.len()).sum()
        };
        if size > MAX_FRAME_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "oversized obfs frame",
            ));
        }
        let pad = rng.random_range(0..=self.pad_max.min(MAX_PADDING));
        let header =
            size as u32 | ((pad as u32) << PAD_SHIFT) | if is_dummy { DUMMY_BIT } else { 0 };
        let frame = &mut self.frame;
        frame.clear();
        frame.reserve(FRAME_HDR_LEN + size + pad);
        frame.extend_from_slice(&header.to_le_bytes()[..FRAME_HDR_LEN]);
        if is_dummy {
            frame.resize(FRAME_HDR_LEN + size, 0);
            rng.fill_bytes(&mut frame[FRAME_HDR_LEN..]);
        } else {
            for slice in slices {
                frame.extend_from_slice(slice);
            }
        }
        self.cipher.apply_keystream(frame);
        frame.resize(FRAME_HDR_LEN + size + pad, 0);
        rng.fill_bytes(&mut frame[FRAME_HDR_LEN + size..]);
        match &self.pacer {
            Some(pacer) => pacer.write_all(&mut self.stream, frame, None),
            None => self.stream.write_all(frame),
        }?;
        self.last_send = Instant::now();
        Ok(())
    }
    pub fn maybe_send_dummy(&mut self) -> io::Result<()> {
        let now = Instant::now();
        if self.dummy_size_max > 0 && now >= self.next_dummy {
            self.next_dummy = now
                + Duration::from_millis(
                    rand::rng()
                        .random_range(self.dummy_min_ms..=self.dummy_max_ms.max(self.dummy_min_ms))
                        as u64,
                );
            if self.last_send.elapsed()
                >= Duration::from_millis((self.dummy_min_ms / 2).max(1) as u64)
            {
                return self.write_slices(&[], true);
            }
        }
        Ok(())
    }
}
pub struct ObfReadHalf {
    stream: io::BufReader<TcpStream>,
    cipher: XChaCha20,
    header: [u8; FRAME_HDR_LEN],
    decoded: Option<u32>,
    got: usize,
    body: Vec<u8>,
}
impl ObfReadHalf {
    pub(crate) fn socket(&self) -> &TcpStream {
        self.stream.get_ref()
    }
    pub(crate) fn read_packet(&mut self, max_len: usize) -> Result<Option<Vec<u8>>, crate::Error> {
        loop {
            let dst = if self.decoded.is_some() {
                self.body.as_mut_slice()
            } else {
                &mut self.header
            };
            while self.got < dst.len() {
                match self.stream.read(&mut dst[self.got..]) {
                    Ok(0) => return Err(io_err("read")(io::ErrorKind::UnexpectedEof.into())),
                    Ok(n) => self.got += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                        ) =>
                    {
                        return Ok(None);
                    }
                    Err(e) => return Err(io_err("read")(e)),
                }
            }
            self.got = 0;
            if let Some(v) = self.decoded.take() {
                self.body.truncate((v & LEN_MASK) as usize);
                self.cipher.apply_keystream(&mut self.body);
                if v & DUMMY_BIT == 0 {
                    return Ok(Some(std::mem::take(&mut self.body)));
                }
                continue;
            }
            self.cipher.apply_keystream(&mut self.header);
            let [a, b, c] = self.header;
            let v = u32::from_le_bytes([a, b, c, 0]);
            let size = (v & LEN_MASK) as usize;
            if v & DUMMY_BIT == 0 && size > max_len {
                return Err(io_err("length")(io::ErrorKind::InvalidData.into()));
            }
            self.decoded = Some(v);
            self.body
                .resize(size + ((v >> PAD_SHIFT) as usize & MAX_PADDING), 0);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream as TS};

    fn loopback_pair() -> (TS, TS) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let h = std::thread::spawn(move || l.accept().unwrap().0);
        let c = TS::connect(addr).unwrap();
        let s = h.join().unwrap();
        (c, s)
    }

    fn establish(
        psk: [u8; 32],
        cfg: ObfsConfig,
    ) -> ((ObfReadHalf, ObfWriteHalf), (ObfReadHalf, ObfWriteHalf)) {
        let (c, s) = loopback_pair();
        let hs = std::thread::spawn(move || server_handshake(s, &psk, &cfg).unwrap());
        let cl = client_handshake(c, &psk, &cfg).unwrap();
        (cl, hs.join().unwrap())
    }

    #[test]
    fn handshake_roundtrip_and_echo() {
        let cfg = ObfsConfig {
            padding_max: 32,
            ..Default::default()
        };
        let ((mut cr, mut cw), (mut sr, mut sw)) = establish([7u8; 32], cfg);
        let payload: Vec<u8> = (0..=255u8).cycle().take(50000).collect();
        cw.write_slices(&[&payload[..17], &payload[17..]], false)
            .unwrap();
        assert_eq!(sr.read_packet(65535).unwrap().unwrap(), payload);
        sw.write_slices(&[b"hello from server"], false).unwrap();
        assert_eq!(
            cr.read_packet(65535).unwrap().unwrap(),
            b"hello from server"
        );
    }
    #[test]
    fn wrong_psk_fails_handshake() {
        let cfg = ObfsConfig::default();
        let (c, s) = loopback_pair();
        let hs = std::thread::spawn(move || server_handshake(s, &[1u8; 32], &cfg).is_err());
        let cl = client_handshake(c, &[2u8; 32], &cfg);
        assert!(cl.is_err(), "client must reject bogus server hello");
        assert!(hs.join().unwrap(), "server must reject bogus client hello");
    }

    #[test]
    fn probe_gets_uniform_40_byte_response() {
        let cfg = ObfsConfig::default();
        let (mut c, s) = loopback_pair();
        let hs = std::thread::spawn(move || {
            assert!(server_handshake(s, &[9u8; 32], &cfg).is_err());
        });
        c.write_all(&[0xAB; 40]).unwrap();
        let mut resp = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            match c.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => resp.extend_from_slice(&buf[..n]),
                Err(e) => panic!("probe read err: {e}"),
            }
        }
        assert_eq!(
            resp.len(),
            HELLO_LEN,
            "probe response must be exactly {HELLO_LEN} bytes"
        );
        hs.join().unwrap();
    }

    #[test]
    fn byte_at_a_time_reads_stay_aligned() {
        let cfg = ObfsConfig {
            padding_max: 127,
            ..Default::default()
        };
        let ((mut cr, mut cw), (mut sr, mut sw)) = establish([3u8; 32], cfg);
        sr.stream = io::BufReader::with_capacity(1, sr.stream.into_inner());
        sr.socket()
            .set_read_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        let mut wire = vec![5, 0, 2, 1, 2, 3, 4, 5, 6, 7];
        cw.cipher.apply_keystream(&mut wire[..8]);
        for (i, byte) in wire.iter().enumerate() {
            cw.stream.write_all(&[*byte]).unwrap();
            let packet = sr.read_packet(5).unwrap();
            if i == 9 {
                assert_eq!(packet.unwrap(), [1, 2, 3, 4, 5]);
            } else {
                assert!(packet.is_none());
            }
        }
        cw.write_slices(&[b"next"], false).unwrap();
        assert_eq!(sr.read_packet(5).unwrap().unwrap(), b"next");
        sw.write_slices(&[b"after"], false).unwrap();
        assert_eq!(cr.read_packet(5).unwrap().unwrap(), b"after");
    }

    #[test]
    fn identical_payloads_decode_consistently() {
        let cfg = ObfsConfig {
            padding_max: 96,
            ..Default::default()
        };
        let ((_cr, mut cw), (mut sr, _sw)) = establish([4u8; 32], cfg);
        for _ in 0..2 {
            cw.write_slices(&[&[42; 100]], false).unwrap();
        }
        for _ in 0..2 {
            assert_eq!(sr.read_packet(100).unwrap().unwrap(), [42; 100]);
        }
    }

    #[test]
    fn dummy_frames_are_dropped_and_alignment_kept() {
        let cfg = ObfsConfig {
            padding_max: 8,
            dummy_min_ms: 50,
            dummy_max_ms: 60,
            dummy_size_max: 256,
        };
        let ((mut cr, mut cw), (mut sr, mut sw)) = establish([5u8; 32], cfg);
        for (w, r, msg) in [
            (&mut cw, &mut sr, b"real-data".as_slice()),
            (&mut sw, &mut cr, b"srv-data".as_slice()),
        ] {
            w.last_send -= Duration::from_secs(1);
            w.next_dummy = Instant::now();
            w.maybe_send_dummy().unwrap();
            w.write_slices(&[msg], false).unwrap();
            assert_eq!(r.read_packet(msg.len()).unwrap().unwrap(), msg);
        }
    }

    #[test]
    fn zero_pad_and_max_size_frames() {
        let cfg = ObfsConfig {
            padding_max: 0,
            ..Default::default()
        };
        let ((_cr, mut cw), (mut sr, _sw)) = establish([6u8; 32], cfg);
        let big: Vec<u8> = (0..65535).map(|i| (i % 255) as u8).collect();
        cw.write_slices(&[&big], false).unwrap();
        cw.write_slices(&[&[1, 2, 3]], false).unwrap();
        assert_eq!(sr.read_packet(65535).unwrap().unwrap(), big);
        assert_eq!(sr.read_packet(3).unwrap().unwrap(), [1, 2, 3]);
    }

    #[test]
    fn config_validation() {
        assert!(
            ObfsConfig {
                padding_max: 128,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ObfsConfig {
                dummy_min_ms: 40,
                dummy_max_ms: 100,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ObfsConfig {
                dummy_min_ms: 500,
                dummy_max_ms: 100,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ObfsConfig {
                dummy_size_max: 8193,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(ObfsConfig::default().validate().is_ok());
    }

    #[test]
    fn small_frames_arrive_without_idle_tick() {
        let cfg = ObfsConfig {
            padding_max: 16,
            ..Default::default()
        };
        let ((_cr, mut cw), (mut sr, _sw)) = establish([8u8; 32], cfg);
        sr.socket()
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        for msg in [b"tail-one", b"tail-two"] {
            cw.write_slices(&[msg], false).unwrap();
            assert_eq!(sr.read_packet(8).unwrap().unwrap(), msg);
        }
    }

    #[test]
    fn direct_writes_preserve_frame_order_and_content() {
        let cfg = ObfsConfig {
            padding_max: 24,
            ..Default::default()
        };
        let ((_cr, mut cw), (mut sr, _sw)) = establish([9u8; 32], cfg);
        for i in 0..300 {
            cw.write_slices(&[format!("frame-{i:05}").as_bytes()], false)
                .unwrap();
        }
        for i in 0..300 {
            assert_eq!(
                sr.read_packet(11).unwrap().unwrap(),
                format!("frame-{i:05}").as_bytes()
            );
        }
    }

    #[test]
    fn multiple_frames_decode_from_one_write() {
        let cfg = ObfsConfig {
            padding_max: 0,
            ..Default::default()
        };
        let ((_cr, mut cw), (mut sr, _sw)) = establish([10u8; 32], cfg);
        let mut wire = Vec::new();
        for i in 0..50 {
            wire.extend([100, 0, 0]);
            wire.extend([i; 100]);
        }
        cw.cipher.apply_keystream(&mut wire);
        cw.stream.write_all(&wire).unwrap();
        for i in 0..50 {
            assert_eq!(sr.read_packet(100).unwrap().unwrap(), [i; 100]);
        }
    }

    #[test]
    fn wire_format_layout_smoke() {
        let cfg = ObfsConfig {
            padding_max: 0,
            dummy_min_ms: 1000,
            dummy_max_ms: 2000,
            dummy_size_max: 0,
        };
        let ((_cr, mut cw), (mut sr, _sw)) = establish([11u8; 32], cfg);
        for i in 1..=20 {
            let payload = vec![i as u8; 33 * i];
            cw.write_slices(&[&payload], false).unwrap();
            let mut wire = vec![0; 3 + payload.len()];
            sr.stream.read_exact(&mut wire).unwrap();
            sr.cipher.apply_keystream(&mut wire);
            assert_eq!(&wire[..2], &(payload.len() as u16).to_le_bytes());
            assert_eq!(wire[2], 0);
            assert_eq!(&wire[3..], payload);
        }
    }
}
