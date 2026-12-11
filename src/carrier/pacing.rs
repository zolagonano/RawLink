//! Application-level wire-byte pacing for constrained upstream links.
//!
//! One limiter is shared by every client tunnel. Only writer threads wait;
//! receiving and TCP acknowledgements remain independent of this budget.
use std::io::{self, Write};
use std::num::NonZeroU64;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

pub(crate) struct UploadPacer {
    rate: NonZeroU64,
    next: Mutex<Instant>,
}

impl UploadPacer {
    pub(crate) fn new(rate: NonZeroU64) -> Self {
        Self {
            rate,
            next: Mutex::new(Instant::now()),
        }
    }

    /// Keep packet assembly short enough that bulk uploads do not occupy
    /// the session writer for seconds before it can handle another stream.
    pub(crate) fn packet_size(&self) -> usize {
        (self.rate.get() / 100).clamp(crate::config::MIN_MTU as u64, 65535) as usize
    }

    /// At most ~10 ms worth of bytes per write, never a full 64 KiB frame.
    /// Idle time earns no burst credit. The optional deadline bounds teardown.
    pub(crate) fn write_all<W: Write>(
        &self,
        writer: &mut W,
        bytes: &[u8],
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        let chunk = (self.rate.get() / 100).clamp(1, 1200) as usize;
        for part in bytes.chunks(chunk) {
            let nanos = (part.len() as u128 * 1_000_000_000)
                .div_ceil(self.rate.get() as u128)
                .max(1) as u64;
            loop {
                // Do not reserve future slots: delayed threads must not catch
                // up in a burst. Recheck the shared clock after every sleep.
                // Never hold this lock during sleep or socket I/O, including
                // when another writer is attempting a bounded teardown.
                let mut next = self.next.lock().unwrap();
                let now = Instant::now();
                let ready = (*next).max(now);
                if deadline.is_some_and(|end| ready >= end) {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "upload pacing deadline",
                    ));
                }
                if ready > now {
                    drop(next);
                    thread::sleep(ready - now);
                    continue;
                }
                *next = Instant::now() + Duration::from_nanos(nanos);
                break;
            }
            writer.write_all(part)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[derive(Default)]
    struct Recorder(Vec<(Instant, usize)>);
    impl Write for Recorder {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.push((Instant::now(), bytes.len()));
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn caps_wire_chunks_and_does_not_accumulate_idle_credit() {
        let pacer = UploadPacer::new(NonZeroU64::new(50_000).unwrap());
        let mut out = Recorder::default();
        pacer.write_all(&mut out, &[0; 2500], None).unwrap();
        thread::sleep(Duration::from_millis(60));
        pacer.write_all(&mut out, &[0; 2500], None).unwrap();
        assert_eq!(out.0.len(), 10);
        assert!(out.0.iter().all(|(_, len)| *len == 500));
        for burst in out.0.chunks(5) {
            assert!(burst[4].0.duration_since(burst[0].0) >= Duration::from_millis(39));
        }
    }

    #[test]
    fn concurrent_tunnels_share_one_budget() {
        let pacer = Arc::new(UploadPacer::new(NonZeroU64::new(50_000).unwrap()));
        let start = Instant::now();
        let threads: Vec<_> = (0..3)
            .map(|_| {
                let pacer = Arc::clone(&pacer);
                thread::spawn(move || {
                    let mut out = Vec::new();
                    pacer.write_all(&mut out, &[0x5a; 2500], None).unwrap();
                    assert_eq!(out, vec![0x5a; 2500]);
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert!(start.elapsed() >= Duration::from_millis(139));
    }

    #[test]
    fn teardown_deadline_does_not_wait_for_low_rate_credit() {
        let pacer = UploadPacer::new(NonZeroU64::new(1).unwrap());
        let mut out = Vec::new();
        pacer.write_all(&mut out, b"a", None).unwrap();
        let started = Instant::now();
        let error = pacer
            .write_all(&mut out, b"b", Some(started + Duration::from_millis(20)))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(out, b"a");
        assert!(started.elapsed() < Duration::from_millis(500));
    }
}
