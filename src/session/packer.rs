//! Rotate across streams and seal the packet after releasing the session lock.
use super::*;
pub(super) fn pack_one(
    inner: &Arc<Mutex<SessionInner>>,
    carrier_mtu: usize,
    mode: crate::config::TransportMode,
    key: &TrafficKey,
) -> Result<Option<(Vec<u8>, u64)>, Error> {
    let built = {
        let mut g = inner.lock().unwrap();
        build_body_locked(&mut g, carrier_mtu, mode)?
    };
    let Some(mut b) = built else { return Ok(None) };
    let aad = PacketHeader::new(b.sid, b.pn, false).to_bytes();
    let wire = &mut b.body;
    wire[..HEADER_LEN].copy_from_slice(&aad);
    crypto::encrypt_in_place(key, b.pn, wire, HEADER_LEN, &aad)?;
    debug_assert!(wire.len() <= carrier_mtu);
    Ok(Some((b.body, b.pings)))
}

pub(super) struct BuiltPacket {
    pub(super) body: Vec<u8>,
    sid: u64,
    pn: u64,
    pings: u64,
}

pub(super) fn build_body_locked(
    g: &mut SessionInner,
    carrier_mtu: usize,
    mode: crate::config::TransportMode,
) -> Result<Option<BuiltPacket>, Error> {
    if g.outgoing.is_empty()
        && !g.streams.values().any(|ds| {
            (!ds.send_buf.is_empty() && ds.send_offset < ds.send_limit)
                || (ds.fin_sent && !ds.close_stream_sent && ds.send_buf.is_empty())
        })
    {
        return Ok(None);
    }
    let mut body = Vec::with_capacity(carrier_mtu);
    body.resize(HEADER_LEN, 0);
    let mut frame_count = 0usize;
    let mut pings = 0;
    let mut control_bearing = false;
    {
        let max_frames = mode.max_frames_per_packet();
        let max_body = carrier_mtu.saturating_sub(crate::config::AEAD_TAG_LEN);
        loop {
            if frame_count >= max_frames {
                break;
            }
            let Some(f) = g.outgoing.front() else { break };
            if body.len() + f.encoded_len() > max_body {
                break;
            }
            let f = g.outgoing.pop_front().unwrap();
            if matches!(f, Frame::Ping(_)) {
                pings += 1;
            }
            control_bearing |= matches!(
                &f,
                Frame::Ping(_)
                    | Frame::Pong(_)
                    | Frame::MaxStreamData(_)
                    | Frame::OpenTcp(_)
                    | Frame::OpenTcpResponse(_)
                    | Frame::ResetStream(_)
            );
            f.encode_into(&mut body);
            frame_count += 1;
        }
        let data_cap = if control_bearing {
            4 * 1024
        } else {
            usize::MAX
        };
        let mut data_bytes = 0usize;
        use std::ops::Bound::{Excluded, Included, Unbounded};
        let start = StreamId(g.send_cursor.map_or(0, |id| id.0.wrapping_add(1)));
        'pull: while frame_count < max_frames {
            if data_bytes >= data_cap {
                break 'pull;
            }
            let mut progressed = false;
            for range in [(Included(start), Unbounded), (Unbounded, Excluded(start))] {
                for (sid, ds) in g.streams.range_mut(range) {
                    if frame_count >= max_frames {
                        break;
                    }
                    let data_space = data_cap.saturating_sub(data_bytes);
                    if data_space == 0 {
                        break 'pull;
                    }
                    let packet_space = max_body.saturating_sub(body.len() + 15);
                    if packet_space == 0 {
                        break 'pull;
                    }
                    let n = packet_space
                        .min(data_space)
                        .min(MAX_DATA_FRAME)
                        .min(ds.send_buf.len())
                        .min(
                            ds.send_limit
                                .saturating_sub(ds.send_offset)
                                .min(usize::MAX as u64) as usize,
                        );
                    if n == 0 {
                        continue;
                    }
                    g.send_cursor = Some(*sid);
                    Frame::encode_data_header(&mut body, sid.0, ds.send_offset, n);
                    let (a, b) = ds.send_buf.as_slices();
                    let first = n.min(a.len());
                    body.extend_from_slice(&a[..first]);
                    body.extend_from_slice(&b[..n - first]);
                    ds.send_buf.drain(..n);
                    ds.send_offset += n as u64;
                    data_bytes += n;
                    frame_count += 1;
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        for (sid, ds) in g.streams.iter_mut() {
            if frame_count >= max_frames {
                break;
            }
            if body.len() + 15 > max_body {
                break;
            }
            if ds.fin_sent && !ds.close_stream_sent && ds.send_buf.is_empty() {
                ds.close_stream_sent = true;
                let f = Frame::CloseStream(CloseStreamFrame {
                    stream_id: sid.0,
                    final_offset: ds.next_offset,
                });
                f.encode_into(&mut body);
                frame_count += 1;
            }
        }
        if frame_count == 0 {
            return Ok(None);
        }
        Ok(Some(BuiltPacket {
            body,
            sid: g.session_id.as_u64(),
            pings,
            pn: {
                let pn = g.next_pn;
                g.next_pn += 1;
                pn
            },
        }))
    }
}
