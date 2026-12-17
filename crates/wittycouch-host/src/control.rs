// SPDX-License-Identifier: GPL-3.0-only
//! The control stream: ENet over UDP, carrying control messages (a 16-bit
//! type and a payload) both ways. From host version 7.1.431 every message is
//! sealed with AES-GCM; the client sends a periodic ping (or older loss
//! statistics), key-frame requests and input, and takes rumble, HDR state and
//! the reason the host ended the stream.
//!
//! Translated from the reference client's ControlStream.c (GPL-3.0).

use std::io;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::{MissedTickBehavior, interval};

use crate::config::{AppVersion, termination};
use crate::crypto::{Gcm, TAG_LEN};
use crate::enet::{Delivery, EnetEvent, EnetPeer, EnetSender};
use crate::stream::{Event, Shared};

/// ENet channels the client sends on.
pub(crate) const CHANNEL_GENERIC: u8 = 0x00;
pub(crate) const CHANNEL_URGENT: u8 = 0x01;
pub(crate) const CHANNEL_KEYBOARD: u8 = 0x02;
pub(crate) const CHANNEL_MOUSE: u8 = 0x03;
pub(crate) const CHANNEL_GAMEPAD_BASE: u8 = 0x10;
pub(crate) const CHANNEL_COUNT: u8 = 0x30;

/// The periodic ping, and the per-frame FEC status the extended host takes.
pub(crate) const PERIODIC_PING_TYPE: u16 = 0x0200;
pub(crate) const FRAME_FEC_STATUS_TYPE: u16 = 0x5502;
const PERIODIC_PING_INTERVAL: Duration = Duration::from_millis(100);
const LOSS_REPORT_INTERVAL: Duration = Duration::from_millis(50);
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const LINGER: Duration = Duration::from_secs(2);

/// The message types of one protocol generation.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Types {
    pub start_a: (u16, &'static [u8]),
    pub start_b: (u16, &'static [u8]),
    /// None where the host has no request of its own: one is made from a
    /// reference-frame invalidation of the last 32 frames.
    pub request_idr: Option<(u16, &'static [u8])>,
    pub invalidate_ref_frames: u16,
    pub loss_stats: u16,
    pub input: u16,
    pub rumble: u16,
    pub termination: u16,
    pub hdr: u16,
    pub rumble_triggers: Option<u16>,
    pub motion_event: Option<u16>,
    pub rgb_led: Option<u16>,
    pub adaptive_triggers: Option<u16>,
}

/// Generation 7 before 7.1.431.
pub(crate) const GEN7: Types = Types {
    start_a: (0x0305, &[0, 0]),
    start_b: (0x0307, &[0]),
    request_idr: None,
    invalidate_ref_frames: 0x0301,
    loss_stats: 0x0201,
    input: 0x0206,
    rumble: 0x010b,
    termination: 0x0100,
    hdr: 0x010e,
    rumble_triggers: None,
    motion_event: None,
    rgb_led: None,
    adaptive_triggers: None,
};

/// Generation 7 from 7.1.431, with the sealed control stream.
pub(crate) const GEN7_ENC: Types = Types {
    start_a: (0x0302, &[0, 0]),
    start_b: (0x0307, &[0]),
    request_idr: Some((0x0302, &[0, 0])),
    invalidate_ref_frames: 0x0301,
    loss_stats: 0x0201,
    input: 0x0206,
    rumble: 0x010b,
    termination: 0x0109,
    hdr: 0x010e,
    rumble_triggers: Some(0x5500),
    motion_event: Some(0x5501),
    rgb_led: Some(0x5502),
    adaptive_triggers: Some(0x5503),
};

/// How messages are framed and sealed on one connection.
pub struct Codec {
    pub encrypted: bool,
    /// The newer IV layout (`ENC_CONTROL_V2`).
    pub v2: bool,
    gcm: Gcm,
    seq: u32,
}

impl Codec {
    pub fn new(key: &[u8; 16], encrypted: bool, v2: bool) -> Self {
        Codec {
            encrypted,
            v2,
            gcm: Gcm::new(key),
            seq: 0,
        }
    }

    fn iv(&self, seq: u32, from_host: bool) -> ([u8; 16], usize) {
        let mut iv = [0u8; 16];
        if self.v2 {
            iv[..4].copy_from_slice(&seq.to_le_bytes());
            iv[10] = if from_host { b'H' } else { b'C' };
            iv[11] = b'C';
            (iv, 12)
        } else {
            // The older layout truncates the sequence number to one byte.
            iv[0] = seq as u8;
            (iv, 16)
        }
    }

    /// Frames (and seals) one outgoing message.
    pub fn encode(&mut self, ptype: u16, payload: &[u8]) -> Vec<u8> {
        self.encode_as(ptype, payload, false)
    }

    /// Like [`Codec::encode`], from the host's side (for the test host).
    #[doc(hidden)]
    pub fn encode_host(&mut self, ptype: u16, payload: &[u8]) -> Vec<u8> {
        self.encode_as(ptype, payload, true)
    }

    fn encode_as(&mut self, ptype: u16, payload: &[u8], from_host: bool) -> Vec<u8> {
        if !self.encrypted {
            let mut out = Vec::with_capacity(2 + payload.len());
            out.extend_from_slice(&ptype.to_le_bytes());
            out.extend_from_slice(payload);
            return out;
        }
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        let inner = 4 + payload.len();
        let length = (4 + TAG_LEN + inner) as u16;
        let mut out = Vec::with_capacity(8 + TAG_LEN + inner);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&[0u8; TAG_LEN]);
        out.extend_from_slice(&ptype.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        out.extend_from_slice(payload);
        let (iv, n) = self.iv(seq, from_host);
        let tag = self
            .gcm
            .seal(&iv[..n], &mut out[8 + TAG_LEN..])
            .expect("valid IV");
        out[8..8 + TAG_LEN].copy_from_slice(&tag);
        out
    }

    /// Unframes (and opens) one incoming message: its type and payload.
    pub fn decode(&self, packet: &[u8], from_host: bool) -> Option<(u16, Vec<u8>)> {
        if packet.len() < 2 {
            return None;
        }
        let ptype = u16::from_le_bytes([packet[0], packet[1]]);
        if !self.encrypted {
            return Some((ptype, packet[2..].to_vec()));
        }
        if ptype != 0x0001 || packet.len() < 8 {
            return None;
        }
        let length = usize::from(u16::from_le_bytes([packet[2], packet[3]]));
        if packet.len() < length + 4 || length < 4 + TAG_LEN + 4 {
            return None;
        }
        let seq = u32::from_le_bytes(packet[4..8].try_into().ok()?);
        let mut plain = packet[8 + TAG_LEN..4 + length].to_vec();
        let (iv, n) = self.iv(seq, from_host);
        if !self.gcm.open(&iv[..n], &packet[8..8 + TAG_LEN], &mut plain) {
            return None;
        }
        let inner_type = u16::from_le_bytes([plain[0], plain[1]]);
        plain.drain(..4);
        Some((inner_type, plain))
    }
}

/// Sends control messages; shared by every task that needs to.
pub(crate) struct ControlSender {
    enet: EnetSender,
    channels: u8,
    extended: bool,
    codec: Mutex<Codec>,
    pub types: &'static Types,
}

impl ControlSender {
    pub(crate) fn new(
        enet: EnetSender,
        channels: u8,
        extended: bool,
        codec: Codec,
        types: &'static Types,
    ) -> Self {
        ControlSender {
            enet,
            channels,
            extended,
            codec: Mutex::new(codec),
            types,
        }
    }

    pub(crate) fn send(
        &self,
        ptype: u16,
        payload: &[u8],
        channel: u8,
        delivery: Delivery,
    ) -> io::Result<()> {
        // Hosts without the extensions take everything reliably, on channel 0.
        let delivery = if self.extended {
            delivery
        } else {
            Delivery::Reliable
        };
        let channel = if !self.extended || channel >= self.channels {
            0
        } else {
            channel
        };
        // The lock also keeps sealed messages in sequence-number order.
        let mut codec = self.codec.lock().unwrap_or_else(|e| e.into_inner());
        let msg = codec.encode(ptype, payload);
        self.enet.send_bytes(channel, Bytes::from(msg), delivery)
    }

    pub(crate) fn reliable_in_transit(&self) -> bool {
        self.enet.reliable_in_transit()
    }

    /// Asks for a key frame.
    pub(crate) fn request_idr(&self, last_seen_frame: u32) -> io::Result<()> {
        match self.types.request_idr {
            Some((t, p)) => self.send(t, p, CHANNEL_URGENT, Delivery::Reliable),
            None => {
                // Invalidate the last 32 frames instead.
                let start = if last_seen_frame < 0x20 {
                    0
                } else {
                    u64::from(last_seen_frame - 0x20)
                };
                let mut payload = [0u8; 24];
                payload[..8].copy_from_slice(&start.to_le_bytes());
                payload[8..16].copy_from_slice(&u64::from(last_seen_frame).to_le_bytes());
                self.send(
                    self.types.invalidate_ref_frames,
                    &payload,
                    CHANNEL_URGENT,
                    Delivery::Reliable,
                )
            }
        }
    }
}

/// Picks the generation's message types.
pub(crate) fn types_for(v: &AppVersion) -> &'static Types {
    if v.at_least(7, 1, 431) {
        &GEN7_ENC
    } else {
        &GEN7
    }
}

/// The normalized termination reason of a termination message's payload.
pub(crate) fn termination_reason(payload: &[u8], saw_frame: bool) -> i32 {
    let graceful = if saw_frame {
        termination::GRACEFUL
    } else {
        termination::UNEXPECTED_EARLY_TERMINATION
    };
    if payload.len() >= 4 {
        // The extended message: a full result code, big-endian.
        let code = u32::from_be_bytes(payload[..4].try_into().expect("4 bytes"));
        match code {
            0x800e_9403 => termination::FRAME_CONVERSION,
            0x800e_9302 => termination::PROTECTED_CONTENT,
            0x8003_0023 => graceful,
            other => other as i32,
        }
    } else {
        let reason = if payload.len() >= 2 {
            u16::from_le_bytes([payload[0], payload[1]])
        } else {
            0
        };
        if reason == 0x0100 {
            graceful
        } else {
            i32::from(reason)
        }
    }
}

/// Runs the control stream until it ends or `stop` fires; then disconnects
/// gracefully when asked to stop, or at once when the host ended it.
pub(crate) async fn run(
    mut peer: EnetPeer,
    ctl: Arc<ControlSender>,
    codec_in: Codec,
    shared: Arc<Shared>,
    periodic_ping: bool,
    mut fec_rx: mpsc::Receiver<[u8; 21]>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let types = ctl.types;
    let mut tick = interval(if periodic_ping {
        PERIODIC_PING_INTERVAL
    } else {
        LOSS_REPORT_INTERVAL
    });
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut ping = [0u8; 8];
    ping[..4].copy_from_slice(&4u32.to_le_bytes());

    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => {
                // A graceful end: what is queued (key releases among it) gets there.
                let _ = peer.disconnect(0, LINGER).await;
                return;
            }
            ev = peer.recv() => match ev {
                Some(EnetEvent::Receive { data, .. }) => {
                    let Some((ptype, payload)) = codec_in.decode(&data, true) else {
                        shared.log("Discarding a control message that does not open\n");
                        continue;
                    };
                    if ptype == types.rumble {
                        if payload.len() >= 10 {
                            let u = |i: usize| u16::from_le_bytes([payload[i], payload[i + 1]]);
                            shared.emit(Event::Rumble { controller: u(4), low: u(6), high: u(8) }).await;
                        }
                    } else if ptype == types.termination {
                        let saw = shared.last_seen_frame.load(Ordering::Relaxed) != 0;
                        let reason = termination_reason(&payload, saw);
                        shared.log(&format!("Host ended the stream: {reason}\n"));
                        peer.disconnect_now(0);
                        shared.terminate(reason);
                        return;
                    }
                    // HDR state, trigger rumble, motion, LED and adaptive
                    // trigger messages have no output here.
                }
                Some(EnetEvent::Disconnect { .. }) | None => {
                    shared.log("Control stream received unexpected disconnect event\n");
                    shared.terminate(-1);
                    return;
                }
            },
            _ = shared.idr.notified() => {
                let last = shared.last_seen_frame.load(Ordering::Relaxed);
                if ctl.request_idr(last).is_err() {
                    shared.terminate(-1);
                    return;
                }
                shared.log("IDR frame request sent\n");
            }
            _ = tick.tick() => {
                let sent = if periodic_ping {
                    if ctl.extended {
                        while let Ok(status) = fec_rx.try_recv() {
                            let _ = ctl.send(FRAME_FEC_STATUS_TYPE, &status, CHANNEL_GENERIC, Delivery::Unsequenced);
                        }
                    }
                    ctl.send(PERIODIC_PING_TYPE, &ping, CHANNEL_GENERIC, Delivery::Reliable)
                } else {
                    let mut stats = [0u8; 32];
                    stats[4..8].copy_from_slice(&50u32.to_le_bytes());
                    stats[8..12].copy_from_slice(&1000u32.to_le_bytes());
                    let good = u64::from(shared.last_good_frame.load(Ordering::Relaxed));
                    stats[12..20].copy_from_slice(&good.to_le_bytes());
                    stats[28..32].copy_from_slice(&0x14u32.to_le_bytes());
                    ctl.send(types.loss_stats, &stats, CHANNEL_GENERIC, Delivery::Unreliable)
                };
                if sent.is_err() {
                    shared.terminate(-1);
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_messages_are_type_then_payload() {
        let mut c = Codec::new(&[0; 16], false, false);
        assert_eq!(c.encode(0x0305, &[0, 0]), vec![0x05, 0x03, 0, 0]);
        assert_eq!(
            c.decode(&[0x0b, 0x01, 1, 2], true),
            Some((0x010b, vec![1, 2]))
        );
    }

    #[test]
    fn sealed_messages_round_trip_with_both_iv_layouts() {
        for v2 in [false, true] {
            let mut client = Codec::new(&[5; 16], true, v2);
            let m = client.encode(0x0302, &[0, 0]);
            assert_eq!(&m[..2], &[1, 0]);
            assert_eq!(u16::from_le_bytes([m[2], m[3]]) as usize, m.len() - 4);
            assert_eq!(&m[4..8], &0u32.to_le_bytes());
            // A host opens it with the client's IV.
            let host = Codec::new(&[5; 16], true, v2);
            assert_eq!(host.decode(&m, false), Some((0x0302, vec![0, 0])));
            // Not with its own.
            if v2 {
                assert!(host.decode(&m, true).is_none());
            }
            let m2 = client.encode(0x0200, &[1]);
            assert_eq!(&m2[4..8], &1u32.to_le_bytes());
        }
    }

    #[test]
    fn termination_reasons() {
        assert_eq!(termination_reason(&0x8003_0023u32.to_be_bytes(), true), 0);
        assert_eq!(
            termination_reason(&0x8003_0023u32.to_be_bytes(), false),
            -102
        );
        assert_eq!(
            termination_reason(&0x800e_9302u32.to_be_bytes(), true),
            -103
        );
        assert_eq!(
            termination_reason(&0x800e_9403u32.to_be_bytes(), true),
            -104
        );
        assert_eq!(termination_reason(&[0x00, 0x01], true), 0);
        assert_eq!(termination_reason(&[0x05, 0x00], true), 5);
    }
}
