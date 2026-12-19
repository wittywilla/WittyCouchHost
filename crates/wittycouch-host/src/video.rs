// SPDX-License-Identifier: GPL-3.0-only
//! The video receive path: datagrams from the video socket in, whole Annex B
//! frames out.
//!
//! This is the reference client's RTP video queue (FEC block tracking and
//! Reed-Solomon recovery), its depacketizer (frame headers, NAL clean-up, loss
//! handling) and the decrypting front of its receive thread, as one pure state
//! machine. It does no I/O: the caller feeds it datagrams and acts on what it
//! returns. This client has no reference-frame invalidation, so every loss
//! ends in a key frame request, as the reference client does when that
//! capability is off.

use bytes::{Bytes, BytesMut};

use crate::config::{AppVersion, video_format};
use crate::crypto::Gcm;
use crate::fec::ReedSolomon;

const FIXED_RTP_HEADER_SIZE: usize = 12;
/// The RTP header with the 4-byte extension every supported host sends.
const MAX_RTP_HEADER_SIZE: usize = 16;
const FLAG_EXTENSION: u8 = 0x10;
const NV_HEADER_SIZE: usize = 16;
/// iv[12], frame number (LE32), tag[16].
const ENC_HEADER_SIZE: usize = 32;

const FLAG_CONTAINS_PIC_DATA: u8 = 0x1;
const FLAG_EOF: u8 = 0x2;
const FLAG_SOF: u8 = 0x4;

/// After this many dropped frames in a row, ask for a key frame regardless.
const CONSECUTIVE_DROP_LIMIT: u32 = 120;

/// Spare packet buffers kept for reuse. Enough for a large frame in flight;
/// beyond it buffers are freed so a burst of junk can't pin memory forever.
const POOL_MAX: usize = 1024;

const H264_NAL_SEI: u8 = 6;
const H264_NAL_SPS: u8 = 7;
const H264_NAL_PPS: u8 = 8;
const H264_NAL_AUD: u8 = 9;
const HEVC_NAL_VPS: u8 = 32;
const HEVC_NAL_SPS: u8 = 33;
const HEVC_NAL_PPS: u8 = 34;
const HEVC_NAL_AUD: u8 = 35;
const HEVC_NAL_SEI: u8 = 39;

/// What the video stream was negotiated with.
pub(crate) struct VideoParams {
    pub version: AppVersion,
    /// One of `crate::config::video_format::*`.
    pub video_format: u32,
    /// The negotiated payload size per packet (already reduced by 32 when
    /// video is encrypted).
    pub packet_size: u32,
    /// The remote-input key when the host encrypts video.
    pub encrypted: Option<[u8; 16]>,
}

/// What a datagram can lead to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VideoOut {
    /// A whole frame in Annex B (or the raw bitstream for codecs that aren't
    /// parsed), ready for the decoder.
    Frame { data: Bytes, key: bool, pts90k: u32 },
    /// The stream can't continue without a key frame.
    RequestIdr,
    /// The per-frame FEC report extended hosts take on the control stream
    /// (big-endian fields, laid out as the wire message).
    FecStatus([u8; 21]),
}

#[inline]
fn u16m(x: u32) -> u32 {
    x & 0xFFFF
}

#[inline]
fn is_before16(a: u32, b: u32) -> bool {
    u16m(a.wrapping_sub(b)) > 0x7FFF
}

#[inline]
fn is_before24(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) & 0xFF_FFFF) > 0x7F_FFFF
}

#[inline]
fn is_before32(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) > 0x7FFF_FFFF
}

#[inline]
fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

#[inline]
fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

#[inline]
fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Where the video header starts, given the RTP header's first byte.
#[inline]
fn data_offset(rtp_first_byte: u8) -> usize {
    if rtp_first_byte & FLAG_EXTENSION != 0 {
        FIXED_RTP_HEADER_SIZE + 4
    } else {
        FIXED_RTP_HEADER_SIZE
    }
}

/// The size of the header the host puts in front of each frame's data. It
/// changed several times across host versions; newer ones pick between two
/// sizes with the first byte.
fn frame_header_size(v: &AppVersion, first_byte: u8) -> usize {
    let short = first_byte == 0x01;
    if v.at_least(7, 1, 450) {
        if short { 8 } else { 44 }
    } else if v.at_least(7, 1, 446) {
        if short { 8 } else { 41 }
    } else if v.at_least(7, 1, 415) {
        if short { 8 } else { 24 }
    } else if v.at_least(7, 1, 350) {
        8
    } else if v.at_least(7, 1, 320) {
        12
    } else if v.at_least(5, 0, 0) {
        8
    } else {
        0
    }
}

/// The length of the Annex B start code at the front of `d`, if there is one
/// with at least one byte (the NAL header) after it.
fn start_code(d: &[u8]) -> Option<usize> {
    if d.len() <= 3 || d[0] != 0 || d[1] != 0 {
        return None;
    }
    match d[2] {
        0 if d.len() > 4 && d[3] == 1 => Some(4),
        1 => Some(3),
        _ => None,
    }
}

/// Moves `pos` to the next start code after the current NAL, or to the end.
/// Like the reference client, the last three bytes can never hold a start
/// code, so they are always walked over.
fn skip_to_next_nal_or_end(d: &[u8], pos: &mut usize) {
    if let Some(n) = start_code(&d[*pos..]) {
        *pos += n;
    }
    while start_code(&d[*pos..]).is_none() {
        if *pos == d.len() {
            return;
        }
        *pos += 1;
    }
}

/// One received (or rebuilt) RTP packet. `buf` is always `receive_size`
/// bytes long so it can serve as a Reed-Solomon shard; `len` is how much of
/// it the packet fills.
struct Packet {
    buf: Vec<u8>,
    len: usize,
    seq: u32,
    parity: bool,
}

/// The RTP video queue: gathers one FEC block at a time, recovers lost data
/// packets from parity, and hands complete frames to the depacketizer in
/// sequence order.
struct FecQueue {
    packet_size: usize,
    /// `packet_size` plus the largest RTP header: the shard size the host's
    /// FEC is computed over.
    receive_size: usize,
    version_major: i32,
    extended: bool,
    multi_fec_capable: bool,

    pending: Vec<Packet>,
    completed: Vec<Packet>,
    pool: Vec<Vec<u8>>,
    /// The last codec built, reused while the block shape stays the same.
    rs: Option<ReedSolomon>,

    lowest_seq: u32,
    highest_seq: u32,
    first_parity_seq: u32,
    data_packets: u32,
    parity_packets: u32,
    received_data: u32,
    received_parity: u32,
    received_highest_seq: u32,
    fec_percentage: u32,
    next_contiguous_seq: u32,
    /// Holes behind `received_highest_seq`.
    missing_packets: u32,
    use_fast_path: bool,

    current_frame: u32,
    cur_block: u8,
    last_block: u8,

    last_seen_frame: u32,
}

/// Turns the packets of a frame into one Annex B buffer, cleaning it up the
/// way decoders expect, and decides when a frame can't be shown.
struct Depacketizer {
    version: AppVersion,
    /// H.264 or HEVC: the bitstream is parsed at the NAL level. Other codecs
    /// pass through as they are.
    parse_nals: bool,
    h264: bool,

    frame: BytesMut,
    /// Whether any piece of the current frame was queued (even an empty one,
    /// as the reference client counts those).
    has_fragments: bool,
    /// The first piece starts with a parameter set: the frame is a key frame.
    first_is_param_set: bool,
    /// The size of the largest recent frame, reserved up front so a frame
    /// is built in one allocation.
    size_hint: usize,

    next_frame: u32,
    waiting_for_next_successful_frame: bool,
    waiting_for_idr: bool,
    last_packet_in_stream: u32,
    frame_is_idr: bool,
    last_packet_payload_len: u16,
    first_packet_rtp_ts: u32,
    consecutive_drops: u32,

    received_full_frame: bool,
    last_good_frame: u32,
}

/// The whole receive path for one video stream.
pub(crate) struct VideoReceiver {
    gcm: Option<Gcm>,
    queue: FecQueue,
    depack: Depacketizer,
    received_data: bool,
}

/// Asks for a key frame, once per run of requests (the reference client sets
/// an event, so repeats collapse there too).
fn request_idr(out: &mut Vec<VideoOut>) {
    if !matches!(out.last(), Some(VideoOut::RequestIdr)) {
        out.push(VideoOut::RequestIdr);
    }
}

impl VideoReceiver {
    pub fn new(p: VideoParams) -> Self {
        // A payload smaller than the video header can't carry anything; the
        // floor keeps the header patching of rebuilt packets in bounds.
        let packet_size = (p.packet_size as usize).max(NV_HEADER_SIZE);
        let parse_nals = p.video_format & (video_format::MASK_H264 | video_format::MASK_H265) != 0;
        VideoReceiver {
            gcm: p.encrypted.as_ref().map(Gcm::new),
            queue: FecQueue {
                packet_size,
                receive_size: packet_size + MAX_RTP_HEADER_SIZE,
                version_major: p.version.0[0],
                extended: p.version.extended(),
                multi_fec_capable: p.version.at_least(7, 1, 431),
                pending: Vec::new(),
                completed: Vec::new(),
                pool: Vec::new(),
                rs: None,
                lowest_seq: 0,
                highest_seq: 0,
                first_parity_seq: 0,
                data_packets: 0,
                parity_packets: 0,
                received_data: 0,
                received_parity: 0,
                received_highest_seq: 0,
                fec_percentage: 0,
                next_contiguous_seq: 0,
                missing_packets: 0,
                use_fast_path: false,
                current_frame: 1,
                cur_block: 0,
                last_block: 0,
                last_seen_frame: 0,
            },
            depack: Depacketizer {
                version: p.version,
                parse_nals,
                h264: p.video_format & video_format::MASK_H264 != 0,
                frame: BytesMut::new(),
                has_fragments: false,
                first_is_param_set: false,
                size_hint: 0,
                next_frame: 1,
                waiting_for_next_successful_frame: false,
                waiting_for_idr: true,
                last_packet_in_stream: u32::MAX,
                frame_is_idr: false,
                last_packet_payload_len: 0,
                first_packet_rtp_ts: 0,
                consecutive_drops: 0,
                received_full_frame: false,
                last_good_frame: 0,
            },
            received_data: false,
        }
    }

    /// One UDP datagram as received on the video socket.
    pub fn on_packet(&mut self, datagram: &[u8], out: &mut Vec<VideoOut>) {
        // Like the reference client, any datagram counts as traffic, even
        // one that is later thrown away.
        self.received_data = true;

        let enc_len = if self.gcm.is_some() {
            ENC_HEADER_SIZE
        } else {
            0
        };
        // The reference client receives into a buffer of exactly this size,
        // so anything longer is cut off there too.
        let max = self.queue.receive_size + enc_len;
        let dg = &datagram[..datagram.len().min(max)];
        if dg.len() < FIXED_RTP_HEADER_SIZE + enc_len {
            return;
        }

        let mut buf = self.queue.take_buf();
        let len = match &self.gcm {
            Some(gcm) => {
                // Shards of a frame we already have are skipped before
                // spending time on decryption. The number is not trusted
                // yet, but a forged one can only get the packet dropped.
                let frame_number = le32(dg, 12);
                if frame_number != 0 && frame_number < self.queue.current_frame {
                    self.queue.give_buf(buf);
                    return;
                }
                let ct = &dg[ENC_HEADER_SIZE..];
                buf[..ct.len()].copy_from_slice(ct);
                if !gcm.open(&dg[..12], &dg[16..32], &mut buf[..ct.len()]) {
                    self.queue.give_buf(buf);
                    return;
                }
                ct.len()
            }
            None => {
                buf[..dg.len()].copy_from_slice(dg);
                dg.len()
            }
        };

        let p = Packet {
            buf,
            len,
            seq: 0,
            parity: false,
        };
        if let Some(rejected) = self.queue.add_packet(p, &mut self.depack, out) {
            self.queue.give_buf(rejected.buf);
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    /// Whether any datagram arrived on the video socket.
    pub fn received_data(&self) -> bool {
        self.received_data
    }

    /// Whether a whole key frame was assembled.
    pub fn received_full_frame(&self) -> bool {
        self.depack.received_full_frame
    }

    /// The last frame handed out whole.
    pub fn last_good_frame(&self) -> u32 {
        self.depack.last_good_frame
    }

    /// The newest frame the host was seen sending, whole or not.
    pub fn last_seen_frame(&self) -> u32 {
        self.queue.last_seen_frame
    }
}

impl FecQueue {
    fn take_buf(&mut self) -> Vec<u8> {
        self.pool
            .pop()
            .unwrap_or_else(|| vec![0; self.receive_size])
    }

    fn give_buf(&mut self, buf: Vec<u8>) {
        if self.pool.len() < POOL_MAX {
            self.pool.push(buf);
        }
    }

    fn purge_pending(&mut self) {
        for p in self.pending.drain(..) {
            if self.pool.len() < POOL_MAX {
                self.pool.push(p.buf);
            }
        }
    }

    fn purge_completed(&mut self) {
        for p in self.completed.drain(..) {
            if self.pool.len() < POOL_MAX {
                self.pool.push(p.buf);
            }
        }
    }

    fn report_fec_status(&self, out: &mut Vec<VideoOut>) {
        // Only extended hosts understand the report.
        if !self.extended {
            return;
        }
        let mut s = [0u8; 21];
        s[0..4].copy_from_slice(&self.current_frame.to_be_bytes());
        let fields = [
            self.received_highest_seq,
            self.next_contiguous_seq,
            self.missing_packets,
            self.data_packets,
            self.parity_packets,
            self.received_data,
            self.received_parity,
        ];
        for (i, f) in fields.iter().enumerate() {
            s[4 + i * 2..6 + i * 2].copy_from_slice(&(*f as u16).to_be_bytes());
        }
        s[18] = self.fec_percentage as u8;
        s[19] = self.cur_block;
        s[20] = self.last_block.wrapping_add(1);
        out.push(VideoOut::FecStatus(s));
    }

    /// Adds a packet to the current block. Hands it back when it is not
    /// wanted (stale, out of range, a duplicate or malformed).
    fn add_packet(
        &mut self,
        mut p: Packet,
        depack: &mut Depacketizer,
        out: &mut Vec<VideoOut>,
    ) -> Option<Packet> {
        let seq = u32::from(be16(&p.buf, 2));
        p.seq = seq;
        if is_before16(seq, self.next_contiguous_seq) {
            // Behind the current window.
            return Some(p);
        }

        let off = data_offset(p.buf[0]);
        if p.len < off + NV_HEADER_SIZE {
            return Some(p);
        }

        // Older hosts leave these bytes reserved; make them read as a single
        // FEC block so the rest of the logic needs no special case. Done in
        // the buffer itself because the depacketizer reads them from there.
        if !self.multi_fec_capable {
            p.buf[off + 10] = 0x10;
            p.buf[off + 11] = 0x00;
        }

        let frame_index = le32(&p.buf, off + 4);
        let fec_info = le32(&p.buf, off + 12);
        let multi_fec_blocks = p.buf[off + 11];

        // Same 16-bit comparison on frame numbers as the reference client.
        if is_before16(frame_index, self.current_frame) {
            return Some(p);
        }

        let fec_index = (fec_info & 0x3F_F000) >> 12;
        let block = (multi_fec_blocks >> 4) & 0x3;

        if frame_index == self.current_frame && block < self.cur_block {
            // An FEC block we are already past.
            return Some(p);
        }

        // Start over when the queue is empty after a delivery, or when a new
        // frame or block begins before the current one could be finished.
        if self.pending.is_empty() || self.current_frame != frame_index || self.cur_block != block {
            if !self.pending.is_empty() {
                // The block we were building is lost; report how it ended.
                self.report_fec_status(out);

                // Missing one block of a multi-block frame loses the whole
                // frame: move straight on to the next one.
                if self.last_block != 0 && self.current_frame == frame_index {
                    self.purge_pending();
                    self.purge_completed();
                    depack.frame_lost(out);
                    self.current_frame = self.current_frame.wrapping_add(1);
                    self.cur_block = 0;
                    return Some(p);
                }
            }

            // A frame must be picked up at its current block, or at block 0
            // when it is new. Anything else means earlier blocks were lost.
            let expected = if self.current_frame == frame_index {
                self.cur_block
            } else {
                0
            };
            if block != expected {
                self.report_fec_status(out);
                self.purge_pending();
                self.purge_completed();
                depack.frame_lost(out);
                self.current_frame = frame_index.wrapping_add(1);
                self.cur_block = 0;
                return Some(p);
            }

            self.purge_pending();
            if self.current_frame != frame_index {
                self.purge_completed();
                // A whole frame went missing in between (the frame number is
                // advanced after each delivered frame, so any gap is a loss).
                depack.frame_lost(out);
            }

            self.current_frame = frame_index;
            self.last_seen_frame = frame_index;

            self.lowest_seq = u16m(seq.wrapping_sub(fec_index));
            self.next_contiguous_seq = self.lowest_seq;
            self.received_data = 0;
            self.received_parity = 0;
            self.received_highest_seq = 0;
            self.missing_packets = 0;
            self.use_fast_path = true;
            self.data_packets = (fec_info & 0xFFC0_0000) >> 22;
            self.fec_percentage = (fec_info & 0xFF0) >> 4;
            self.parity_packets = (self.data_packets * self.fec_percentage).div_ceil(100);
            self.first_parity_seq = u16m(self.lowest_seq.wrapping_add(self.data_packets));
            self.highest_seq = u16m(
                self.first_parity_seq
                    .wrapping_add(self.parity_packets)
                    .wrapping_sub(1),
            );
            self.cur_block = block;
            self.last_block = (multi_fec_blocks >> 6) & 0x3;
        }

        if is_before16(self.highest_seq, seq) {
            // Beyond the end of this block.
            return Some(p);
        }

        p.parity = !is_before16(seq, self.first_parity_seq);
        if let Some(dup) = self.queue_packet(p) {
            return Some(dup);
        }

        if self.pending.len() == 1 {
            self.missing_packets = self
                .missing_packets
                .wrapping_add(u16m(seq.wrapping_sub(self.lowest_seq)));
            self.received_highest_seq = seq;
        } else if is_before16(self.received_highest_seq, seq) {
            let gap = u16m(seq.wrapping_sub(self.received_highest_seq).wrapping_sub(1));
            self.missing_packets = self.missing_packets.wrapping_add(gap);
            self.received_highest_seq = seq;
        } else {
            // Behind the highest yet accepted: it fills a hole.
            self.missing_packets = self.missing_packets.wrapping_sub(1);
        }

        if is_before16(seq, self.first_parity_seq) {
            self.received_data += 1;
        } else {
            self.received_parity += 1;
        }

        if self.reconstruct(out) {
            self.stage_complete_block();
            if self.cur_block < self.last_block {
                self.cur_block += 1;
            } else {
                for p in self.completed.drain(..) {
                    depack.process(&p.buf[..p.len], out);
                    if self.pool.len() < POOL_MAX {
                        self.pool.push(p.buf);
                    }
                }
                self.current_frame = self.current_frame.wrapping_add(1);
                self.cur_block = 0;
            }
        }
        None
    }

    /// Appends to the pending block, refusing duplicates. In-order packets
    /// skip the duplicate scan; once anything arrives out of order the scan
    /// is used for the rest of the block.
    fn queue_packet(&mut self, p: Packet) -> Option<Packet> {
        if self.use_fast_path && p.seq == self.next_contiguous_seq {
            self.next_contiguous_seq = u16m(p.seq + 1);
        } else {
            if self.pending.iter().any(|e| e.seq == p.seq) {
                return Some(p);
            }
            self.use_fast_path = false;
        }
        self.pending.push(p);
        None
    }

    /// Whether the pending block is now complete, recovering lost data
    /// packets from parity when there is enough of it.
    fn reconstruct(&mut self, out: &mut Vec<VideoOut>) -> bool {
        let data = self.data_packets as usize;
        let parity = self.parity_packets as usize;
        let total = data + parity;

        if self.pending.len() < data {
            return false;
        }
        if self.received_data == self.data_packets {
            return true;
        }
        // Recovery doesn't work with hosts older than generation 5.
        if self.version_major < 5 {
            return false;
        }

        let rs = match self.rs.take() {
            Some(rs) if rs.data_shards() == data && rs.parity_shards() == parity => rs,
            _ => match ReedSolomon::new(data, parity) {
                Some(rs) => rs,
                None => return false,
            },
        };

        let rsz = self.receive_size;
        let lowest = self.lowest_seq;
        // This runs only when packets were lost, so the small allocations
        // below stay off the steady-state path.
        let mut missing = vec![true; total];
        for p in &mut self.pending {
            let idx = u16m(p.seq.wrapping_sub(lowest)) as usize;
            if idx < total {
                missing[idx] = false;
            }
            // The host computed parity over zero-padded packets.
            p.buf[p.len..].fill(0);
        }
        let n_missing = missing.iter().filter(|m| **m).count();
        let mut spare: Vec<Vec<u8>> = (0..n_missing).map(|_| self.take_buf()).collect();

        let decoded = {
            let mut slots: Vec<Option<&mut [u8]>> = (0..total).map(|_| None).collect();
            for p in &mut self.pending {
                let idx = u16m(p.seq.wrapping_sub(lowest)) as usize;
                if idx < total && slots[idx].is_none() {
                    slots[idx] = Some(&mut p.buf[..rsz]);
                }
            }
            let mut sp = spare.iter_mut();
            for (slot, &m) in slots.iter_mut().zip(&missing) {
                if m {
                    *slot = sp.next().map(|b| &mut b[..rsz]);
                }
            }
            let mut shards: Vec<&mut [u8]> = slots.into_iter().flatten().collect();
            shards.len() == total && rs.reconstruct(&mut shards, &missing).is_ok()
        };
        self.rs = Some(rs);

        let mut ok = decoded;
        if ok && self.data_packets != self.received_data {
            self.report_fec_status(out);
        }

        // Rebuilt packets take the RTP fields of the first queued packet and
        // the frame and block numbers of the queue: the host overwrites those
        // bytes in its parity packets, so they don't survive recovery.
        let mut head = [0u8; FIXED_RTP_HEADER_SIZE];
        head.copy_from_slice(&self.pending[0].buf[..FIXED_RTP_HEADER_SIZE]);
        let block_byte = ((self.last_block << 2) | self.cur_block) << 4;

        let mut spare = spare.into_iter();
        for (i, &m) in missing.iter().enumerate() {
            if !m {
                continue;
            }
            let Some(mut buf) = spare.next() else { break };
            if !(ok && i < data) {
                // Rebuilt parity, or recovery failed.
                self.give_buf(buf);
                continue;
            }

            let seq = u16m(i as u32 + lowest);
            buf[0] = head[0];
            buf[2..4].copy_from_slice(&(seq as u16).to_be_bytes());
            buf[4..12].copy_from_slice(&head[4..12]);
            let off = data_offset(buf[0]);
            buf[off + 4..off + 8].copy_from_slice(&self.current_frame.to_le_bytes());
            buf[off + 11] = block_byte;

            // A rebuilt packet with impossible flags means the recovery went
            // wrong (seen in rare cases); keep it away from the decoder.
            let flags = buf[off + 8];
            let bad = (i == 0 && flags & FLAG_SOF == 0)
                || (i == data - 1 && flags & FLAG_EOF == 0)
                || (i > 0 && i < data - 1 && flags & FLAG_CONTAINS_PIC_DATA == 0)
                || flags & !(FLAG_SOF | FLAG_EOF | FLAG_CONTAINS_PIC_DATA) != 0;
            if bad {
                ok = false;
                self.give_buf(buf);
                continue;
            }

            // Recovered packets may end in zero padding. H.264 and HEVC
            // decoders discard trailing zeros, and other codecs carry the
            // exact length in the frame header.
            let p = Packet {
                buf,
                len: self.packet_size + off,
                seq,
                parity: false,
            };
            if let Some(dup) = self.queue_packet(p) {
                self.give_buf(dup.buf);
            }
        }
        ok
    }

    /// Moves the finished block's data packets, in sequence order, to the
    /// frame being completed; parity is no longer needed.
    fn stage_complete_block(&mut self) {
        let start = self.completed.len();
        for p in self.pending.drain(..) {
            if p.parity {
                if self.pool.len() < POOL_MAX {
                    self.pool.push(p.buf);
                }
            } else {
                self.completed.push(p);
            }
        }
        let lowest = self.lowest_seq;
        self.completed[start..].sort_unstable_by_key(|p| u16m(p.seq.wrapping_sub(lowest)));
    }
}

impl Depacketizer {
    /// The codec's NAL unit type at a start code at the front of `d`.
    fn nal_type(&self, d: &[u8]) -> Option<u8> {
        let n = start_code(d)?;
        let b = d[n];
        Some(if self.h264 { b & 0x1F } else { (b & 0x7E) >> 1 })
    }

    fn is_nal(&self, d: &[u8], h264: u8, hevc: u8) -> bool {
        self.nal_type(d) == Some(if self.h264 { h264 } else { hevc })
    }

    fn is_aud(&self, d: &[u8]) -> bool {
        self.is_nal(d, H264_NAL_AUD, HEVC_NAL_AUD)
    }

    fn is_sei(&self, d: &[u8]) -> bool {
        self.is_nal(d, H264_NAL_SEI, HEVC_NAL_SEI)
    }

    fn is_pps(&self, d: &[u8]) -> bool {
        self.is_nal(d, H264_NAL_PPS, HEVC_NAL_PPS)
    }

    /// Key frames open with the SPS (H.264) or VPS (HEVC).
    fn is_idr_start(&self, d: &[u8]) -> bool {
        self.is_nal(d, H264_NAL_SPS, HEVC_NAL_VPS)
    }

    /// The picture data of a key frame: an IDR slice, or for HEVC any IRAP.
    fn is_seq_reference_frame_start(&self, d: &[u8]) -> bool {
        match self.nal_type(d) {
            Some(t) if self.h264 => t == 5,
            Some(t) => (16..=21).contains(&t),
            None => false,
        }
    }

    fn is_param_set(&self, d: &[u8]) -> bool {
        match self.nal_type(d) {
            Some(t) if self.h264 => t == H264_NAL_SPS || t == H264_NAL_PPS,
            Some(t) => t == HEVC_NAL_SPS || t == HEVC_NAL_PPS || t == HEVC_NAL_VPS,
            None => false,
        }
    }

    fn queue_fragment(&mut self, data: &[u8]) {
        if !self.has_fragments {
            self.has_fragments = true;
            self.first_is_param_set = self.parse_nals && self.is_param_set(data);
            self.frame.reserve(self.size_hint);
        }
        self.frame.extend_from_slice(data);
    }

    fn cleanup_frame_state(&mut self) {
        self.frame.clear();
        self.has_fragments = false;
    }

    /// Throws away the frame in progress. Without reference-frame
    /// invalidation, any drop means waiting for a key frame.
    fn drop_frame_state(&mut self, out: &mut Vec<VideoOut>) {
        self.waiting_for_idr = true;
        self.consecutive_drops += 1;
        if self.consecutive_drops == CONSECUTIVE_DROP_LIMIT {
            self.consecutive_drops = 0;
            request_idr(out);
        }
        self.cleanup_frame_state();
    }

    /// The FEC queue gave up on a frame. The key frame request itself waits
    /// for the next frame that arrives whole, so it isn't sent while the
    /// network is still losing packets.
    fn frame_lost(&mut self, out: &mut Vec<VideoOut>) {
        self.drop_frame_state(out);
    }

    /// Drops the frame in progress after it was found corrupt or cut short.
    fn abandon_frame(&mut self, frame_index: u32, out: &mut Vec<VideoOut>) {
        self.next_frame = frame_index.wrapping_add(1);
        self.drop_frame_state(out);
        request_idr(out);
    }

    /// The first packet of a key frame carries parameter sets padded apart,
    /// so it is walked NAL by NAL.
    fn process_slow(&mut self, d: &[u8], mut pos: usize) {
        while pos < d.len() {
            if start_code(&d[pos..]).is_none() {
                skip_to_next_nal_or_end(d, &mut pos);
            }
            // Padding can separate these from the rest on key frames, so the
            // check on the first packet isn't always enough.
            while self.is_aud(&d[pos..]) || self.is_sei(&d[pos..]) {
                skip_to_next_nal_or_end(d, &mut pos);
            }

            let start = pos;
            let pic_data = self.is_seq_reference_frame_start(&d[pos..]);
            if pic_data {
                self.waiting_for_idr = false;
                self.waiting_for_next_successful_frame = false;
                self.frame_is_idr = true;
            }

            skip_to_next_nal_or_end(d, &mut pos);
            if pic_data {
                // Picture data runs to the end of the packet.
                while pos < d.len() {
                    skip_to_next_nal_or_end(d, &mut pos);
                }
            }
            self.queue_fragment(&d[start..pos]);
        }
    }

    fn reassemble(&mut self, frame_index: u32, out: &mut Vec<VideoOut>) {
        if !self.has_fragments {
            return;
        }
        let key = self.first_is_param_set || self.frame_is_idr;
        if key {
            self.received_full_frame = true;
        }
        self.size_hint = self.size_hint.max(self.frame.len());
        out.push(VideoOut::Frame {
            data: self.frame.split().freeze(),
            key,
            pts90k: self.first_packet_rtp_ts,
        });
        self.has_fragments = false;
        self.last_good_frame = frame_index;
        self.consecutive_drops = 0;
    }

    /// One data packet of a complete frame, in order. `pkt` is the whole RTP
    /// packet.
    fn process(&mut self, pkt: &[u8], out: &mut Vec<VideoOut>) {
        let off = data_offset(pkt[0]);
        if pkt.len() < off + NV_HEADER_SIZE {
            return;
        }
        let rtp_ts = be32(pkt, 4);
        let nv = &pkt[off..off + NV_HEADER_SIZE];
        let d = &pkt[off + NV_HEADER_SIZE..];

        let stream_packet_index = (le32(nv, 0) >> 8) & 0xFF_FFFF;
        let frame_index = le32(nv, 4);
        let flags = nv[8];
        let block = (nv[11] >> 4) & 0x3;
        let last_block = (nv[11] >> 6) & 0x3;
        let edge = flags & !FLAG_CONTAINS_PIC_DATA;
        let first_packet = (edge == FLAG_SOF | FLAG_EOF || edge == FLAG_SOF) && block == 0;
        let last_packet = flags & FLAG_EOF != 0 && block == last_block;

        // Leftovers of a frame already given up on.
        if is_before32(frame_index, self.next_frame) {
            return;
        }

        // Recovery can, rarely, rebuild a corrupt packet that passes the
        // queue's checks; a break in the stream packet numbering catches
        // nearly all of those.
        let expected = self.last_packet_in_stream.wrapping_add(1) & 0xFF_FFFF;
        if is_before24(stream_packet_index, expected)
            || (flags & FLAG_SOF == 0 && stream_packet_index != expected)
        {
            self.abandon_frame(frame_index, out);
            return;
        }

        if first_packet {
            if is_before32(self.next_frame, frame_index) {
                // Whole frames were lost on the way.
                self.next_frame = frame_index;
                self.waiting_for_next_successful_frame = true;
                self.drop_frame_state(out);
            }
            self.frame_is_idr = false;
            self.first_packet_rtp_ts = rtp_ts;
        }

        self.last_packet_in_stream = stream_packet_index;

        let mut pos = 0;
        let mut header_size = 0;
        if first_packet && !d.is_empty() {
            // The frame type in the header is only needed for codecs whose
            // bitstream isn't parsed here.
            if self.version.at_least(7, 1, 350) && d.len() >= 4 && d[3] == 2 && !self.parse_nals {
                self.waiting_for_idr = false;
                self.waiting_for_next_successful_frame = false;
                self.frame_is_idr = true;
            }

            // H.264 and HEVC shrug off the zero padding FEC can leave at the
            // end; other codecs need the exact length of the last packet.
            if !self.parse_nals && d.len() >= 6 {
                self.last_packet_payload_len = u16::from_le_bytes([d[4], d[5]]);
            }

            header_size = frame_header_size(&self.version, d[0]);
            if d.len() >= header_size {
                pos = header_size;
            }

            if self.parse_nals {
                if start_code(&d[pos..]).is_none() {
                    // Not on a start code: resync on the next one, as
                    // decoders do.
                    skip_to_next_nal_or_end(d, &mut pos);
                }
                // An access unit delimiter and SEI messages may lead the
                // frame. Nothing downstream wants them.
                if self.is_aud(&d[pos..]) {
                    skip_to_next_nal_or_end(d, &mut pos);
                }
                while self.is_sei(&d[pos..]) {
                    skip_to_next_nal_or_end(d, &mut pos);
                }
            }
        }

        if self.parse_nals {
            if first_packet && self.is_idr_start(&d[pos..]) {
                self.process_slow(d, pos);
            } else {
                // Some encoders put a PPS in front of every P-frame, which
                // confuses some decoders.
                if first_packet && self.is_pps(&d[pos..]) {
                    skip_to_next_nal_or_end(d, &mut pos);
                }
                self.queue_fragment(&d[pos..]);
            }
        } else {
            let mut end = d.len();
            if last_packet {
                // The length covers the frame header when this packet also
                // carried it.
                let len = usize::from(self.last_packet_payload_len);
                if len > header_size && len - header_size <= d.len() - pos {
                    end = pos + len - header_size;
                } else {
                    self.abandon_frame(frame_index, out);
                    return;
                }
            }
            self.queue_fragment(&d[pos..end]);
        }

        if last_packet {
            self.next_frame = frame_index.wrapping_add(1);

            if self.waiting_for_idr {
                // Ask for the key frame only once a frame got through whole:
                // asking while the network is still losing packets only adds
                // to the congestion.
                if self.waiting_for_next_successful_frame {
                    request_idr(out);
                }
                self.waiting_for_next_successful_frame = false;
                self.drop_frame_state(out);
                return;
            }

            self.reassemble(frame_index, out);
        }
    }
}

/// The host's side of the video stream, for tests and a fake host: cuts
/// encoded frames into the datagrams a host sends, with Reed-Solomon parity
/// and optional encryption, so they can be fed to [`VideoReceiver`].
#[doc(hidden)]
#[cfg_attr(not(test), allow(dead_code))]
pub struct Packetizer {
    version: AppVersion,
    packet_size: usize,
    gcm: Option<Gcm>,
    next_seq: u16,
    next_stream_packet: u32,
    iv_counter: u32,
}

#[cfg_attr(not(test), allow(dead_code))]
impl Packetizer {
    /// `version`, `packet_size` and `encrypt_key` mean what they do in
    /// [`VideoParams`] (`packet_size` is the payload after the RTP header,
    /// 16-byte video header included). Sequence numbers start at 0.
    pub fn new(version: AppVersion, packet_size: u32, encrypt_key: Option<[u8; 16]>) -> Self {
        Packetizer {
            version,
            packet_size: (packet_size as usize).max(NV_HEADER_SIZE + 1),
            gcm: encrypt_key.as_ref().map(Gcm::new),
            next_seq: 0,
            next_stream_packet: 0,
            iv_counter: 0,
        }
    }

    /// The datagrams for one frame, in send order (each block's data packets,
    /// then its parity packets).
    ///
    /// - `frame_index`: the host's frame number; the first frame is 1 and
    ///   each next one is one higher (a skipped number reads as a lost frame).
    /// - `payload`: the encoded frame (Annex B for H.264/HEVC). A frame header
    ///   of the size the version expects is put in front of it.
    /// - `key`: marks a key frame in the frame header (only codecs whose
    ///   bitstream isn't parsed rely on it).
    /// - `pts90k`: the RTP timestamp, on the 90 kHz clock.
    /// - `fec_percentage`: parity packets per block as a percentage of its
    ///   data packets, rounded up. Frames too large for one 255-shard block
    ///   are split into up to four blocks on hosts that support that;
    ///   blocks that still don't fit go without parity.
    pub fn packetize(
        &mut self,
        frame_index: u32,
        payload: &[u8],
        key: bool,
        pts90k: u32,
        fec_percentage: u32,
    ) -> Vec<Vec<u8>> {
        let chunk = self.packet_size - NV_HEADER_SIZE;
        let header_size = frame_header_size(&self.version, 0x01);
        let mut frame = vec![0u8; header_size];
        frame.extend_from_slice(payload);
        let n = frame.len().div_ceil(chunk).max(1);
        let last_len = frame.len() - (n - 1) * chunk;
        if header_size >= 8 {
            frame[0] = 0x01;
            frame[3] = if key { 2 } else { 1 };
            frame[4..6].copy_from_slice(&(last_len as u16).to_le_bytes());
        }

        let multi_fec = self.version.at_least(7, 1, 431);
        let parity_for = |d: usize| (d * fec_percentage as usize).div_ceil(100);
        let blocks = if multi_fec {
            (1..=4usize)
                .find(|b| {
                    let d = n.div_ceil(*b);
                    d + parity_for(d) <= 255
                })
                .unwrap_or(4)
        } else {
            1
        };
        let per_block = n.div_ceil(blocks);
        let blocks = n.div_ceil(per_block);

        let rsz = self.packet_size + MAX_RTP_HEADER_SIZE;
        let mut out = Vec::new();
        for b in 0..blocks {
            let first = b * per_block;
            let count = per_block.min(n - first);
            let mut pct = fec_percentage as usize;
            if count + parity_for(count) > 255 {
                pct = 0;
            }
            let parity = (count * pct).div_ceil(100);
            let mfb = if multi_fec {
                ((blocks as u8 - 1) << 6) | ((b as u8) << 4)
            } else {
                0
            };
            let base_seq = self.next_seq;

            let mut shards: Vec<Vec<u8>> = vec![vec![0u8; rsz]; count + parity];
            for (x, s) in shards.iter_mut().enumerate() {
                Self::write_headers(
                    s,
                    base_seq.wrapping_add(x as u16),
                    pts90k,
                    frame_index,
                    mfb,
                    (x, count, pct),
                );
            }
            let mut lens = Vec::with_capacity(count);
            for (x, s) in shards.iter_mut().take(count).enumerate() {
                let i = first + x;
                let data = &frame[i * chunk..(i * chunk + chunk).min(frame.len())];
                let mut flags = FLAG_CONTAINS_PIC_DATA;
                if x == 0 {
                    flags |= FLAG_SOF;
                }
                if x == count - 1 {
                    flags |= FLAG_EOF;
                }
                let o = MAX_RTP_HEADER_SIZE;
                s[o..o + 4].copy_from_slice(&(self.next_stream_packet << 8).to_le_bytes());
                self.next_stream_packet = (self.next_stream_packet + 1) & 0xFF_FFFF;
                s[o + 8] = flags;
                s[o + NV_HEADER_SIZE..o + NV_HEADER_SIZE + data.len()].copy_from_slice(data);
                lens.push(o + NV_HEADER_SIZE + data.len());
            }
            if parity > 0 {
                if let Some(rs) = ReedSolomon::new(count, parity) {
                    let mut refs: Vec<&mut [u8]> =
                        shards.iter_mut().map(|s| s.as_mut_slice()).collect();
                    let _ = rs.encode(&mut refs);
                }
                // The host stamps its headers over the parity bytes, which is
                // why the receiver patches those fields on rebuilt packets.
                for (x, s) in shards.iter_mut().enumerate().skip(count) {
                    Self::write_headers(
                        s,
                        base_seq.wrapping_add(x as u16),
                        pts90k,
                        frame_index,
                        mfb,
                        (x, count, pct),
                    );
                }
            }
            self.next_seq = base_seq.wrapping_add((count + parity) as u16);

            for (x, mut s) in shards.into_iter().enumerate() {
                if x < count {
                    s.truncate(lens[x]);
                }
                out.push(self.seal(s, frame_index));
            }
        }
        out
    }

    /// The RTP header and the fields of the video header a host writes on
    /// every shard: frame number, FEC info and block numbers.
    fn write_headers(
        s: &mut [u8],
        seq: u16,
        ts: u32,
        frame_index: u32,
        mfb: u8,
        fec: (usize, usize, usize),
    ) {
        let (x, data, pct) = fec;
        s[0] = 0x80 | FLAG_EXTENSION;
        s[1] = 0;
        s[2..4].copy_from_slice(&seq.to_be_bytes());
        s[4..8].copy_from_slice(&ts.to_be_bytes());
        s[8..12].copy_from_slice(&0u32.to_be_bytes());
        let o = MAX_RTP_HEADER_SIZE;
        s[o + 4..o + 8].copy_from_slice(&frame_index.to_le_bytes());
        s[o + 10] = 0x10;
        s[o + 11] = mfb;
        let fec_info = ((x as u32) << 12) | ((data as u32) << 22) | ((pct as u32) << 4);
        s[o + 12..o + 16].copy_from_slice(&fec_info.to_le_bytes());
    }

    fn seal(&mut self, mut pkt: Vec<u8>, frame_index: u32) -> Vec<u8> {
        let Some(gcm) = &self.gcm else { return pkt };
        let mut iv = [0u8; 12];
        iv[..4].copy_from_slice(&self.iv_counter.to_le_bytes());
        self.iv_counter = self.iv_counter.wrapping_add(1);
        let tag = gcm.seal(&iv, &mut pkt).unwrap_or_default();
        let mut d = Vec::with_capacity(ENC_HEADER_SIZE + pkt.len());
        d.extend_from_slice(&iv);
        d.extend_from_slice(&frame_index.to_le_bytes());
        d.extend_from_slice(&tag);
        d.extend_from_slice(&pkt);
        d
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXTENDED: &str = "7.1.431.-1";
    const KEY: [u8; 16] = [7; 16];

    /// Bytes that never form a start code (no zeros), deterministic.
    fn noise(len: usize, seed: u32) -> Vec<u8> {
        let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
        (0..len)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                ((x >> 16) as u8).max(1)
            })
            .collect()
    }

    fn nal(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![0, 0, 0, 1, kind];
        v.extend_from_slice(body);
        v
    }

    fn h264_idr(len: usize, seed: u32) -> Vec<u8> {
        let mut f = nal(0x67, &noise(12, seed));
        f.extend(nal(0x68, &noise(4, seed + 1)));
        f.extend(nal(0x65, &noise(len, seed + 2)));
        f
    }

    fn h264_p(len: usize, seed: u32) -> Vec<u8> {
        nal(0x41, &noise(len, seed))
    }

    struct Rig {
        rx: VideoReceiver,
        tx: Packetizer,
    }

    impl Rig {
        fn new(version: &str, format: u32, packet_size: u32, key: Option<[u8; 16]>) -> Self {
            let version = AppVersion::parse(version);
            Rig {
                rx: VideoReceiver::new(VideoParams {
                    version,
                    video_format: format,
                    packet_size,
                    encrypted: key,
                }),
                tx: Packetizer::new(version, packet_size, key),
            }
        }

        fn h264() -> Self {
            Self::new(EXTENDED, video_format::H264, 1024, None)
        }

        fn feed<'a>(&mut self, pkts: impl IntoIterator<Item = &'a Vec<u8>>) -> Vec<VideoOut> {
            let mut out = Vec::new();
            for p in pkts {
                self.rx.on_packet(p, &mut out);
            }
            out
        }

        fn send(&mut self, frame: u32, payload: &[u8], key: bool, fec: u32) -> Vec<VideoOut> {
            let pkts = self.tx.packetize(frame, payload, key, frame * 1500, fec);
            self.feed(&pkts)
        }
    }

    fn frames(out: &[VideoOut]) -> Vec<(Bytes, bool, u32)> {
        out.iter()
            .filter_map(|o| match o {
                VideoOut::Frame { data, key, pts90k } => Some((data.clone(), *key, *pts90k)),
                _ => None,
            })
            .collect()
    }

    fn has_idr_request(out: &[VideoOut]) -> bool {
        out.contains(&VideoOut::RequestIdr)
    }

    fn fec_status_count(out: &[VideoOut]) -> usize {
        out.iter()
            .filter(|o| matches!(o, VideoOut::FecStatus(_)))
            .count()
    }

    #[test]
    fn frames_pass_through_intact() {
        let mut r = Rig::h264();
        assert!(!r.rx.received_data());
        let idr = h264_idr(5000, 1);
        let out = r.send(1, &idr, true, 20);
        assert_eq!(frames(&out), vec![(Bytes::from(idr), true, 1500)]);
        assert!(r.rx.received_data());
        assert!(r.rx.received_full_frame());

        let p = h264_p(3000, 2);
        let out = r.send(2, &p, false, 20);
        assert_eq!(frames(&out), vec![(Bytes::from(p), false, 3000)]);
        assert_eq!(fec_status_count(&out), 0);
        assert_eq!(r.rx.last_good_frame(), 2);
        assert_eq!(r.rx.last_seen_frame(), 2);
    }

    #[test]
    fn p_frames_before_the_first_key_frame_are_dropped() {
        let mut r = Rig::h264();
        assert!(frames(&r.send(1, &h264_p(500, 1), false, 0)).is_empty());
        assert!(!r.rx.received_full_frame());
        let idr = h264_idr(500, 2);
        assert_eq!(frames(&r.send(2, &idr, true, 0))[0].0, idr);
    }

    #[test]
    fn fec_recovers_dropped_data_packets() {
        let mut r = Rig::h264();
        let idr = h264_idr(20_000, 3);
        let mut pkts = r.tx.packetize(1, &idr, true, 90, 20);
        // 20 data packets and 4 parity: lose 4 data packets, not the last.
        assert_eq!(pkts.len(), 24);
        for i in [0, 4, 7, 15] {
            pkts[i].clear();
        }
        let out = r.feed(pkts.iter().filter(|p| !p.is_empty()));
        assert_eq!(frames(&out), vec![(Bytes::from(idr), true, 90)]);
        // Recovery is reported to extended hosts.
        assert_eq!(fec_status_count(&out), 1);
        let VideoOut::FecStatus(s) = out
            .iter()
            .find(|o| matches!(o, VideoOut::FecStatus(_)))
            .unwrap()
        else {
            unreachable!()
        };
        assert_eq!(u32::from_be_bytes(s[0..4].try_into().unwrap()), 1);
        assert_eq!(u16::from_be_bytes([s[10], s[11]]), 20); // total data
        assert_eq!(u16::from_be_bytes([s[12], s[13]]), 4); // total parity
        assert_eq!(u16::from_be_bytes([s[14], s[15]]), 16); // received data
        assert_eq!(s[18], 20);
        assert_eq!(s[20], 1);
    }

    #[test]
    fn fec_status_is_not_sent_to_other_hosts() {
        let mut r = Rig::new("7.1.431.0", video_format::H264, 1024, None);
        let idr = h264_idr(20_000, 3);
        let mut pkts = r.tx.packetize(1, &idr, true, 90, 20);
        pkts.remove(3);
        let out = r.feed(&pkts);
        assert_eq!(frames(&out)[0].0, idr);
        assert_eq!(fec_status_count(&out), 0);
    }

    #[test]
    fn lost_last_packet_recovers_with_zero_padding() {
        let mut r = Rig::h264();
        let idr = h264_idr(20_000, 4);
        let mut pkts = r.tx.packetize(1, &idr, true, 0, 20);
        assert_eq!(pkts.len(), 24);
        pkts.remove(19);
        let f = frames(&r.feed(&pkts));
        assert_eq!(&f[0].0[..idr.len()], &idr[..]);
        assert!(f[0].0[idr.len()..].iter().all(|&b| b == 0));
        assert!(f[0].0.len() > idr.len());
    }

    #[test]
    fn exact_length_codecs_trim_recovered_padding() {
        let mut r = Rig::new(EXTENDED, video_format::AV1_MAIN8, 1024, None);
        let frame = noise(10_000, 5);
        let mut pkts = r.tx.packetize(1, &frame, true, 7, 20);
        let n_data = 10_008usize.div_ceil(1008);
        pkts.remove(n_data - 1);
        let out = r.feed(&pkts);
        assert_eq!(frames(&out), vec![(Bytes::from(frame), true, 7)]);

        // Without the key flag an exact-length codec frame is a P-frame.
        let p = noise(3000, 6);
        assert_eq!(
            frames(&r.send(2, &p, false, 0)),
            vec![(Bytes::from(p), false, 3000)]
        );
    }

    #[test]
    fn too_many_losses_drop_until_the_next_key_frame() {
        let mut r = Rig::h264();
        assert_eq!(frames(&r.send(1, &h264_idr(4000, 1), true, 20)).len(), 1);

        // Frame 2: 10 data + 2 parity; lose 3 data packets.
        let mut lost = r.tx.packetize(2, &h264_p(10_000, 2), false, 3000, 20);
        assert_eq!(lost.len(), 12);
        lost.drain(0..3);
        let out = r.feed(&lost);
        assert!(frames(&out).is_empty());
        assert!(!has_idr_request(&out));
        assert_eq!(r.rx.last_seen_frame(), 2);

        // The next frame arrives whole: the loss is final, and a key frame is
        // asked for now that packets get through again.
        let out = r.send(3, &h264_p(2000, 3), false, 20);
        assert!(frames(&out).is_empty());
        assert!(has_idr_request(&out));
        assert_eq!(fec_status_count(&out), 1);

        // P-frames keep being dropped, without asking again.
        let out = r.send(4, &h264_p(2000, 4), false, 20);
        assert!(frames(&out).is_empty());
        assert!(!has_idr_request(&out));
        assert_eq!(r.rx.last_good_frame(), 1);

        let idr = h264_idr(3000, 5);
        let out = r.send(5, &idr, true, 20);
        assert_eq!(frames(&out), vec![(Bytes::from(idr), true, 7500)]);
        let p = h264_p(100, 6);
        assert_eq!(frames(&r.send(6, &p, false, 20))[0].0, p);
        assert_eq!(r.rx.last_good_frame(), 6);
    }

    #[test]
    fn a_whole_lost_frame_also_needs_a_key_frame() {
        let mut r = Rig::h264();
        r.send(1, &h264_idr(1000, 1), true, 0);
        let _never_sent = r.tx.packetize(2, &h264_p(1000, 2), false, 0, 0);
        let out = r.send(3, &h264_p(1000, 3), false, 0);
        assert!(frames(&out).is_empty());
        assert!(has_idr_request(&out));
    }

    #[test]
    fn out_of_order_packets() {
        let mut r = Rig::h264();
        // No parity: only reordering can complete these frames.
        let idr = h264_idr(8000, 7);
        let mut pkts = r.tx.packetize(1, &idr, true, 1, 0);
        pkts.reverse();
        assert_eq!(frames(&r.feed(&pkts))[0].0, idr);

        let p = h264_p(8000, 8);
        let mut pkts = r.tx.packetize(2, &p, false, 2, 0);
        for pair in pkts.chunks_mut(2) {
            pair.reverse();
        }
        // A duplicate is ignored.
        let dup = pkts[1].clone();
        pkts.insert(3, dup);
        assert_eq!(frames(&r.feed(&pkts)), vec![(Bytes::from(p), false, 2)]);

        // With parity, a reversed frame is rebuilt from parity before the
        // early data arrives; the late packets are then stale.
        let p = h264_p(8000, 9);
        let mut pkts = r.tx.packetize(3, &p, false, 3, 50);
        pkts.reverse();
        let out = r.feed(&pkts);
        assert_eq!(frames(&out), vec![(Bytes::from(p), false, 3)]);
    }

    #[test]
    fn encrypted_video_round_trips() {
        let mut r = Rig::new(EXTENDED, video_format::H264, 1024 - 32, Some(KEY));
        let idr = h264_idr(9000, 10);
        let mut pkts = r.tx.packetize(1, &idr, true, 11, 20);
        pkts.remove(2);
        // A tampered packet fails authentication and is ignored.
        let mut bad = pkts[0].clone();
        bad[40] ^= 1;
        pkts.insert(0, bad);
        assert_eq!(frames(&r.feed(&pkts)), vec![(Bytes::from(idr), true, 11)]);
        // Shards of a frame already delivered are skipped before decryption.
        let out = r.feed(&pkts);
        assert!(out.is_empty());

        let p = h264_p(4000, 11);
        assert_eq!(frames(&r.send(2, &p, false, 20))[0].0, p);
    }

    #[test]
    fn aud_sei_and_p_frame_pps_are_stripped() {
        let mut r = Rig::h264();
        let aud = nal(0x09, &[0xF0]);
        let sei = nal(0x06, &noise(20, 1));
        let sps = nal(0x67, &noise(10, 2));
        let pps = nal(0x68, &noise(4, 3));
        let idr = nal(0x65, &noise(3000, 4));

        let mut f = aud.clone();
        f.extend(&sei);
        f.extend(&sei);
        f.extend(&sps);
        f.extend(&pps);
        f.extend(&idr);
        let mut want = sps.clone();
        want.extend(&pps);
        want.extend(&idr);
        assert_eq!(
            frames(&r.send(1, &f, true, 0)),
            vec![(Bytes::from(want), true, 1500)]
        );

        let slice = nal(0x41, &noise(2000, 5));
        let mut f = aud.clone();
        f.extend(&sei);
        f.extend(&pps);
        f.extend(&slice);
        assert_eq!(
            frames(&r.send(2, &f, false, 0)),
            vec![(Bytes::from(slice), false, 3000)]
        );
    }

    #[test]
    fn hevc_key_frames_are_found() {
        let mut r = Rig::new(EXTENDED, video_format::H265, 1024, None);
        let mut f = nal(0x46, &[0x01, 0x50]); // AUD (type 35)
        let vps = nal(0x40, &[1, 2, 3, 4]);
        let sps = nal(0x42, &[1, 5, 6, 7]);
        let pps = nal(0x44, &[1, 8, 9]);
        let irap = nal(0x26, &noise(4000, 1)); // IDR_W_RADL (type 19)
        let mut want = vps.clone();
        want.extend(&sps);
        want.extend(&pps);
        want.extend(&irap);
        f.extend(&want);
        assert_eq!(
            frames(&r.send(1, &f, true, 10)),
            vec![(Bytes::from(want), true, 1500)]
        );
        let p = nal(0x02, &noise(500, 2));
        assert_eq!(
            frames(&r.send(2, &p, false, 10)),
            vec![(Bytes::from(p), false, 3000)]
        );
    }

    #[test]
    fn multi_block_frames_recover_per_block() {
        let mut r = Rig::new(EXTENDED, video_format::H264, 256, None);
        let idr = h264_idr(100_000, 12);
        let pkts = r.tx.packetize(1, &idr, true, 5, 20);
        // Find each block's data packets and lose two from the middle of each.
        let mut keep = Vec::new();
        let mut block_seen = [0usize; 4];
        for p in &pkts {
            let block = ((p[27] >> 4) & 3) as usize;
            let fec_info = le32(p, 28);
            let parity = (fec_info >> 12) & 0x3FF >= fec_info >> 22;
            block_seen[block] += 1;
            if !parity && (block_seen[block] == 5 || block_seen[block] == 9) {
                continue;
            }
            keep.push(p.clone());
        }
        let blocks = block_seen.iter().filter(|&&n| n > 0).count();
        assert!(blocks >= 2);
        let out = r.feed(&keep);
        assert_eq!(frames(&out), vec![(Bytes::from(idr), true, 5)]);
        // One recovery report per block.
        assert_eq!(fec_status_count(&out), blocks);
    }

    #[test]
    fn a_lost_block_loses_the_frame() {
        let mut r = Rig::new(EXTENDED, video_format::H264, 256, None);
        r.send(1, &h264_idr(1000, 1), true, 0);
        let pkts = r.tx.packetize(2, &h264_p(100_000, 2), false, 0, 0);
        // Drop one packet of block 0; without parity it can't complete.
        let out = r.feed(pkts.iter().skip(1));
        assert!(frames(&out).is_empty());
        let out = r.send(3, &h264_p(1000, 3), false, 0);
        assert!(frames(&out).is_empty());
        assert!(has_idr_request(&out));
        let idr = h264_idr(1000, 4);
        assert_eq!(frames(&r.send(4, &idr, true, 0))[0].0, idr);
    }

    #[test]
    fn legacy_hosts_use_single_blocks() {
        let mut r = Rig::new("7.1.400.0", video_format::H264, 1024, None);
        let idr = h264_idr(30_000, 13);
        let mut pkts = r.tx.packetize(1, &idr, true, 9, 10);
        pkts.remove(5);
        assert_eq!(frames(&r.feed(&pkts)), vec![(Bytes::from(idr), true, 9)]);
    }

    #[test]
    fn runts_and_garbage_are_ignored() {
        let mut r = Rig::h264();
        let mut out = Vec::new();
        r.rx.on_packet(&[0x90; 5], &mut out);
        r.rx.on_packet(&[0x90; 20], &mut out);
        r.rx.on_packet(&[0xFF; 3000], &mut out);
        assert!(r.rx.received_data());
        assert!(frames(&out).is_empty());
        let idr = h264_idr(2000, 1);
        assert_eq!(frames(&r.send(1, &idr, true, 10))[0].0, idr);
    }

    #[test]
    fn consecutive_drop_limit_requests_a_key_frame() {
        let mut r = Rig::h264();
        // Without a key frame, every P-frame is dropped; frames arrive whole,
        // so only the drop limit asks for a key frame.
        let mut requests = 0;
        for f in 1..=CONSECUTIVE_DROP_LIMIT {
            let out = r.send(f, &h264_p(100, f), false, 0);
            requests += out.iter().filter(|o| **o == VideoOut::RequestIdr).count();
        }
        assert_eq!(requests, 1);
    }

    #[test]
    fn steady_state_reuses_packet_buffers() {
        let mut r = Rig::h264();
        r.send(1, &h264_idr(20_000, 1), true, 20);
        let pooled = r.rx.queue.pool.len();
        for f in 2..20 {
            r.send(f, &h264_p(20_000, f), false, 20);
        }
        assert_eq!(r.rx.queue.pool.len(), pooled);
    }
}
