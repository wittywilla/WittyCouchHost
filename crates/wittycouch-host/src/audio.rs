// SPDX-License-Identifier: GPL-3.0-only
//! The audio receive path: RTP datagrams in, Opus packets out.
//!
//! The host sends each Opus packet as one RTP datagram (payload type 97) and,
//! for every four of them, two Reed-Solomon parity datagrams (payload type
//! 127). This module puts the data back in order, rebuilds up to two lost
//! packets per block of four, gives up on blocks that cannot be rebuilt, and
//! decrypts what it hands out. It owns no socket and no clock: the caller
//! passes each datagram and the current time in, and sleeps until
//! [`AudioReceiver::next_deadline`] when nothing arrives.
//!
//! It follows the reference client's audio queue step for step, so that a
//! stream behaves the same way under loss and reordering.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};

use crate::config::AppVersion;
use crate::crypto;
use crate::fec::ReedSolomon;

/// Every datagram starts with a plain 12-byte RTP header.
const RTP_HEADER_LEN: usize = 12;
/// Parity datagrams add a 12-byte header after the RTP one.
const FEC_HEADER_LEN: usize = 12;

const PAYLOAD_TYPE_AUDIO: u8 = 97;
const PAYLOAD_TYPE_FEC: u8 = 127;

const DATA_SHARDS: usize = 4;
const FEC_SHARDS: usize = 2;
const TOTAL_SHARDS: usize = DATA_SHARDS + FEC_SHARDS;

/// How many finished blocks are kept for reuse, so steady streaming does not
/// allocate a new block buffer for every four packets.
const CACHED_BLOCK_LIMIT: usize = 4;

/// The extra time to wait for a late shard once reordering has been seen.
const OOS_WAIT: Duration = Duration::from_millis(10);

/// The reference client reads into a buffer this big; anything longer is cut.
const MAX_PACKET_SIZE: usize = 1400;

/// The reference client's receive timeout. A gap this long after audio has
/// started means the host has no backlog left, so dropping stops early.
const RECV_POLL_TIMEOUT: Duration = Duration::from_millis(100);

/// Hosts that changed audio parity to the layout this queue relies on (fixed
/// shard size, blocks starting on a multiple of four) report this version or
/// newer. Older ones get their audio passed straight through.
const MIN_FEC_VERSION: (i32, i32, i32) = (7, 1, 415);

/// The parity matrix the host encodes audio with. It differs from the one
/// the generic Reed-Solomon construction gives, so it is set by hand.
const PARITY_MATRIX: [u8; DATA_SHARDS * FEC_SHARDS] =
    [0x77, 0x40, 0x38, 0x0e, 0xc7, 0xa7, 0x0d, 0x6c];

/// Whether 16-bit sequence number `x` comes before `y`, allowing for wrap.
fn is_before16(x: u16, y: u16) -> bool {
    x.wrapping_sub(y) > u16::MAX / 2
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// The RTP header fields the queue reads. `packet_type` is the whole second
/// byte, marker bit included, because that is what the reference compares.
#[derive(Clone, Copy, Debug)]
struct RtpHeader {
    packet_type: u8,
    seq: u16,
    ts: u32,
    ssrc: u32,
}

impl RtpHeader {
    /// `b` must hold at least [`RTP_HEADER_LEN`] bytes.
    fn parse(b: &[u8]) -> Self {
        Self {
            packet_type: b[1],
            seq: be16(b, 2),
            ts: be32(b, 4),
            ssrc: be32(b, 8),
        }
    }
}

/// What the stream is set up with.
pub(crate) struct AudioParams {
    /// The host's version; old hosts get no parity handling.
    pub version: AppVersion,
    /// Milliseconds of audio per packet, as negotiated (5 or 10).
    pub packet_duration_ms: u32,
    /// The remote-input key and the key id (the first four bytes of the
    /// remote-input IV, read big-endian), when audio is encrypted.
    pub encryption: Option<([u8; 16], u32)>,
}

/// Counters matching the reference client's audio statistics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AudioStats {
    /// Audio data datagrams that reached the queue.
    pub packets_audio: u32,
    /// Parity datagrams that reached the queue.
    pub packets_fec: u32,
    /// Data packets rebuilt from parity.
    pub packets_fec_recovered: u32,
    /// Blocks given up on because too much was lost.
    pub packets_fec_failed: u32,
    /// Data packets that arrived after their block was already finished.
    pub packets_oos: u32,
    /// Data datagrams too short to use.
    pub packets_invalid: u32,
    /// Parity datagrams that were malformed or did not fit the block.
    pub packets_fec_invalid: u32,
    /// Packets that failed to decrypt and were dropped.
    pub packets_decrypt_failed: u32,
}

/// One block of four data shards and two parity shards, in one buffer:
/// four whole RTP packets (`RTP_HEADER_LEN + block_size` each) followed by
/// two parity shards (`block_size` each). The data shards Reed-Solomon works
/// on are the packets' payloads, so the RTP headers sit between them.
struct Block {
    base_seq: u16,
    base_ts: u32,
    ssrc: u32,
    payload_type: u8,
    block_size: usize,
    buf: Vec<u8>,
    /// Which shards have not arrived (or been rebuilt) yet.
    missing: [bool; TOTAL_SHARDS],
    data_received: u8,
    fec_received: u8,
    /// All data is present; later shards for this block are ignored.
    fully_reassembled: bool,
    /// The next data shard to hand out.
    next_index: usize,
    /// Hand out what there is, with gaps, because the rest is not coming.
    allow_discontinuity: bool,
    queued_at: Instant,
}

impl Block {
    fn new(block_size: usize, now: Instant) -> Self {
        Self {
            base_seq: 0,
            base_ts: 0,
            ssrc: 0,
            payload_type: 0,
            block_size,
            buf: vec![0; DATA_SHARDS * (RTP_HEADER_LEN + block_size) + FEC_SHARDS * block_size],
            missing: [true; TOTAL_SHARDS],
            data_received: 0,
            fec_received: 0,
            fully_reassembled: false,
            next_index: 0,
            allow_discontinuity: false,
            queued_at: now,
        }
    }

    fn packet_len(&self) -> usize {
        RTP_HEADER_LEN + self.block_size
    }

    fn data_slot(&self, i: usize) -> &[u8] {
        let n = self.packet_len();
        &self.buf[i * n..(i + 1) * n]
    }

    fn data_slot_mut(&mut self, i: usize) -> &mut [u8] {
        let n = self.packet_len();
        &mut self.buf[i * n..(i + 1) * n]
    }

    fn fec_slot_mut(&mut self, i: usize) -> &mut [u8] {
        let at = DATA_SHARDS * self.packet_len() + i * self.block_size;
        &mut self.buf[at..at + self.block_size]
    }

    /// The six shards in Reed-Solomon order: four payloads, then parity.
    fn shards_mut(&mut self) -> [&mut [u8]; TOTAL_SHARDS] {
        let n = self.packet_len();
        let bs = self.block_size;
        let (data, fec) = self.buf.split_at_mut(DATA_SHARDS * n);
        let (f0, f1) = fec.split_at_mut(bs);
        let mut it = data
            .chunks_exact_mut(n)
            .map(|p| &mut p[RTP_HEADER_LEN..])
            .chain([f0, f1]);
        std::array::from_fn(|_| it.next().unwrap_or_default())
    }
}

/// What adding a datagram to the queue did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddResult {
    /// Nothing to hand out.
    Nothing,
    /// The datagram itself is the next packet: hand it out directly.
    HandleNow,
    /// Queued packets can be handed out now.
    Ready,
}

/// The reordering and recovery queue.
struct Queue {
    /// Blocks waiting, oldest first, sorted by base sequence number.
    blocks: VecDeque<Block>,
    /// Finished blocks kept for reuse; the last one is reused first.
    free: Vec<Block>,
    rs: ReedSolomon,
    duration_ms: u32,
    /// The sequence number to hand out next.
    next_seq: u16,
    /// Blocks before this one are finished; their packets are dropped.
    oldest_base_seq: u16,
    last_oos_seq: u16,
    /// Reordering has been seen lately, so incomplete blocks get a grace
    /// period before being given up on.
    received_oos: bool,
    /// No block has been finished yet, so nothing counts as out of order.
    synchronizing: bool,
    incompatible: bool,
    stats: AudioStats,
}

impl Queue {
    fn new(version: AppVersion, duration_ms: u32) -> Self {
        let (a, b, c) = MIN_FEC_VERSION;
        Self {
            blocks: VecDeque::new(),
            free: Vec::new(),
            rs: ReedSolomon::with_parity_matrix(DATA_SHARDS, FEC_SHARDS, &PARITY_MATRIX)
                .expect("the audio parity matrix fits a 4+2 code"),
            duration_ms,
            next_seq: 0,
            oldest_base_seq: 0,
            last_oos_seq: 0,
            received_oos: false,
            // Wait for the first whole block before judging loss or order.
            synchronizing: true,
            incompatible: !version.at_least(a, b, c),
            stats: AudioStats::default(),
        }
    }

    /// The grace period for a block once reordering has been seen. The
    /// reference measures it in microseconds but adds the block's duration
    /// in milliseconds without scaling it, so the block's own length only
    /// counts as microseconds. That is kept so timing matches exactly.
    fn oos_wait(&self) -> Duration {
        Duration::from_micros(u64::from(self.duration_ms) * DATA_SHARDS as u64) + OOS_WAIT
    }

    /// The reference's clock counts whole microseconds and waits for more
    /// than the grace period, so the first moment it gives up is one
    /// microsecond after it.
    fn give_up_at(&self, queued_at: Instant) -> Instant {
        queued_at + self.oos_wait() + Duration::from_micros(1)
    }

    fn add(&mut self, pkt: &[u8], hdr: RtpHeader, now: Instant) -> AddResult {
        if self.incompatible {
            // Old hosts: pass data straight to the decoder and ignore parity.
            // Reordering and duplicates are not handled in this mode.
            return if hdr.packet_type == PAYLOAD_TYPE_AUDIO {
                AddResult::HandleNow
            } else {
                AddResult::Nothing
            };
        }

        let Some(idx) = self.block_for_packet(pkt, hdr, now) else {
            return AddResult::Nothing;
        };

        if hdr.packet_type == PAYLOAD_TYPE_AUDIO {
            let block = &mut self.blocks[idx];
            let pos = usize::from(hdr.seq.wrapping_sub(block.base_seq));
            if !block.missing[pos] {
                // A duplicate.
                return AddResult::Nothing;
            }
            block.data_slot_mut(pos).copy_from_slice(pkt);
            block.missing[pos] = false;
            block.data_received += 1;

            // The common case: the very packet the decoder needs next. It is
            // handed out directly and the block notes it as delivered.
            if hdr.seq == self.next_seq {
                self.next_seq = hdr.seq.wrapping_add(1);
                block.next_index += 1;
                if self.next_seq == block.base_seq.wrapping_add(DATA_SHARDS as u16) {
                    debug_assert_eq!(idx, 0);
                    self.free_block(idx);
                }
                return AddResult::HandleNow;
            }
        } else {
            let block = &mut self.blocks[idx];
            let shard = usize::from(pkt[RTP_HEADER_LEN]);
            if !block.missing[DATA_SHARDS + shard] {
                return AddResult::Nothing;
            }
            block
                .fec_slot_mut(shard)
                .copy_from_slice(&pkt[RTP_HEADER_LEN + FEC_HEADER_LEN..]);
            block.missing[DATA_SHARDS + shard] = false;
            block.fec_received += 1;
        }

        if self.complete_block(idx) {
            self.blocks[idx].fully_reassembled = true;
        }

        if !self.has_packet_ready() {
            self.handle_missing(now);
        }

        if self.has_packet_ready() {
            AddResult::Ready
        } else {
            AddResult::Nothing
        }
    }

    /// Finds or creates the block a datagram belongs to. `None` means the
    /// datagram is not wanted.
    fn block_for_packet(&mut self, pkt: &[u8], hdr: RtpHeader, now: Instant) -> Option<usize> {
        let (payload_type, base_seq, base_ts, ssrc, block_size);

        if hdr.packet_type == PAYLOAD_TYPE_AUDIO {
            self.stats.packets_audio += 1;

            // Remember recent reordering: it means late shards do turn up, so
            // incomplete blocks are worth a short wait.
            if !self.synchronizing && is_before16(hdr.seq, self.oldest_base_seq) {
                self.last_oos_seq = hdr.seq;
                self.stats.packets_oos += 1;
                self.received_oos = true;
            } else if self.received_oos && is_before16(self.oldest_base_seq, self.last_oos_seq) {
                // A cheap way to tell that more than half the sequence space
                // has gone by without reordering: stop waiting again.
                self.received_oos = false;
            }

            // Data packets carry no block header, so derive it. Blocks start
            // on multiples of four.
            payload_type = hdr.packet_type;
            base_seq = (hdr.seq / DATA_SHARDS as u16) * DATA_SHARDS as u16;
            base_ts = hdr.ts.wrapping_sub(
                u32::from(hdr.seq.wrapping_sub(base_seq)).wrapping_mul(self.duration_ms),
            );
            ssrc = hdr.ssrc;
            block_size = pkt.len() - RTP_HEADER_LEN;
        } else if hdr.packet_type == PAYLOAD_TYPE_FEC {
            if pkt.len() < RTP_HEADER_LEN + FEC_HEADER_LEN {
                self.stats.packets_fec_invalid += 1;
                return None;
            }
            self.stats.packets_fec += 1;

            let fec = &pkt[RTP_HEADER_LEN..];
            payload_type = fec[1];
            base_seq = be16(fec, 2);
            base_ts = be32(fec, 4);
            ssrc = be32(fec, 8);

            if usize::from(fec[0]) >= FEC_SHARDS {
                self.stats.packets_fec_invalid += 1;
                return None;
            }

            if base_seq % DATA_SHARDS as u16 != 0 {
                // The queue relies on blocks starting on a multiple of four;
                // a host that does otherwise gets parity handling turned off.
                self.stats.packets_fec_invalid += 1;
                self.incompatible = true;
                return None;
            }

            block_size = pkt.len() - RTP_HEADER_LEN - FEC_HEADER_LEN;
        } else {
            return None;
        }

        // At the start, begin at the next block boundary, so a block whose
        // start was missed is not reported as a loss.
        if self.synchronizing && self.oldest_base_seq == 0 {
            let start = base_seq.wrapping_add(DATA_SHARDS as u16);
            self.next_seq = start;
            self.oldest_base_seq = start;
            return None;
        }

        // The block is already finished.
        if is_before16(base_seq, self.oldest_base_seq) {
            return None;
        }

        let mut insert_at = self.blocks.len();
        for (i, existing) in self.blocks.iter().enumerate() {
            if existing.base_seq == base_seq {
                if existing.block_size != block_size {
                    // Shards of different sizes cannot be combined; some
                    // hosts vary packet sizes, and they get parity handling
                    // turned off.
                    self.stats.packets_fec_invalid += 1;
                    self.incompatible = true;
                    return None;
                }
                return (!existing.fully_reassembled).then_some(i);
            } else if is_before16(base_seq, existing.base_seq) {
                insert_at = i;
                break;
            }
        }

        let mut block = self.allocate_block(block_size, now);
        block.base_seq = base_seq;
        block.base_ts = base_ts;
        block.ssrc = ssrc;
        block.payload_type = payload_type;
        self.blocks.insert(insert_at, block);
        Some(insert_at)
    }

    /// A cleared block, reusing a cached buffer when its size fits. Like the
    /// reference, only the most recently cached block is tried; one of the
    /// wrong size is dropped so the cache refills with the right size.
    fn allocate_block(&mut self, block_size: usize, now: Instant) -> Block {
        let mut block = match self.free.pop() {
            Some(b) if b.block_size == block_size => b,
            _ => return Block::new(block_size, now),
        };
        block.missing = [true; TOTAL_SHARDS];
        block.data_received = 0;
        block.fec_received = 0;
        block.fully_reassembled = false;
        block.next_index = 0;
        block.allow_discontinuity = false;
        block.queued_at = now;
        block
    }

    /// Removes a finished block (normally the oldest) and caches its buffer.
    fn free_block(&mut self, idx: usize) {
        let Some(block) = self.blocks.remove(idx) else {
            return;
        };
        self.oldest_base_seq = block.base_seq.wrapping_add(DATA_SHARDS as u16);
        // Finishing a block, whole or not, means we are in step with the host.
        self.synchronizing = false;
        if self.free.len() < CACHED_BLOCK_LIMIT {
            self.free.push(block);
        }
    }

    /// Whether the block now holds all its data, rebuilding what parity
    /// allows. Rebuilt packets get the RTP header they would have had.
    fn complete_block(&mut self, idx: usize) -> bool {
        let duration_ms = self.duration_ms;
        let block = &mut self.blocks[idx];
        if usize::from(block.data_received + block.fec_received) < DATA_SHARDS {
            return false;
        }
        if usize::from(block.data_received) == DATA_SHARDS {
            return true;
        }

        // Empty payloads have nothing to rebuild.
        if block.block_size > 0 {
            let missing = block.missing;
            let mut shards = block.shards_mut();
            if self.rs.reconstruct(&mut shards, &missing).is_err() {
                return false;
            }
        }

        for i in 0..DATA_SHARDS {
            if block.missing[i] {
                let seq = block.base_seq.wrapping_add(i as u16);
                let ts = block
                    .base_ts
                    .wrapping_add((i as u32).wrapping_mul(duration_ms));
                let (payload_type, ssrc) = (block.payload_type, block.ssrc);
                let slot = block.data_slot_mut(i);
                slot[0] = 0x80; // RTP version 2
                slot[1] = payload_type;
                slot[2..4].copy_from_slice(&seq.to_be_bytes());
                slot[4..8].copy_from_slice(&ts.to_be_bytes());
                slot[8..12].copy_from_slice(&ssrc.to_be_bytes());
                block.missing[i] = false;
            }
        }

        self.stats.packets_fec_recovered += (DATA_SHARDS - usize::from(block.data_received)) as u32;
        true
    }

    fn has_packet_ready(&self) -> bool {
        self.blocks.front().is_some_and(|h| {
            (h.missing.get(h.next_index) == Some(&false)
                && h.base_seq.wrapping_add(h.next_index as u16) == self.next_seq)
                || h.allow_discontinuity
        })
    }

    /// Decides whether to stop waiting for what the next packet needs.
    fn handle_missing(&mut self, now: Instant) {
        let Some(head) = self.blocks.front() else {
            return;
        };

        // The packet we wait for is older than every queued block: its whole
        // block was lost. Jump to the oldest block. Gaps are not allowed
        // here, since only one packet of that block may have arrived so far.
        if is_before16(self.next_seq, head.base_seq) {
            self.next_seq = head.base_seq;
            self.oldest_base_seq = head.base_seq;
            return;
        }

        // Wait until a second block exists before giving up on the first.
        if self.blocks.len() == 1 {
            return;
        }

        // Without recent reordering, a gap means loss: give up at once.
        // Otherwise allow a short wait for late shards.
        let give_up_at = self.give_up_at(head.queued_at);
        if !self.received_oos || now >= give_up_at {
            self.stats.packets_fec_failed += 1;
            if let Some(head) = self.blocks.front_mut() {
                head.allow_discontinuity = true;
            }
        }
    }

    /// Hands out every packet that is ready, in order. A lost packet comes
    /// out as an empty `Bytes`, so the decoder can conceal the gap.
    fn drain(&mut self, enc: Option<&Encryption>, out: &mut Vec<Bytes>) {
        loop {
            if let Some(head) = self.blocks.front_mut()
                && head.allow_discontinuity
                && head.missing[head.next_index]
            {
                head.next_index += 1;
                self.next_seq = self.next_seq.wrapping_add(1);
                if head.next_index == DATA_SHARDS {
                    self.free_block(0);
                }
                out.push(Bytes::new());
                continue;
            }

            if !self.has_packet_ready() {
                break;
            }
            let head = &mut self.blocks[0];
            let slot = head.data_slot(head.next_index);
            emit(
                enc,
                be16(slot, 2),
                &slot[RTP_HEADER_LEN..],
                &mut self.stats,
                out,
            );
            head.next_index += 1;
            self.next_seq = self.next_seq.wrapping_add(1);
            if head.next_index == DATA_SHARDS {
                self.free_block(0);
            }
        }
    }
}

struct Encryption {
    key: [u8; 16],
    key_id: u32,
}

/// Decrypts (if needed) and hands out one Opus packet. A packet that fails
/// to decrypt is dropped, as the reference does.
fn emit(
    enc: Option<&Encryption>,
    seq: u16,
    payload: &[u8],
    stats: &mut AudioStats,
    out: &mut Vec<Bytes>,
) {
    let Some(enc) = enc else {
        out.push(Bytes::copy_from_slice(payload));
        return;
    };
    let mut buf = BytesMut::from(payload);
    match crypto::cbc_decrypt(&enc.key, &audio_iv(enc.key_id, seq), &mut buf) {
        Some(len) => {
            buf.truncate(len);
            out.push(buf.freeze());
        }
        None => stats.packets_decrypt_failed += 1,
    }
}

/// The CBC IV for a packet: the key id plus the RTP sequence number,
/// big-endian, in the first four bytes; the rest zero.
fn audio_iv(key_id: u32, seq: u16) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&key_id.wrapping_add(u32::from(seq)).to_be_bytes());
    iv
}

/// Turns audio datagrams into Opus packets ready to decode.
pub(crate) struct AudioReceiver {
    queue: Queue,
    encryption: Option<Encryption>,
    /// Data packets still to drop at the start: the host buffers audio
    /// before we are ready, and playing that backlog would add latency.
    packets_to_drop: u32,
    received_data: bool,
    last_datagram: Option<Instant>,
}

impl AudioReceiver {
    pub fn new(p: AudioParams) -> Self {
        Self {
            queue: Queue::new(p.version, p.packet_duration_ms),
            encryption: p.encryption.map(|(key, key_id)| Encryption { key, key_id }),
            // Half a second of packets.
            packets_to_drop: 500u32.checked_div(p.packet_duration_ms).unwrap_or(0),
            received_data: false,
            last_datagram: None,
        }
    }

    /// One UDP datagram from the audio socket; appends Opus packets ready to
    /// decode, in order. An empty packet stands for one that was lost: run
    /// the decoder's loss concealment for it.
    pub fn on_packet(&mut self, datagram: &[u8], now: Instant, out: &mut Vec<Bytes>) {
        // The reference's receive call times out after a quiet spell; once
        // audio has started, that means the host has no backlog left.
        if self.received_data
            && self
                .last_datagram
                .is_some_and(|t| now.saturating_duration_since(t) >= RECV_POLL_TIMEOUT)
        {
            self.packets_to_drop = 0;
        }
        self.last_datagram = Some(now);

        let pkt = &datagram[..datagram.len().min(MAX_PACKET_SIZE)];
        if pkt.len() < RTP_HEADER_LEN {
            return;
        }
        let hdr = RtpHeader::parse(pkt);
        self.received_data = true;

        if self.packets_to_drop > 0 {
            // Only data packets count towards the half second.
            if hdr.packet_type == PAYLOAD_TYPE_AUDIO {
                self.packets_to_drop -= 1;
            }
            return;
        }

        match self.queue.add(pkt, hdr, now) {
            AddResult::Nothing => {}
            AddResult::HandleNow => emit(
                self.encryption.as_ref(),
                hdr.seq,
                &pkt[RTP_HEADER_LEN..],
                &mut self.queue.stats,
                out,
            ),
            AddResult::Ready => self.queue.drain(self.encryption.as_ref(), out),
        }
    }

    /// When [`AudioReceiver::on_timer`] must next run: the end of the short
    /// wait for late shards, if a block is waiting on one.
    pub fn next_deadline(&self) -> Option<Instant> {
        let q = &self.queue;
        if q.incompatible || !q.received_oos || q.blocks.len() < 2 || q.has_packet_ready() {
            return None;
        }
        q.blocks.front().map(|h| q.give_up_at(h.queued_at))
    }

    /// Gives up on late shards whose wait is over and hands out what that
    /// releases. The reference only checks this when the next datagram
    /// arrives; checking at the deadline gives the same decision without
    /// depending on more traffic.
    pub fn on_timer(&mut self, now: Instant, out: &mut Vec<Bytes>) {
        if self.queue.incompatible {
            return;
        }
        if !self.queue.has_packet_ready() {
            self.queue.handle_missing(now);
        }
        if self.queue.has_packet_ready() {
            self.queue.drain(self.encryption.as_ref(), out);
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    /// Whether any audio datagram has arrived.
    pub fn received_data(&self) -> bool {
        self.received_data
    }

    #[cfg_attr(not(test), allow(dead_code))]
    /// Whether the host is too old for audio parity or broke its rules
    /// (blocks not on multiples of four, or shards of differing sizes). Audio
    /// still plays, passed straight through without reordering or recovery.
    pub fn incompatible(&self) -> bool {
        self.queue.incompatible
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn stats(&self) -> &AudioStats {
        &self.queue.stats
    }
}

/// Builds the datagrams a host would send for a run of Opus packets, for
/// tests and a fake host.
///
/// Packet `i` of `payloads` gets sequence number `start_seq + i` and
/// timestamp `start_ts + i * duration_ms`, both wrapping, and is encrypted
/// when `encryption` (key, key id) is given. After each block of four data
/// packets whose sequence numbers start on a multiple of four, and all of
/// which are in `payloads`, come its two parity datagrams. A block whose
/// (encrypted) payloads differ in length or are empty gets no parity, since
/// shards must share one size.
///
/// The parity datagrams' own RTP sequence number and timestamp repeat the
/// block's last data packet; the receiver ignores them.
#[doc(hidden)]
pub fn packetize<P: AsRef<[u8]>>(
    payloads: &[P],
    start_seq: u16,
    start_ts: u32,
    ssrc: u32,
    duration_ms: u32,
    encryption: Option<([u8; 16], u32)>,
) -> Vec<Vec<u8>> {
    let rs = ReedSolomon::with_parity_matrix(DATA_SHARDS, FEC_SHARDS, &PARITY_MATRIX)
        .expect("the audio parity matrix fits a 4+2 code");
    let mut out = Vec::new();
    let mut block: Vec<Vec<u8>> = Vec::with_capacity(DATA_SHARDS);

    for (i, p) in payloads.iter().enumerate() {
        let seq = start_seq.wrapping_add(i as u16);
        let ts = start_ts.wrapping_add((i as u32).wrapping_mul(duration_ms));
        let body = match &encryption {
            Some((key, key_id)) => crypto::cbc_encrypt(key, &audio_iv(*key_id, seq), p.as_ref()),
            None => p.as_ref().to_vec(),
        };

        let mut dgram = Vec::with_capacity(RTP_HEADER_LEN + body.len());
        dgram.extend_from_slice(&rtp_header(PAYLOAD_TYPE_AUDIO, seq, ts, ssrc));
        dgram.extend_from_slice(&body);
        out.push(dgram);

        let pos = usize::from(seq % DATA_SHARDS as u16);
        if pos == 0 {
            block.clear();
        }
        // Only blocks seen from their first packet get parity.
        if block.len() == pos {
            block.push(body);
        }
        if pos == DATA_SHARDS - 1 && block.len() == DATA_SHARDS {
            let bs = block[0].len();
            if bs == 0 || block.iter().any(|b| b.len() != bs) {
                continue;
            }
            let mut parity = vec![vec![0u8; bs]; FEC_SHARDS];
            {
                let mut shards: Vec<&mut [u8]> = block
                    .iter_mut()
                    .chain(parity.iter_mut())
                    .map(Vec::as_mut_slice)
                    .collect();
                rs.encode(&mut shards).expect("shards share one size");
            }
            let base_seq = seq.wrapping_sub(DATA_SHARDS as u16 - 1);
            let base_ts = ts.wrapping_sub(((DATA_SHARDS - 1) as u32).wrapping_mul(duration_ms));
            for (shard, data) in parity.iter().enumerate() {
                let mut dgram = Vec::with_capacity(RTP_HEADER_LEN + FEC_HEADER_LEN + bs);
                dgram.extend_from_slice(&rtp_header(PAYLOAD_TYPE_FEC, seq, ts, ssrc));
                dgram.push(shard as u8);
                dgram.push(PAYLOAD_TYPE_AUDIO);
                dgram.extend_from_slice(&base_seq.to_be_bytes());
                dgram.extend_from_slice(&base_ts.to_be_bytes());
                dgram.extend_from_slice(&ssrc.to_be_bytes());
                dgram.extend_from_slice(data);
                out.push(dgram);
            }
        }
    }
    out
}

fn rtp_header(packet_type: u8, seq: u16, ts: u32, ssrc: u32) -> [u8; RTP_HEADER_LEN] {
    let mut h = [0u8; RTP_HEADER_LEN];
    h[0] = 0x80;
    h[1] = packet_type;
    h[2..4].copy_from_slice(&seq.to_be_bytes());
    h[4..8].copy_from_slice(&ts.to_be_bytes());
    h[8..12].copy_from_slice(&ssrc.to_be_bytes());
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    const DUR: u32 = 5;
    const SSRC: u32 = 0x1234_5678;
    const KEY: [u8; 16] = *b"0123456789abcdef";

    fn receiver(version: &str, encryption: Option<([u8; 16], u32)>) -> AudioReceiver {
        AudioReceiver::new(AudioParams {
            version: AppVersion::parse(version),
            packet_duration_ms: DUR,
            encryption,
        })
    }

    fn modern(encryption: Option<([u8; 16], u32)>) -> AudioReceiver {
        receiver("7.1.431.-1", encryption)
    }

    /// Distinct 20-byte payloads (a constant-bitrate stream keeps sizes equal).
    fn payloads(n: usize) -> Vec<Vec<u8>> {
        (0..n)
            .map(|i| {
                let mut p = vec![0xA5u8; 20];
                p[..4].copy_from_slice(&(i as u32).to_be_bytes());
                p
            })
            .collect()
    }

    fn seq_of(d: &[u8]) -> u16 {
        be16(d, 2)
    }

    fn is_fec(d: &[u8]) -> bool {
        d[1] == PAYLOAD_TYPE_FEC
    }

    fn fec_base(d: &[u8]) -> u16 {
        be16(d, RTP_HEADER_LEN + 2)
    }

    fn feed<'a>(
        rx: &mut AudioReceiver,
        dgrams: impl IntoIterator<Item = &'a Vec<u8>>,
        now: Instant,
    ) -> Vec<Bytes> {
        let mut out = Vec::new();
        for d in dgrams {
            rx.on_packet(d, now, &mut out);
        }
        out
    }

    fn expect(p: &[Vec<u8>], range: std::ops::Range<usize>) -> Vec<Bytes> {
        p[range].iter().map(|x| Bytes::copy_from_slice(x)).collect()
    }

    #[test]
    fn in_order_after_drop_window() {
        let p = payloads(120);
        let d = packetize(&p, 0, 1000, SSRC, DUR, None);
        let mut rx = modern(None);
        assert!(!rx.received_data());
        let out = feed(&mut rx, &d, Instant::now());
        assert!(rx.received_data());
        // Data 0..100 is dropped. The parity for block 96 follows 99 and is
        // the first datagram queued: it synchronises the queue to block 100.
        assert_eq!(out, expect(&p, 100..120));
        assert_eq!(rx.next_deadline(), None);
        assert!(!rx.incompatible());
        assert!(rx.queue.free.len() <= CACHED_BLOCK_LIMIT);
    }

    #[test]
    fn in_order_across_sequence_wrap() {
        let p = payloads(200);
        let d = packetize(&p, 65400, 0xFFFF_FF00, SSRC, DUR, None);
        let mut rx = modern(None);
        let out = feed(&mut rx, &d, Instant::now());
        assert_eq!(out, expect(&p, 100..200));
    }

    #[test]
    fn recovers_one_and_two_lost_per_block() {
        let p = payloads(124);
        let d = packetize(&p, 0, 0, SSRC, DUR, None);
        let lost = [109u16, 113, 114, 118, 119];
        let mut rx = modern(None);
        let kept = d.iter().filter(|x| is_fec(x) || !lost.contains(&seq_of(x)));
        let out = feed(&mut rx, kept, Instant::now());
        assert_eq!(out, expect(&p, 100..124));
        assert_eq!(rx.stats().packets_fec_recovered, 5);
        assert_eq!(rx.stats().packets_fec_failed, 0);
    }

    #[test]
    fn recovers_lost_first_packet_of_block_with_one_parity_shard() {
        let p = payloads(112);
        let d = packetize(&p, 0, 0, SSRC, DUR, None);
        let mut rx = modern(None);
        // Lose data 108 and the first parity shard of its block.
        let kept = d.iter().filter(|x| {
            if is_fec(x) {
                !(fec_base(x) == 108 && x[RTP_HEADER_LEN] == 0)
            } else {
                seq_of(x) != 108
            }
        });
        let out = feed(&mut rx, kept, Instant::now());
        assert_eq!(out, expect(&p, 100..112));
    }

    #[test]
    fn reorders_out_of_order_arrival() {
        let p = payloads(124);
        let mut d = packetize(&p, 0, 0, SSRC, DUR, None);
        // Swap neighbours inside blocks, and move a parity datagram ahead of
        // its block's data.
        let pos =
            |d: &[Vec<u8>], s: u16| d.iter().position(|x| !is_fec(x) && seq_of(x) == s).unwrap();
        let (a, b) = (pos(&d, 112), pos(&d, 113));
        d.swap(a, b);
        let (a, b) = (pos(&d, 117), pos(&d, 119));
        d.swap(a, b);
        let f = d
            .iter()
            .position(|x| is_fec(x) && fec_base(x) == 108)
            .unwrap();
        let fec = d.remove(f);
        let at = pos(&d, 108);
        d.insert(at, fec);

        let mut rx = modern(None);
        let out = feed(&mut rx, &d, Instant::now());
        assert_eq!(out, expect(&p, 100..124));
    }

    #[test]
    fn duplicates_are_ignored() {
        let p = payloads(112);
        let d = packetize(&p, 0, 0, SSRC, DUR, None);
        let mut rx = modern(None);
        let mut out = Vec::new();
        let t = Instant::now();
        for x in &d {
            rx.on_packet(x, t, &mut out);
            rx.on_packet(x, t, &mut out);
        }
        // Copies count towards the dropped half second too, so it ends after
        // data 49; block 48's parity then synchronises the queue to block 52.
        assert_eq!(out, expect(&p, 52..112));
    }

    /// Feeds everything before block 108.
    fn setup_loss(rx: &mut AudioReceiver, d: &[Vec<u8>], t: Instant) {
        let first = d.iter().filter(|x| {
            if is_fec(x) {
                fec_base(x) < 108
            } else {
                seq_of(x) < 108
            }
        });
        let out = feed(rx, first, t);
        assert_eq!(out.len(), 8);
    }

    fn data(d: &[Vec<u8>], s: u16) -> &Vec<u8> {
        d.iter().find(|x| !is_fec(x) && seq_of(x) == s).unwrap()
    }

    #[test]
    fn unrecoverable_block_skips_at_once_without_reordering() {
        let p = payloads(116);
        let d = packetize(&p, 0, 0, SSRC, DUR, None);
        let t = Instant::now();
        let mut rx = modern(None);
        setup_loss(&mut rx, &d, t);
        // Block 108: only 108 arrives; nothing else of it.
        let mut out = feed(&mut rx, [data(&d, 108)], t);
        assert_eq!(rx.next_deadline(), None);
        // The next block's first packet shows the loss; with no reordering
        // seen, the gaps are handed out straight away.
        out.extend(feed(&mut rx, [data(&d, 112)], t));
        let mut want = expect(&p, 108..109);
        want.extend([Bytes::new(), Bytes::new(), Bytes::new()]);
        want.extend(expect(&p, 112..113));
        assert_eq!(out, want);
        assert_eq!(rx.stats().packets_fec_failed, 1);
        assert_eq!(rx.next_deadline(), None);
    }

    #[test]
    fn unrecoverable_block_waits_for_late_shards_after_reordering() {
        let p = payloads(116);
        let d = packetize(&p, 0, 0, SSRC, DUR, None);
        let t0 = Instant::now();
        let mut rx = modern(None);
        setup_loss(&mut rx, &d, t0);
        // A late copy of an already finished packet: reordering is happening.
        assert!(feed(&mut rx, [data(&d, 105)], t0).is_empty());
        assert_eq!(rx.stats().packets_oos, 1);

        let t1 = t0 + Duration::from_millis(1);
        let mut out = feed(&mut rx, [data(&d, 108)], t1);
        assert_eq!(out, expect(&p, 108..109));
        let t2 = t1 + Duration::from_millis(3);
        assert!(feed(&mut rx, [data(&d, 112)], t2).is_empty());

        // The wait runs from when block 108 was first queued.
        let deadline = rx.next_deadline().expect("waiting for late shards");
        assert_eq!(deadline, t1 + Duration::from_micros(10_000 + 20 + 1));
        rx.on_timer(deadline - Duration::from_micros(1), &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(rx.next_deadline(), Some(deadline));

        rx.on_timer(deadline, &mut out);
        let mut want = expect(&p, 108..109);
        want.extend([Bytes::new(), Bytes::new(), Bytes::new()]);
        want.extend(expect(&p, 112..113));
        assert_eq!(out, want);
        assert_eq!(rx.next_deadline(), None);

        // The rest of block 112 then flows normally.
        let rest = d
            .iter()
            .filter(|x| !is_fec(x) && (113..116).contains(&seq_of(x)));
        let out = feed(&mut rx, rest, deadline);
        assert_eq!(out, expect(&p, 113..116));
    }

    #[test]
    fn late_shard_within_the_wait_still_recovers() {
        let p = payloads(116);
        let d = packetize(&p, 0, 0, SSRC, DUR, None);
        let t = Instant::now();
        let mut rx = modern(None);
        setup_loss(&mut rx, &d, t);
        feed(&mut rx, [data(&d, 105)], t);
        let mut out = feed(&mut rx, [data(&d, 108), data(&d, 110), data(&d, 112)], t);
        assert!(rx.next_deadline().is_some());
        // Block 108's parity turns up late, before the deadline.
        let fec = d.iter().filter(|x| is_fec(x) && fec_base(x) == 108);
        out.extend(feed(&mut rx, fec, t + Duration::from_millis(5)));
        assert_eq!(out, expect(&p, 108..113));
        assert_eq!(rx.next_deadline(), None);
    }

    #[test]
    fn encrypted_round_trip_with_loss() {
        let p = payloads(124);
        let key_id = 0xFFFF_FFF0;
        let d = packetize(&p, 0, 0, SSRC, DUR, Some((KEY, key_id)));
        // Ciphertext is padded to whole blocks and differs from the input.
        assert_eq!(data(&d, 110).len(), RTP_HEADER_LEN + 32);
        assert_ne!(
            &data(&d, 110)[RTP_HEADER_LEN..RTP_HEADER_LEN + 20],
            &p[110][..]
        );
        let mut rx = modern(Some((KEY, key_id)));
        let kept = d
            .iter()
            .filter(|x| is_fec(x) || ![110u16, 116, 117].contains(&seq_of(x)));
        let out = feed(&mut rx, kept, Instant::now());
        assert_eq!(out, expect(&p, 100..124));

        // The wrong key fails to decrypt (or yields garbage), never the input.
        let mut rx = modern(Some(([7; 16], key_id)));
        let out = feed(&mut rx, &d, Instant::now());
        assert!(rx.stats().packets_decrypt_failed > 0);
        assert!(out.iter().zip(&p[100..]).all(|(o, p)| o[..] != p[..]));
    }

    #[test]
    fn iv_is_key_id_plus_sequence() {
        let iv = audio_iv(0xFFFF_FFFF, 2);
        assert_eq!(iv, [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn quiet_gap_ends_the_drop_window_early() {
        let p = payloads(24);
        let d = packetize(&p, 0, 0, SSRC, DUR, None);
        let t = Instant::now();
        let mut rx = modern(None);
        let first = d.iter().filter(|x| !is_fec(x) && seq_of(x) < 10);
        assert!(feed(&mut rx, first, t).is_empty());
        let rest = d.iter().filter(|x| {
            if is_fec(x) {
                fec_base(x) >= 8
            } else {
                seq_of(x) >= 10
            }
        });
        let out = feed(&mut rx, rest, t + RECV_POLL_TIMEOUT);
        // 10 synchronises to the block after its own (8), so 12 comes first.
        assert_eq!(out, expect(&p, 12..24));
    }

    #[test]
    fn old_host_passes_data_straight_through() {
        let p = payloads(110);
        let mut d = packetize(&p, 0, 0, SSRC, DUR, None);
        let n = d.len();
        d.swap(n - 1, n - 2);
        let mut rx = receiver("7.1.400.0", None);
        assert!(rx.incompatible());
        let out = feed(&mut rx, &d, Instant::now());
        let mut want = expect(&p, 100..110);
        want.swap(8, 9);
        assert_eq!(out, want);
        assert_eq!(rx.next_deadline(), None);
    }

    #[test]
    fn misaligned_parity_block_turns_parity_off() {
        let p = payloads(110);
        let d = packetize(&p, 0, 0, SSRC, DUR, None);
        let mut rx = modern(None);
        let t = Instant::now();
        let mut out = feed(
            &mut rx,
            d.iter().filter(|x| !is_fec(x) && seq_of(x) < 104),
            t,
        );
        let mut bad = d
            .iter()
            .find(|x| is_fec(x) && fec_base(x) == 104)
            .unwrap()
            .clone();
        bad[RTP_HEADER_LEN + 2..RTP_HEADER_LEN + 4].copy_from_slice(&106u16.to_be_bytes());
        rx.on_packet(&bad, t, &mut out);
        assert!(rx.incompatible());
        out.extend(feed(
            &mut rx,
            d.iter().filter(|x| !is_fec(x) && seq_of(x) >= 104),
            t,
        ));
        assert_eq!(out, expect(&p, 104..110));
    }

    #[test]
    fn block_size_mismatch_turns_parity_off() {
        let mut p = payloads(110);
        p[105].push(0);
        let d = packetize(&p, 0, 0, SSRC, DUR, None);
        let mut rx = modern(None);
        let out = feed(&mut rx, &d, Instant::now());
        assert!(rx.incompatible());
        // 105 is refused as it does not fit its block; later packets pass
        // straight through.
        let mut want = expect(&p, 100..105);
        want.extend(expect(&p, 106..110));
        assert_eq!(out, want);
    }

    #[test]
    fn whole_block_lost_resynchronises() {
        let p = payloads(124);
        let d = packetize(&p, 0, 0, SSRC, DUR, None);
        let mut rx = modern(None);
        let kept = d.iter().filter(|x| {
            if is_fec(x) {
                fec_base(x) != 108
            } else {
                !(108..112).contains(&seq_of(x))
            }
        });
        let out = feed(&mut rx, kept, Instant::now());
        let mut want = expect(&p, 100..108);
        want.extend(expect(&p, 112..124));
        assert_eq!(out, want);
    }

    #[test]
    fn parity_matches_the_codec() {
        let p = payloads(4);
        let d = packetize(&p, 0, 0, SSRC, DUR, None);
        assert_eq!(d.len(), 6);
        let rs = ReedSolomon::with_parity_matrix(4, 2, &PARITY_MATRIX).unwrap();
        let mut shards: Vec<Vec<u8>> = p.clone();
        shards.extend([vec![0; 20], vec![0; 20]]);
        let mut refs: Vec<&mut [u8]> = shards.iter_mut().map(Vec::as_mut_slice).collect();
        rs.encode(&mut refs).unwrap();
        for k in 0..2 {
            let f = &d[4 + k];
            assert_eq!(f[1], PAYLOAD_TYPE_FEC);
            assert_eq!(f[RTP_HEADER_LEN], k as u8);
            assert_eq!(f[RTP_HEADER_LEN + 1], PAYLOAD_TYPE_AUDIO);
            assert_eq!(be16(f, RTP_HEADER_LEN + 2), 0);
            assert_eq!(be32(f, RTP_HEADER_LEN + 8), SSRC);
            assert_eq!(&f[RTP_HEADER_LEN + FEC_HEADER_LEN..], &shards[4 + k][..]);
        }
    }

    #[test]
    fn recovered_packets_get_their_rtp_header_back() {
        let p = payloads(112);
        let d = packetize(&p, 0, 5000, SSRC, DUR, None);
        let mut rx = modern(None);
        let kept = d
            .iter()
            .filter(|x| is_fec(x) || ![109u16, 110].contains(&seq_of(x)));
        let t = Instant::now();
        let mut out = Vec::new();
        for x in kept {
            if is_fec(x) && fec_base(x) == 108 && x[RTP_HEADER_LEN] == 1 {
                // The second parity shard completes the block: add it without
                // draining, so the rebuilt packets can be compared whole.
                let hdr = RtpHeader::parse(x);
                assert_eq!(rx.queue.add(x, hdr, t), AddResult::Ready);
                let b = &rx.queue.blocks[0];
                for i in 1..3 {
                    assert_eq!(b.data_slot(i), &data(&d, 108 + i as u16)[..]);
                }
                continue;
            }
            rx.on_packet(x, t, &mut out);
        }
    }

    #[test]
    fn junk_never_panics() {
        let mut rx = modern(None);
        let mut out = Vec::new();
        let t = Instant::now();
        rx.packets_to_drop = 0;
        let mut s: u32 = 1;
        let mut next = || {
            s = s.wrapping_mul(1_103_515_245).wrapping_add(12345);
            s >> 8
        };
        for _ in 0..20_000 {
            let len = (next() % 64) as usize;
            let mut d: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if len > 1 {
                d[1] = [PAYLOAD_TYPE_AUDIO, PAYLOAD_TYPE_FEC, 0][(next() % 3) as usize];
            }
            if len > RTP_HEADER_LEN {
                d[RTP_HEADER_LEN] %= 3;
            }
            rx.on_packet(&d, t, &mut out);
            rx.on_timer(t, &mut out);
        }
    }
}
