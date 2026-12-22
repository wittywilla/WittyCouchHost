// SPDX-License-Identifier: GPL-3.0-only
//! The protocol state machine for one connection: no sockets, no clock, no
//! tasks. Datagrams go in through [`Machine::handle_datagram`], datagrams come
//! out of [`Machine::poll_transmit`], and [`Machine::next_deadline`] says when
//! the machine next needs attention. Times are milliseconds on a wrapping
//! 32-bit clock, as in the original.

use bytes::Bytes;
use std::collections::VecDeque;

pub(crate) const DEFAULT_MTU: u32 = 900;
const MIN_MTU: u32 = 576;
const MAX_MTU: u32 = 4096;
const MAX_PACKET_COMMANDS: usize = 32;
const MIN_WINDOW_SIZE: u32 = 4096;
const MAX_WINDOW_SIZE: u32 = 65536;
const MAX_CHANNELS: u32 = 255;
const MAX_PEER_ID: u16 = 0xFFF;
const MAX_FRAGMENT_COUNT: u32 = 1024 * 1024;
const MAX_PACKET_SIZE: u32 = 32 * 1024 * 1024;

const CMD_ACKNOWLEDGE: u8 = 1;
const CMD_CONNECT: u8 = 2;
const CMD_VERIFY_CONNECT: u8 = 3;
const CMD_DISCONNECT: u8 = 4;
const CMD_PING: u8 = 5;
const CMD_SEND_RELIABLE: u8 = 6;
const CMD_SEND_UNRELIABLE: u8 = 7;
const CMD_SEND_FRAGMENT: u8 = 8;
const CMD_SEND_UNSEQUENCED: u8 = 9;
const CMD_BANDWIDTH_LIMIT: u8 = 10;
const CMD_THROTTLE_CONFIGURE: u8 = 11;
const CMD_SEND_UNRELIABLE_FRAGMENT: u8 = 12;
const CMD_COUNT: u8 = 13;
const CMD_MASK: u8 = 0x0F;
const FLAG_ACKNOWLEDGE: u8 = 1 << 7;
const FLAG_UNSEQUENCED: u8 = 1 << 6;

const HEADER_FLAG_COMPRESSED: u16 = 1 << 14;
const HEADER_FLAG_SENT_TIME: u16 = 1 << 15;
const HEADER_FLAG_MASK: u16 = HEADER_FLAG_COMPRESSED | HEADER_FLAG_SENT_TIME;
const HEADER_SESSION_MASK: u16 = 3 << 12;
const HEADER_SESSION_SHIFT: u16 = 12;

/// Wire sizes of the fixed part of each command, indexed by command number.
const COMMAND_SIZES: [usize; CMD_COUNT as usize] = [0, 8, 48, 44, 8, 4, 6, 8, 24, 8, 12, 16, 24];
const FRAGMENT_COMMAND_SIZE: u32 = 24;
const HEADER_SIZE: u32 = 4;

const DEFAULT_RTT: u32 = 500;
const DEFAULT_THROTTLE: u32 = 32;
const THROTTLE_SCALE: u32 = 32;
const THROTTLE_COUNTER: u32 = 7;
const THROTTLE_ACCELERATION: u32 = 2;
const THROTTLE_DECELERATION: u32 = 2;
const THROTTLE_INTERVAL: u32 = 5000;
const LOSS_SCALE: u32 = 1 << 16;
const LOSS_INTERVAL: u32 = 10000;
const TIMEOUT_LIMIT: u32 = 32;
const TIMEOUT_MINIMUM: u32 = 5000;
const TIMEOUT_MAXIMUM: u32 = 30000;
const PING_INTERVAL: u32 = 500;
const UNSEQUENCED_WINDOW_SIZE: u32 = 1024;
const FREE_UNSEQUENCED_WINDOWS: u32 = 32;
const RELIABLE_WINDOWS: u16 = 16;
const RELIABLE_WINDOW_SIZE: u16 = 0x1000;
const FREE_RELIABLE_WINDOWS: u16 = 8;
const TIME_OVERFLOW: u32 = 86_400_000;
/// Cap on partly received unreliable messages kept per channel.
const MAX_HELD_UNRELIABLE: usize = 256;

fn time_less(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) >= TIME_OVERFLOW
}

fn time_difference(a: u32, b: u32) -> u32 {
    if a.wrapping_sub(b) >= TIME_OVERFLOW {
        b.wrapping_sub(a)
    } else {
        a.wrapping_sub(b)
    }
}

fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}

fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_be_bytes());
}

fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_be_bytes());
}

/// How a message is delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// Acknowledged, retransmitted, delivered once and in order per channel.
    Reliable,
    /// Not retransmitted, delivered in any order, never twice.
    Unsequenced,
    /// Not retransmitted; late arrivals behind a newer message are dropped.
    Unreliable,
}

/// Bytes of user data that fit one command in a datagram of `mtu` bytes.
fn fragment_length(mtu: u32) -> usize {
    (mtu - HEADER_SIZE - FRAGMENT_COMMAND_SIZE) as usize
}

/// Whether a message of `len` bytes goes out as reliable commands: either it
/// asked for it, or it is too big for one datagram and gets fragmented.
pub(crate) fn is_reliable(delivery: Delivery, len: usize, mtu: u32) -> bool {
    delivery == Delivery::Reliable || len > fragment_length(mtu)
}

/// Why a message could not be queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SendError {
    NotConnected,
    BadChannel,
    TooLarge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Disconnected,
    Connecting,
    AcknowledgingConnect,
    Connected,
    DisconnectLater,
    Disconnecting,
    AcknowledgingDisconnect,
    Zombie,
}

/// What the machine tells its driver.
#[derive(Debug)]
pub(crate) enum Event {
    Connect(u32),
    Receive { channel: u8, data: Bytes },
    Disconnect(u32),
}

struct OutCmd {
    hdr: [u8; 48],
    hdr_len: usize,
    payload: Bytes,
    /// Carries a user message (as opposed to protocol housekeeping).
    has_packet: bool,
    reliable_seq: u16,
    attempts: u32,
    sent_time: u32,
    rto: u32,
}

impl OutCmd {
    fn new(command: u8, channel: u8) -> Self {
        let mut hdr = [0u8; 48];
        hdr[0] = command;
        hdr[1] = channel;
        OutCmd {
            hdr,
            hdr_len: COMMAND_SIZES[(command & CMD_MASK) as usize],
            payload: Bytes::new(),
            has_packet: false,
            reliable_seq: 0,
            attempts: 0,
            sent_time: 0,
            rto: 0,
        }
    }

    fn with_payload(mut self, payload: Bytes) -> Self {
        self.has_packet = true;
        self.payload = payload;
        self
    }

    fn command(&self) -> u8 {
        self.hdr[0]
    }

    fn channel(&self) -> u8 {
        self.hdr[1]
    }

    fn reliable(&self) -> bool {
        self.hdr[0] & FLAG_ACKNOWLEDGE != 0
    }

    fn payload_len(&self) -> u32 {
        self.payload.len() as u32
    }
}

struct Ack {
    channel: u8,
    reliable_seq: u16,
    sent_time: u16,
    is_disconnect: bool,
}

/// A reliable message (or the head of a fragmented one) waiting for its turn.
struct InReliable {
    seq: u16,
    /// Zero for a whole message, else the number of fragments (and of
    /// sequence numbers the message occupies).
    fragment_count: u32,
    remaining: u32,
    bits: Vec<u32>,
    data: Vec<u8>,
}

/// An unreliable message held until the reliable stream reaches its position.
struct InUnreliable {
    reliable_seq: u16,
    unreliable_seq: u16,
    fragment_count: u32,
    remaining: u32,
    bits: Vec<u32>,
    data: Vec<u8>,
}

#[derive(Default)]
struct Channel {
    out_reliable_seq: u16,
    out_unreliable_seq: u16,
    in_reliable_seq: u16,
    in_unreliable_seq: u16,
    used_windows: u16,
    windows: [u16; RELIABLE_WINDOWS as usize],
    in_reliable: Vec<InReliable>,
    in_unreliable: Vec<InUnreliable>,
}

/// `seq` is inside the receive window of a channel whose last delivered
/// reliable sequence number is `current`.
fn in_receive_window(seq: u16, current: u16) -> bool {
    let mut window = seq / RELIABLE_WINDOW_SIZE;
    let cur = current / RELIABLE_WINDOW_SIZE;
    if seq < current {
        window += RELIABLE_WINDOWS;
    }
    !(window < cur || window >= cur + FREE_RELIABLE_WINDOWS - 1)
}

fn clamp_window(w: u32) -> u32 {
    w.clamp(MIN_WINDOW_SIZE, MAX_WINDOW_SIZE)
}

pub(crate) struct Machine {
    pub(crate) state: State,
    server: bool,
    mtu: u32,
    window_size: u32,
    connect_id: [u8; 4],
    outgoing_peer_id: u16,
    incoming_session: u8,
    outgoing_session: u8,
    channels: Vec<Channel>,
    out_reliable_seq: u16,
    out_unsequenced_group: u16,
    in_unsequenced_group: u16,
    unsequenced_window: [u32; (UNSEQUENCED_WINDOW_SIZE / 32) as usize],
    outgoing: VecDeque<OutCmd>,
    sent: VecDeque<OutCmd>,
    acks: Vec<Ack>,
    scratch: Vec<OutCmd>,
    body: Vec<u8>,
    reliable_in_transit: u32,
    service_time: u32,
    last_receive_time: u32,
    earliest_timeout: u32,
    ping_interval: u32,
    timeout_limit: u32,
    timeout_minimum: u32,
    timeout_maximum: u32,
    rtt: u32,
    rtt_variance: u32,
    last_rtt: u32,
    last_rtt_variance: u32,
    lowest_rtt: u32,
    highest_rtt_variance: u32,
    throttle: u32,
    throttle_limit: u32,
    throttle_counter: u32,
    throttle_epoch: u32,
    throttle_acceleration: u32,
    throttle_deceleration: u32,
    throttle_interval: u32,
    loss_epoch: u32,
    packets_sent: u32,
    packets_lost: u32,
    packet_loss: u32,
    event_data: u32,
    pub(crate) events: VecDeque<Event>,
    /// Set the moment the host's DISCONNECT is read, before it is dispatched.
    pub(crate) peer_disconnect: Option<u32>,
}

impl Machine {
    fn base(server: bool) -> Self {
        Machine {
            state: State::Disconnected,
            server,
            mtu: DEFAULT_MTU,
            window_size: MAX_WINDOW_SIZE,
            connect_id: [0; 4],
            outgoing_peer_id: MAX_PEER_ID,
            incoming_session: 0xFF,
            outgoing_session: 0xFF,
            channels: Vec::new(),
            out_reliable_seq: 0,
            out_unsequenced_group: 0,
            in_unsequenced_group: 0,
            unsequenced_window: [0; (UNSEQUENCED_WINDOW_SIZE / 32) as usize],
            outgoing: VecDeque::new(),
            sent: VecDeque::new(),
            acks: Vec::new(),
            scratch: Vec::new(),
            body: Vec::with_capacity(MAX_MTU as usize),
            reliable_in_transit: 0,
            service_time: 0,
            last_receive_time: 0,
            earliest_timeout: 0,
            ping_interval: PING_INTERVAL,
            timeout_limit: TIMEOUT_LIMIT,
            timeout_minimum: TIMEOUT_MINIMUM,
            timeout_maximum: TIMEOUT_MAXIMUM,
            rtt: DEFAULT_RTT,
            rtt_variance: 0,
            last_rtt: DEFAULT_RTT,
            last_rtt_variance: 0,
            lowest_rtt: DEFAULT_RTT,
            highest_rtt_variance: 0,
            throttle: DEFAULT_THROTTLE,
            throttle_limit: THROTTLE_SCALE,
            throttle_counter: 0,
            throttle_epoch: 0,
            throttle_acceleration: THROTTLE_ACCELERATION,
            throttle_deceleration: THROTTLE_DECELERATION,
            throttle_interval: THROTTLE_INTERVAL,
            loss_epoch: 0,
            packets_sent: 0,
            packets_lost: 0,
            packet_loss: 0,
            event_data: 0,
            events: VecDeque::new(),
            peer_disconnect: None,
        }
    }

    /// A client that has queued its CONNECT.
    pub(crate) fn new_client(connect_id: u32, connect_data: u32, channels: u8, now: u32) -> Self {
        let mut m = Self::base(false);
        m.service_time = now;
        let count = u32::from(channels).clamp(1, MAX_CHANNELS);
        m.channels = (0..count).map(|_| Channel::default()).collect();
        m.state = State::Connecting;
        m.connect_id = connect_id.to_ne_bytes();
        let mut c = OutCmd::new(CMD_CONNECT | FLAG_ACKNOWLEDGE, 0xFF);
        put16(&mut c.hdr, 4, 0);
        c.hdr[6] = m.incoming_session;
        c.hdr[7] = m.outgoing_session;
        put32(&mut c.hdr, 8, m.mtu);
        put32(&mut c.hdr, 12, m.window_size);
        put32(&mut c.hdr, 16, count);
        put32(&mut c.hdr, 20, 0);
        put32(&mut c.hdr, 24, 0);
        put32(&mut c.hdr, 28, m.throttle_interval);
        put32(&mut c.hdr, 32, m.throttle_acceleration);
        put32(&mut c.hdr, 36, m.throttle_deceleration);
        c.hdr[40..44].copy_from_slice(&m.connect_id);
        put32(&mut c.hdr, 44, connect_data);
        m.setup_outgoing(c);
        m
    }

    /// A host side that waits for a CONNECT.
    pub(crate) fn new_server() -> Self {
        Self::base(true)
    }

    pub(crate) fn round_trip_time(&self) -> u32 {
        self.rtt
    }

    pub(crate) fn round_trip_time_variance(&self) -> u32 {
        self.rtt_variance
    }

    /// Mean packet loss as a ratio with respect to 1 << 16.
    pub(crate) fn packet_loss(&self) -> u32 {
        self.packet_loss
    }

    pub(crate) fn channel_count(&self) -> usize {
        self.channels.len()
    }

    pub(crate) fn mtu(&self) -> u32 {
        self.mtu
    }

    pub(crate) fn finished(&self) -> bool {
        matches!(self.state, State::Disconnected | State::Zombie)
    }

    /// Reliable messages queued or sent and not yet acknowledged.
    pub(crate) fn unacked_reliable(&self) -> u32 {
        let n = |q: &VecDeque<OutCmd>| q.iter().filter(|c| c.reliable() && c.has_packet).count();
        (n(&self.outgoing) + n(&self.sent)) as u32
    }

    pub(crate) fn set_timeout(&mut self, limit: u32, minimum: u32, maximum: u32) {
        self.timeout_limit = if limit != 0 { limit } else { TIMEOUT_LIMIT };
        self.timeout_minimum = if minimum != 0 {
            minimum
        } else {
            TIMEOUT_MINIMUM
        };
        self.timeout_maximum = if maximum != 0 {
            maximum
        } else {
            TIMEOUT_MAXIMUM
        };
    }

    fn base_rto(&self) -> u32 {
        let r = self
            .rtt
            .saturating_add(self.rtt.min(4 * self.rtt_variance.max(1)));
        r.min(self.timeout_maximum / 5)
    }

    fn has_outgoing_commands(&self) -> bool {
        !self.outgoing.is_empty() || !self.sent.is_empty()
    }

    // ---- queueing -------------------------------------------------------

    fn setup_outgoing(&mut self, mut c: OutCmd) {
        let channel = c.channel();
        let (rseq, group) = if channel == 0xFF {
            self.out_reliable_seq = self.out_reliable_seq.wrapping_add(1);
            (self.out_reliable_seq, 0)
        } else {
            let ch = &mut self.channels[channel as usize];
            if c.command() & FLAG_ACKNOWLEDGE != 0 {
                ch.out_reliable_seq = ch.out_reliable_seq.wrapping_add(1);
                ch.out_unreliable_seq = 0;
                (ch.out_reliable_seq, 0)
            } else if c.command() & FLAG_UNSEQUENCED != 0 {
                self.out_unsequenced_group = self.out_unsequenced_group.wrapping_add(1);
                (0, self.out_unsequenced_group)
            } else {
                ch.out_unreliable_seq = ch.out_unreliable_seq.wrapping_add(1);
                (ch.out_reliable_seq, ch.out_unreliable_seq)
            }
        };
        c.reliable_seq = rseq;
        put16(&mut c.hdr, 2, rseq);
        match c.command() & CMD_MASK {
            CMD_SEND_UNRELIABLE => {
                let useq = self.channels[channel as usize].out_unreliable_seq;
                put16(&mut c.hdr, 4, useq);
            }
            CMD_SEND_UNSEQUENCED => put16(&mut c.hdr, 4, group),
            _ => {}
        }
        self.outgoing.push_back(c);
    }

    pub(crate) fn send(
        &mut self,
        channel: u8,
        data: Bytes,
        delivery: Delivery,
    ) -> Result<(), SendError> {
        if self.state != State::Connected {
            return Err(SendError::NotConnected);
        }
        if usize::from(channel) >= self.channels.len() {
            return Err(SendError::BadChannel);
        }
        if data.len() as u64 > u64::from(MAX_PACKET_SIZE) {
            return Err(SendError::TooLarge);
        }
        let fragment_len = fragment_length(self.mtu);
        if data.len() > fragment_len {
            let count = data.len().div_ceil(fragment_len) as u32;
            if count > MAX_FRAGMENT_COUNT {
                return Err(SendError::TooLarge);
            }
            // Oversized messages always travel as reliable fragments, each
            // taking one reliable sequence number.
            let start = self.channels[channel as usize]
                .out_reliable_seq
                .wrapping_add(1);
            let mut offset = 0usize;
            let mut number = 0u32;
            while offset < data.len() {
                let len = fragment_len.min(data.len() - offset);
                let mut c = OutCmd::new(CMD_SEND_FRAGMENT | FLAG_ACKNOWLEDGE, channel)
                    .with_payload(data.slice(offset..offset + len));
                put16(&mut c.hdr, 4, start);
                put16(&mut c.hdr, 6, len as u16);
                put32(&mut c.hdr, 8, count);
                put32(&mut c.hdr, 12, number);
                put32(&mut c.hdr, 16, data.len() as u32);
                put32(&mut c.hdr, 20, offset as u32);
                self.setup_outgoing(c);
                offset += len;
                number += 1;
            }
            return Ok(());
        }
        let ch = &self.channels[channel as usize];
        let mut c = match delivery {
            Delivery::Unsequenced => OutCmd::new(CMD_SEND_UNSEQUENCED | FLAG_UNSEQUENCED, channel),
            Delivery::Reliable => OutCmd::new(CMD_SEND_RELIABLE | FLAG_ACKNOWLEDGE, channel),
            Delivery::Unreliable if ch.out_unreliable_seq == 0xFFFF => {
                OutCmd::new(CMD_SEND_RELIABLE | FLAG_ACKNOWLEDGE, channel)
            }
            Delivery::Unreliable => OutCmd::new(CMD_SEND_UNRELIABLE, channel),
        };
        // Reliable keeps the length at offset 4; the others at offset 6.
        let len_at = if c.command() & CMD_MASK == CMD_SEND_RELIABLE {
            4
        } else {
            6
        };
        put16(&mut c.hdr, len_at, data.len() as u16);
        let c = c.with_payload(data);
        self.setup_outgoing(c);
        Ok(())
    }

    fn queue_housekeeping(&mut self, command: u8, channel: u8) {
        let c = OutCmd::new(command, channel);
        self.setup_outgoing(c);
    }

    fn queue_ack(&mut self, c: &[u8], sent_time: u16) {
        let channel = c[1];
        let rseq = be16(c, 2);
        if let Some(ch) = self.channels.get(channel as usize) {
            let mut window = rseq / RELIABLE_WINDOW_SIZE;
            let cur = ch.in_reliable_seq / RELIABLE_WINDOW_SIZE;
            if rseq < ch.in_reliable_seq {
                window += RELIABLE_WINDOWS;
            }
            if window >= cur + FREE_RELIABLE_WINDOWS - 1 && window <= cur + FREE_RELIABLE_WINDOWS {
                return;
            }
        }
        self.acks.push(Ack {
            channel,
            reliable_seq: rseq,
            sent_time,
            is_disconnect: c[0] & CMD_MASK == CMD_DISCONNECT,
        });
    }

    fn reset_queues(&mut self) {
        self.acks.clear();
        self.sent.clear();
        self.outgoing.clear();
        self.channels.clear();
        self.reliable_in_transit = 0;
    }

    // ---- state changes --------------------------------------------------

    fn notify_connect(&mut self) {
        self.state = State::Connected;
        self.events.push_back(Event::Connect(self.event_data));
    }

    fn notify_disconnect(&mut self) {
        match self.state {
            State::Disconnected | State::AcknowledgingConnect => {}
            _ => self.events.push_back(Event::Disconnect(0)),
        }
        self.reset();
    }

    fn dispatch_zombie(&mut self) {
        self.state = State::Zombie;
        self.events.push_back(Event::Disconnect(self.event_data));
    }

    /// Forget everything; no event.
    pub(crate) fn reset(&mut self) {
        self.reset_queues();
        self.state = State::Disconnected;
    }

    /// Asks for a graceful disconnect once everything queued is acknowledged.
    pub(crate) fn disconnect_later(&mut self, data: u32) {
        if matches!(self.state, State::Connected | State::DisconnectLater)
            && self.has_outgoing_commands()
        {
            self.state = State::DisconnectLater;
            self.event_data = data;
        } else {
            self.disconnect(data);
        }
    }

    fn disconnect(&mut self, data: u32) {
        if matches!(
            self.state,
            State::Disconnecting
                | State::Disconnected
                | State::AcknowledgingDisconnect
                | State::Zombie
        ) {
            return;
        }
        let connected = matches!(self.state, State::Connected | State::DisconnectLater);
        self.reset_queues();
        let flag = if connected {
            FLAG_ACKNOWLEDGE
        } else {
            FLAG_UNSEQUENCED
        };
        let mut c = OutCmd::new(CMD_DISCONNECT | flag, 0xFF);
        put32(&mut c.hdr, 4, data);
        self.setup_outgoing(c);
        if connected {
            self.state = State::Disconnecting;
        }
    }

    /// Queues an unsequenced DISCONNECT as the only traffic left; the driver
    /// sends it with one more [`Machine::poll_transmit`] and then calls
    /// [`Machine::reset`].
    pub(crate) fn disconnect_now(&mut self, data: u32) {
        if matches!(
            self.state,
            State::Disconnected | State::Zombie | State::Disconnecting
        ) {
            return;
        }
        self.reset_queues();
        let mut c = OutCmd::new(CMD_DISCONNECT | FLAG_UNSEQUENCED, 0xFF);
        put32(&mut c.hdr, 4, data);
        self.setup_outgoing(c);
    }

    // ---- receiving ------------------------------------------------------

    pub(crate) fn handle_datagram(&mut self, now: u32, data: &[u8]) {
        if data.len() < 2 {
            return;
        }
        self.service_time = now;
        let raw = be16(data, 0);
        let session = ((raw & HEADER_SESSION_MASK) >> HEADER_SESSION_SHIFT) as u8;
        let flags = raw & HEADER_FLAG_MASK;
        let peer_id = raw & !(HEADER_FLAG_MASK | HEADER_SESSION_MASK);
        let header_size = if flags & HEADER_FLAG_SENT_TIME != 0 {
            4
        } else {
            2
        };
        if data.len() < header_size {
            return;
        }
        let mut have_peer = if peer_id == MAX_PEER_ID {
            false
        } else if peer_id != 0 {
            return;
        } else {
            if self.finished()
                || (self.outgoing_peer_id < MAX_PEER_ID && session != self.incoming_session)
            {
                return;
            }
            true
        };
        if flags & HEADER_FLAG_COMPRESSED != 0 {
            return;
        }
        let mut pos = header_size;
        while pos + 4 <= data.len() {
            let command = data[pos];
            let number = command & CMD_MASK;
            if number >= CMD_COUNT {
                break;
            }
            let size = COMMAND_SIZES[number as usize];
            if size == 0 || pos + size > data.len() {
                break;
            }
            let c = &data[pos..pos + size];
            pos += size;
            if !have_peer && number != CMD_CONNECT {
                break;
            }
            // Commands that carry data: the length field and where it sits.
            let payload_len = match number {
                CMD_SEND_RELIABLE => Some(be16(c, 4) as usize),
                CMD_SEND_UNRELIABLE | CMD_SEND_UNSEQUENCED => Some(be16(c, 6) as usize),
                CMD_SEND_FRAGMENT | CMD_SEND_UNRELIABLE_FRAGMENT => Some(be16(c, 6) as usize),
                _ => None,
            };
            let mut payload: &[u8] = &[];
            if let Some(len) = payload_len {
                if len > MAX_PACKET_SIZE as usize || pos + len > data.len() {
                    break;
                }
                payload = &data[pos..pos + len];
                pos += len;
            }
            let ok = match number {
                CMD_ACKNOWLEDGE => self.on_acknowledge(c),
                CMD_CONNECT => {
                    if have_peer {
                        Err(())
                    } else {
                        let r = self.on_connect(c);
                        have_peer = r.is_ok();
                        r
                    }
                }
                CMD_VERIFY_CONNECT => self.on_verify_connect(c),
                CMD_DISCONNECT => self.on_disconnect(c),
                CMD_PING => self.on_ping(),
                CMD_SEND_RELIABLE => self.on_send_reliable(c, payload),
                CMD_SEND_UNRELIABLE => self.on_send_unreliable(c, payload),
                CMD_SEND_UNSEQUENCED => self.on_send_unsequenced(c, payload),
                CMD_SEND_FRAGMENT => self.on_send_fragment(c, payload),
                CMD_SEND_UNRELIABLE_FRAGMENT => self.on_send_unreliable_fragment(c, payload),
                CMD_BANDWIDTH_LIMIT => self.on_bandwidth_limit(c),
                CMD_THROTTLE_CONFIGURE => self.on_throttle_configure(c),
                _ => Err(()),
            };
            if ok.is_err() {
                break;
            }
            if have_peer && command & FLAG_ACKNOWLEDGE != 0 {
                if flags & HEADER_FLAG_SENT_TIME == 0 {
                    break;
                }
                let sent_time = be16(data, 2);
                match self.state {
                    State::Disconnecting
                    | State::AcknowledgingConnect
                    | State::Disconnected
                    | State::Zombie => {}
                    State::AcknowledgingDisconnect => {
                        if number == CMD_DISCONNECT {
                            self.queue_ack(c, sent_time);
                        }
                    }
                    _ => self.queue_ack(c, sent_time),
                }
            }
        }
    }

    fn connected_or_later(&self) -> bool {
        matches!(self.state, State::Connected | State::DisconnectLater)
    }

    fn on_connect(&mut self, c: &[u8]) -> Result<(), ()> {
        if !self.server || self.state != State::Disconnected {
            return Err(());
        }
        let channel_count = be32(c, 16);
        if !(1..=MAX_CHANNELS).contains(&channel_count) {
            return Err(());
        }
        self.connect_id.copy_from_slice(&c[40..44]);
        self.outgoing_peer_id = be16(c, 4);
        self.throttle_interval = be32(c, 28);
        self.throttle_acceleration = be32(c, 32);
        self.throttle_deceleration = be32(c, 36);
        self.event_data = be32(c, 44);
        let peer_incoming_bw = be32(c, 20);
        self.state = State::AcknowledgingConnect;
        self.mtu = DEFAULT_MTU;

        // Both session ids start at 0xFF here, so the verify answers with the
        // values the original computes for a fresh peer.
        let mut incoming = if c[6] == 0xFF {
            self.outgoing_session
        } else {
            c[6]
        };
        incoming = (incoming.wrapping_add(1)) & 3;
        if incoming == self.outgoing_session {
            incoming = incoming.wrapping_add(1) & 3;
        }
        self.outgoing_session = incoming;
        let mut outgoing = if c[7] == 0xFF {
            self.incoming_session
        } else {
            c[7]
        };
        outgoing = outgoing.wrapping_add(1) & 3;
        if outgoing == self.incoming_session {
            outgoing = outgoing.wrapping_add(1) & 3;
        }
        self.incoming_session = outgoing;

        self.channels = (0..channel_count).map(|_| Channel::default()).collect();
        let mtu = be32(c, 8).clamp(MIN_MTU, MAX_MTU);
        if mtu < self.mtu {
            self.mtu = mtu;
        }
        // This host has no bandwidth limits of its own.
        self.window_size = if peer_incoming_bw == 0 {
            MAX_WINDOW_SIZE
        } else {
            clamp_window((peer_incoming_bw / 65536) * MIN_WINDOW_SIZE)
        };
        let window = clamp_window(MAX_WINDOW_SIZE.min(be32(c, 12)));

        let mut v = OutCmd::new(CMD_VERIFY_CONNECT | FLAG_ACKNOWLEDGE, 0xFF);
        put16(&mut v.hdr, 4, 0);
        v.hdr[6] = incoming;
        v.hdr[7] = outgoing;
        put32(&mut v.hdr, 8, self.mtu);
        put32(&mut v.hdr, 12, window);
        put32(&mut v.hdr, 16, channel_count);
        put32(&mut v.hdr, 20, 0);
        put32(&mut v.hdr, 24, 0);
        put32(&mut v.hdr, 28, self.throttle_interval);
        put32(&mut v.hdr, 32, self.throttle_acceleration);
        put32(&mut v.hdr, 36, self.throttle_deceleration);
        v.hdr[40..44].copy_from_slice(&self.connect_id);
        self.setup_outgoing(v);
        Ok(())
    }

    fn on_verify_connect(&mut self, c: &[u8]) -> Result<(), ()> {
        if self.state != State::Connecting {
            return Ok(());
        }
        let channel_count = be32(c, 16);
        if !(1..=MAX_CHANNELS).contains(&channel_count)
            || be32(c, 28) != self.throttle_interval
            || be32(c, 32) != self.throttle_acceleration
            || be32(c, 36) != self.throttle_deceleration
            || c[40..44] != self.connect_id
        {
            self.event_data = 0;
            self.dispatch_zombie();
            return Err(());
        }
        self.remove_sent_reliable(1, 0xFF);
        if (channel_count as usize) < self.channels.len() {
            self.channels.truncate(channel_count as usize);
        }
        self.outgoing_peer_id = be16(c, 4);
        self.incoming_session = c[6];
        self.outgoing_session = c[7];
        let mtu = be32(c, 8).clamp(MIN_MTU, MAX_MTU);
        if mtu < self.mtu {
            self.mtu = mtu;
        }
        let window = clamp_window(be32(c, 12));
        if window < self.window_size {
            self.window_size = window;
        }
        self.notify_connect();
        Ok(())
    }

    fn on_disconnect(&mut self, c: &[u8]) -> Result<(), ()> {
        if matches!(
            self.state,
            State::Disconnected | State::Zombie | State::AcknowledgingDisconnect
        ) {
            return Ok(());
        }
        // Surface it at once, ahead of anything still being processed.
        self.peer_disconnect = Some(be32(c, 4));
        self.reset_queues();
        match self.state {
            State::Disconnecting | State::Connecting => {
                self.event_data = be32(c, 4);
                self.dispatch_zombie();
            }
            State::Connected | State::DisconnectLater => {
                self.event_data = be32(c, 4);
                if c[0] & FLAG_ACKNOWLEDGE != 0 {
                    self.state = State::AcknowledgingDisconnect;
                } else {
                    self.dispatch_zombie();
                }
            }
            _ => self.reset(),
        }
        Ok(())
    }

    fn on_ping(&mut self) -> Result<(), ()> {
        if self.connected_or_later() {
            Ok(())
        } else {
            Err(())
        }
    }

    fn on_bandwidth_limit(&mut self, c: &[u8]) -> Result<(), ()> {
        if !self.connected_or_later() {
            return Err(());
        }
        let incoming = be32(c, 4);
        self.window_size = if incoming == 0 {
            MAX_WINDOW_SIZE
        } else {
            clamp_window((incoming / 65536) * MIN_WINDOW_SIZE)
        };
        Ok(())
    }

    fn on_throttle_configure(&mut self, c: &[u8]) -> Result<(), ()> {
        if !self.connected_or_later() {
            return Err(());
        }
        self.throttle_interval = be32(c, 4);
        self.throttle_acceleration = be32(c, 8);
        self.throttle_deceleration = be32(c, 12);
        Ok(())
    }

    fn on_acknowledge(&mut self, c: &[u8]) -> Result<(), ()> {
        if self.finished() {
            return Ok(());
        }
        let mut received_sent = u32::from(be16(c, 6));
        received_sent |= self.service_time & 0xFFFF_0000;
        if (received_sent & 0x8000) > (self.service_time & 0x8000) {
            received_sent = received_sent.wrapping_sub(0x10000);
        }
        if time_less(self.service_time, received_sent) {
            return Ok(());
        }
        let rtt = time_difference(self.service_time, received_sent).max(1);
        if self.last_receive_time > 0 {
            self.update_throttle(rtt);
            self.rtt_variance -= self.rtt_variance.div_ceil(4);
            if rtt >= self.rtt {
                let diff = rtt - self.rtt;
                self.rtt_variance += diff.div_ceil(4);
                self.rtt += diff.div_ceil(8);
            } else {
                let diff = self.rtt - rtt;
                self.rtt_variance += diff.div_ceil(4);
                self.rtt -= diff.div_ceil(8);
            }
        } else {
            self.rtt = rtt;
            self.rtt_variance = rtt.div_ceil(2);
        }
        if self.rtt < self.lowest_rtt {
            self.lowest_rtt = self.rtt;
        }
        if self.rtt_variance > self.highest_rtt_variance {
            self.highest_rtt_variance = self.rtt_variance;
        }
        if self.throttle_epoch == 0
            || time_difference(self.service_time, self.throttle_epoch) >= self.throttle_interval
        {
            self.last_rtt = self.lowest_rtt;
            self.last_rtt_variance = self.highest_rtt_variance.max(1);
            self.lowest_rtt = self.rtt;
            self.highest_rtt_variance = self.rtt_variance;
            self.throttle_epoch = self.service_time;
        }
        self.last_receive_time = self.service_time.max(1);
        self.earliest_timeout = 0;

        let received_seq = be16(c, 4);
        let number = self.remove_sent_reliable(received_seq, c[1]);
        match self.state {
            State::AcknowledgingConnect => {
                if number != CMD_VERIFY_CONNECT {
                    return Err(());
                }
                self.notify_connect();
            }
            State::Disconnecting => {
                if number != CMD_DISCONNECT {
                    return Err(());
                }
                self.notify_disconnect();
            }
            State::DisconnectLater if !self.has_outgoing_commands() => {
                let data = self.event_data;
                self.disconnect(data);
            }
            _ => {}
        }
        Ok(())
    }

    fn update_throttle(&mut self, rtt: u32) {
        if self.last_rtt <= self.last_rtt_variance {
            self.throttle = self.throttle_limit;
        } else if rtt <= self.last_rtt {
            self.throttle = (self.throttle + self.throttle_acceleration).min(self.throttle_limit);
        } else if rtt > self.last_rtt + 2 * self.last_rtt_variance {
            self.throttle = self.throttle.saturating_sub(self.throttle_deceleration);
        }
    }

    /// Drops the command an acknowledgement refers to; returns its command
    /// number, or 0 when it was not found.
    fn remove_sent_reliable(&mut self, seq: u16, channel: u8) -> u8 {
        let mut was_sent = true;
        let found = if let Some(i) = self
            .sent
            .iter()
            .position(|c| c.reliable_seq == seq && c.channel() == channel)
        {
            self.sent.remove(i)
        } else {
            was_sent = false;
            // It may have timed out and be waiting to be sent again.
            let mut at = None;
            for (i, c) in self.outgoing.iter().enumerate() {
                if !c.reliable() {
                    continue;
                }
                if c.attempts < 1 {
                    break;
                }
                if c.reliable_seq == seq && c.channel() == channel {
                    at = Some(i);
                    break;
                }
            }
            at.and_then(|i| self.outgoing.remove(i))
        };
        let Some(cmd) = found else {
            return 0;
        };
        if let Some(ch) = self.channels.get_mut(channel as usize) {
            let w = (seq / RELIABLE_WINDOW_SIZE) as usize;
            if ch.windows[w] > 0 {
                ch.windows[w] -= 1;
                if ch.windows[w] == 0 {
                    ch.used_windows &= !(1 << w);
                }
            }
        }
        if cmd.has_packet && was_sent {
            self.reliable_in_transit = self.reliable_in_transit.saturating_sub(cmd.payload_len());
        }
        cmd.command() & CMD_MASK
    }

    fn data_command_ok(&self, channel: u8) -> bool {
        usize::from(channel) < self.channels.len() && self.connected_or_later()
    }

    fn push_receive(&mut self, channel: u8, data: Vec<u8>) {
        self.events.push_back(Event::Receive {
            channel,
            data: Bytes::from(data),
        });
    }

    fn on_send_reliable(&mut self, c: &[u8], payload: &[u8]) -> Result<(), ()> {
        if !self.data_command_ok(c[1]) {
            return Err(());
        }
        let seq = be16(c, 2);
        self.queue_reliable(c[1], seq, 0, payload.to_vec())
    }

    /// Files a reliable message; `fragment_count` is zero for a whole one.
    fn queue_reliable(
        &mut self,
        channel: u8,
        seq: u16,
        fragment_count: u32,
        data: Vec<u8>,
    ) -> Result<(), ()> {
        if self.state == State::DisconnectLater {
            return Ok(());
        }
        let ch = &mut self.channels[channel as usize];
        if !in_receive_window(seq, ch.in_reliable_seq) || seq == ch.in_reliable_seq {
            return Ok(());
        }
        if ch.in_reliable.iter().any(|m| m.seq == seq) {
            return Ok(());
        }
        let bits = if fragment_count > 0 {
            vec![0u32; fragment_count.div_ceil(32) as usize]
        } else {
            Vec::new()
        };
        ch.in_reliable.push(InReliable {
            seq,
            fragment_count,
            remaining: fragment_count,
            bits,
            data,
        });
        self.dispatch_reliable(channel);
        Ok(())
    }

    fn dispatch_reliable(&mut self, channel: u8) {
        let mut advanced = false;
        loop {
            let ch = &mut self.channels[channel as usize];
            let next = ch.in_reliable_seq.wrapping_add(1);
            let Some(i) = ch
                .in_reliable
                .iter()
                .position(|m| m.seq == next && m.remaining == 0)
            else {
                break;
            };
            let m = ch.in_reliable.swap_remove(i);
            ch.in_reliable_seq = next;
            if m.fragment_count > 0 {
                ch.in_reliable_seq = next.wrapping_add((m.fragment_count - 1) as u16);
            }
            advanced = true;
            self.push_receive(channel, m.data);
        }
        if advanced {
            self.channels[channel as usize].in_unreliable_seq = 0;
            self.dispatch_unreliable(channel);
        }
    }

    fn on_send_fragment(&mut self, c: &[u8], payload: &[u8]) -> Result<(), ()> {
        if !self.data_command_ok(c[1]) {
            return Err(());
        }
        let channel = c[1];
        let fragment_len = payload.len() as u32;
        if fragment_len == 0 {
            return Err(());
        }
        let start = be16(c, 4);
        let number = be32(c, 12);
        let count = be32(c, 8);
        let offset = be32(c, 20);
        let total = be32(c, 16);
        let cur = self.channels[channel as usize].in_reliable_seq;
        if start == cur || !in_receive_window(start, cur) {
            return Ok(());
        }
        if count > MAX_FRAGMENT_COUNT
            || number >= count
            || total > MAX_PACKET_SIZE
            || total < count
            || offset >= total
            || fragment_len > total - offset
        {
            return Err(());
        }
        let ch = &mut self.channels[channel as usize];
        let idx = match ch.in_reliable.iter().position(|m| m.seq == start) {
            Some(i) => {
                let m = &ch.in_reliable[i];
                if m.fragment_count != count || m.data.len() as u32 != total {
                    return Err(());
                }
                i
            }
            None => {
                if self.state == State::DisconnectLater {
                    return Ok(());
                }
                ch.in_reliable.push(InReliable {
                    seq: start,
                    fragment_count: count,
                    remaining: count,
                    bits: vec![0u32; count.div_ceil(32) as usize],
                    data: vec![0u8; total as usize],
                });
                ch.in_reliable.len() - 1
            }
        };
        let m = &mut ch.in_reliable[idx];
        let (word, bit) = ((number / 32) as usize, 1u32 << (number % 32));
        if m.bits[word] & bit == 0 {
            m.bits[word] |= bit;
            m.remaining -= 1;
            let (o, l) = (offset as usize, payload.len());
            m.data[o..o + l].copy_from_slice(payload);
            if m.remaining == 0 {
                self.dispatch_reliable(channel);
            }
        }
        Ok(())
    }

    fn on_send_unsequenced(&mut self, c: &[u8], payload: &[u8]) -> Result<(), ()> {
        if !self.data_command_ok(c[1]) {
            return Err(());
        }
        let mut group = u32::from(be16(c, 4));
        let index = group % UNSEQUENCED_WINDOW_SIZE;
        if group < u32::from(self.in_unsequenced_group) {
            group += 0x10000;
        }
        if group
            >= u32::from(self.in_unsequenced_group)
                + FREE_UNSEQUENCED_WINDOWS * UNSEQUENCED_WINDOW_SIZE
        {
            return Ok(());
        }
        group &= 0xFFFF;
        if group - index != u32::from(self.in_unsequenced_group) {
            self.in_unsequenced_group = (group - index) as u16;
            self.unsequenced_window = [0; (UNSEQUENCED_WINDOW_SIZE / 32) as usize];
        } else if self.unsequenced_window[(index / 32) as usize] & (1 << (index % 32)) != 0 {
            return Ok(());
        }
        if self.state != State::DisconnectLater {
            self.push_receive(c[1], payload.to_vec());
        }
        self.unsequenced_window[(index / 32) as usize] |= 1 << (index % 32);
        Ok(())
    }

    fn on_send_unreliable(&mut self, c: &[u8], payload: &[u8]) -> Result<(), ()> {
        if !self.data_command_ok(c[1]) {
            return Err(());
        }
        let (rseq, useq) = (be16(c, 2), be16(c, 4));
        self.queue_unreliable(c[1], rseq, useq, 0, 1, payload.to_vec())
    }

    fn queue_unreliable(
        &mut self,
        channel: u8,
        rseq: u16,
        useq: u16,
        fragment_count: u32,
        remaining: u32,
        data: Vec<u8>,
    ) -> Result<(), ()> {
        if self.state == State::DisconnectLater {
            return Ok(());
        }
        let ch = &mut self.channels[channel as usize];
        if !in_receive_window(rseq, ch.in_reliable_seq) {
            return Ok(());
        }
        if rseq == ch.in_reliable_seq && useq <= ch.in_unreliable_seq {
            return Ok(());
        }
        if ch
            .in_unreliable
            .iter()
            .any(|m| m.reliable_seq == rseq && m.unreliable_seq == useq)
        {
            return Ok(());
        }
        if ch.in_unreliable.len() >= MAX_HELD_UNRELIABLE {
            ch.in_unreliable.remove(0);
        }
        let bits = if fragment_count > 0 {
            vec![0u32; fragment_count.div_ceil(32) as usize]
        } else {
            Vec::new()
        };
        ch.in_unreliable.push(InUnreliable {
            reliable_seq: rseq,
            unreliable_seq: useq,
            fragment_count,
            remaining: if fragment_count > 0 { remaining } else { 0 },
            bits,
            data,
        });
        self.dispatch_unreliable(channel);
        Ok(())
    }

    fn on_send_unreliable_fragment(&mut self, c: &[u8], payload: &[u8]) -> Result<(), ()> {
        if !self.data_command_ok(c[1]) {
            return Err(());
        }
        let channel = c[1];
        let rseq = be16(c, 2);
        let start = be16(c, 4);
        let count = be32(c, 8);
        let number = be32(c, 12);
        let total = be32(c, 16);
        let offset = be32(c, 20);
        let fragment_len = payload.len() as u32;
        let cur = self.channels[channel as usize].in_reliable_seq;
        if !in_receive_window(rseq, cur) {
            return Ok(());
        }
        if rseq == cur && start <= self.channels[channel as usize].in_unreliable_seq {
            return Ok(());
        }
        if count == 0
            || count > MAX_FRAGMENT_COUNT
            || number >= count
            || total > MAX_PACKET_SIZE
            || offset >= total
            || fragment_len > total - offset
        {
            return Err(());
        }
        if self.state == State::DisconnectLater {
            return Ok(());
        }
        let ch = &mut self.channels[channel as usize];
        let idx = match ch
            .in_unreliable
            .iter()
            .position(|m| m.reliable_seq == rseq && m.unreliable_seq == start)
        {
            Some(i) => {
                let m = &ch.in_unreliable[i];
                if m.fragment_count != count || m.data.len() as u32 != total {
                    return Err(());
                }
                i
            }
            None => {
                if ch.in_unreliable.len() >= MAX_HELD_UNRELIABLE {
                    ch.in_unreliable.remove(0);
                }
                ch.in_unreliable.push(InUnreliable {
                    reliable_seq: rseq,
                    unreliable_seq: start,
                    fragment_count: count,
                    remaining: count,
                    bits: vec![0u32; count.div_ceil(32) as usize],
                    data: vec![0u8; total as usize],
                });
                ch.in_unreliable.len() - 1
            }
        };
        let m = &mut ch.in_unreliable[idx];
        let (word, bit) = ((number / 32) as usize, 1u32 << (number % 32));
        if m.bits[word] & bit == 0 {
            m.bits[word] |= bit;
            m.remaining -= 1;
            let (o, l) = (offset as usize, payload.len());
            m.data[o..o + l].copy_from_slice(payload);
            if m.remaining == 0 {
                self.dispatch_unreliable(channel);
            }
        }
        Ok(())
    }

    /// Delivers the unreliable messages that belong to the reliable position
    /// the channel has reached, and drops the ones it has moved past.
    fn dispatch_unreliable(&mut self, channel: u8) {
        let ch = &mut self.channels[channel as usize];
        if ch.in_unreliable.is_empty() {
            return;
        }
        let cur = ch.in_reliable_seq;
        // Behind the reliable position: gone.
        ch.in_unreliable
            .retain(|m| m.reliable_seq.wrapping_sub(cur) < 0x8000);
        let mut ready = Vec::new();
        let mut i = 0;
        while i < ch.in_unreliable.len() {
            let m = &ch.in_unreliable[i];
            if m.reliable_seq == cur && m.remaining == 0 {
                ready.push(ch.in_unreliable.swap_remove(i));
            } else {
                i += 1;
            }
        }
        ready.sort_by_key(|m| m.unreliable_seq);
        let mut delivered = Vec::new();
        for m in ready {
            if m.unreliable_seq > ch.in_unreliable_seq {
                ch.in_unreliable_seq = m.unreliable_seq;
                delivered.push(m.data);
            }
        }
        // Whatever is older than what was just delivered is dead.
        let newest = ch.in_unreliable_seq;
        ch.in_unreliable
            .retain(|m| m.reliable_seq != cur || m.unreliable_seq > newest);
        for data in delivered {
            self.push_receive(channel, data);
        }
    }

    // ---- sending --------------------------------------------------------

    /// Builds the next datagram into `out`; `false` when there is nothing to
    /// send right now.
    pub(crate) fn poll_transmit(&mut self, now: u32, out: &mut Vec<u8>) -> bool {
        if self.finished() {
            return false;
        }
        self.service_time = now;
        let mut body = std::mem::take(&mut self.body);
        body.clear();
        let mut packet_size = HEADER_SIZE;
        let mut commands = 0usize;
        let mut header_flags = 0u16;

        // Acknowledgements first.
        let mut taken = 0;
        while taken < self.acks.len() {
            if commands >= MAX_PACKET_COMMANDS || self.mtu - packet_size < 8 {
                break;
            }
            let a = &self.acks[taken];
            body.extend_from_slice(&[CMD_ACKNOWLEDGE, a.channel]);
            body.extend_from_slice(&a.reliable_seq.to_be_bytes());
            body.extend_from_slice(&a.reliable_seq.to_be_bytes());
            body.extend_from_slice(&a.sent_time.to_be_bytes());
            let is_disconnect = a.is_disconnect;
            packet_size += 8;
            commands += 1;
            taken += 1;
            if is_disconnect {
                self.dispatch_zombie();
            }
        }
        self.acks.drain(..taken);

        if !self.sent.is_empty() && self.check_timeouts(now) {
            self.body = body;
            return false;
        }

        let mut can_ping = true;
        if !self.outgoing.is_empty() {
            can_ping = self.check_outgoing(
                now,
                &mut body,
                &mut packet_size,
                &mut commands,
                &mut header_flags,
            );
        }
        if can_ping
            && self.state == State::Connected
            && self.sent.is_empty()
            && time_difference(now, self.last_receive_time) >= self.ping_interval
            && self.mtu - packet_size >= 4
        {
            self.queue_housekeeping(CMD_PING | FLAG_ACKNOWLEDGE, 0xFF);
            self.check_outgoing(
                now,
                &mut body,
                &mut packet_size,
                &mut commands,
                &mut header_flags,
            );
        }
        if commands == 0 {
            self.body = body;
            return false;
        }

        if self.loss_epoch == 0 {
            self.loss_epoch = now;
        } else if time_difference(now, self.loss_epoch) >= LOSS_INTERVAL && self.packets_sent > 0 {
            let loss = self.packets_lost * LOSS_SCALE / self.packets_sent;
            self.packet_loss = (self.packet_loss * 7 + loss) / 8;
            self.loss_epoch = now;
            self.packets_sent = 0;
            self.packets_lost = 0;
        }

        if self.outgoing_peer_id < MAX_PEER_ID {
            header_flags |= u16::from(self.outgoing_session) << HEADER_SESSION_SHIFT;
        }
        out.clear();
        out.extend_from_slice(&(self.outgoing_peer_id | header_flags).to_be_bytes());
        if header_flags & HEADER_FLAG_SENT_TIME != 0 {
            out.extend_from_slice(&((now & 0xFFFF) as u16).to_be_bytes());
        }
        out.extend_from_slice(&body);
        self.body = body;

        if self.state == State::DisconnectLater && !self.has_outgoing_commands() {
            let data = self.event_data;
            self.disconnect(data);
        }
        true
    }

    fn check_timeouts(&mut self, now: u32) -> bool {
        let mut expired = std::mem::take(&mut self.scratch);
        let mut i = 0;
        while i < self.sent.len() {
            let c = &self.sent[i];
            if time_difference(now, c.sent_time) < c.rto {
                i += 1;
                continue;
            }
            if self.earliest_timeout == 0 || time_less(c.sent_time, self.earliest_timeout) {
                self.earliest_timeout = c.sent_time;
            }
            let elapsed = time_difference(now, self.earliest_timeout);
            let backoff_reached =
                c.attempts > 32 || (1u64 << (c.attempts - 1)) >= u64::from(self.timeout_limit);
            if self.earliest_timeout != 0
                && (elapsed >= self.timeout_maximum
                    || (backoff_reached && elapsed >= self.timeout_minimum))
            {
                expired.clear();
                self.scratch = expired;
                self.notify_disconnect();
                return true;
            }
            self.packets_lost += 1;
            let base = self.base_rto();
            let mut cmd = self.sent.remove(i).expect("index in range");
            cmd.rto = if cmd.attempts < self.timeout_limit {
                base.saturating_mul(cmd.attempts.max(1))
            } else {
                base.saturating_mul(self.timeout_limit)
            };
            if cmd.has_packet {
                self.reliable_in_transit =
                    self.reliable_in_transit.saturating_sub(cmd.payload_len());
            }
            expired.push(cmd);
        }
        while let Some(c) = expired.pop() {
            self.outgoing.push_front(c);
        }
        self.scratch = expired;
        false
    }

    /// Moves what fits from the outgoing queue into the datagram. Returns
    /// whether a ping may still be queued.
    fn check_outgoing(
        &mut self,
        now: u32,
        body: &mut Vec<u8>,
        packet_size: &mut u32,
        commands: &mut usize,
        header_flags: &mut u16,
    ) -> bool {
        let mut window_wrap = false;
        let mut skip_packets = false;
        let mut can_ping = true;
        let mut i = 0;
        while i < self.outgoing.len() {
            let (command, channel, rseq, attempts, has_packet, plen) = {
                let c = &self.outgoing[i];
                (
                    c.command(),
                    c.channel(),
                    c.reliable_seq,
                    c.attempts,
                    c.has_packet,
                    c.payload_len(),
                )
            };
            let reliable = command & FLAG_ACKNOWLEDGE != 0;
            let chan = (usize::from(channel) < self.channels.len()).then_some(channel as usize);
            let window = (rseq / RELIABLE_WINDOW_SIZE) as usize;
            if reliable {
                if has_packet && skip_packets {
                    i += 1;
                    continue;
                }
                if let Some(ci) = chan {
                    if window_wrap {
                        i += 1;
                        continue;
                    }
                    let ch = &self.channels[ci];
                    let span = (1u32 << (FREE_RELIABLE_WINDOWS + 2)) - 1;
                    let mask = (span << window) | (span >> (RELIABLE_WINDOWS as usize - window));
                    if attempts < 1
                        && rseq % RELIABLE_WINDOW_SIZE == 0
                        && (ch.windows
                            [(window + RELIABLE_WINDOWS as usize - 1) % RELIABLE_WINDOWS as usize]
                            >= RELIABLE_WINDOW_SIZE
                            || u32::from(ch.used_windows) & mask != 0)
                    {
                        window_wrap = true;
                        skip_packets = true;
                        i += 1;
                        continue;
                    }
                }
                if has_packet {
                    let limit = (self.throttle * self.window_size / THROTTLE_SCALE).max(self.mtu);
                    if self.reliable_in_transit + plen > limit {
                        skip_packets = true;
                        i += 1;
                        continue;
                    }
                }
                can_ping = false;
            }
            let size = COMMAND_SIZES[(command & CMD_MASK) as usize] as u32;
            let room = self.mtu.saturating_sub(*packet_size);
            if *commands >= MAX_PACKET_COMMANDS
                || room < size
                || (has_packet && (room as u16) < ((size + plen) as u16))
            {
                break;
            }
            if reliable {
                let rto_base = self.base_rto();
                if let (Some(ci), true) = (chan, attempts < 1) {
                    let ch = &mut self.channels[ci];
                    ch.used_windows |= 1 << window;
                    ch.windows[window] += 1;
                }
                let c = &mut self.outgoing[i];
                c.attempts += 1;
                if c.rto == 0 {
                    c.rto = rto_base;
                }
                c.sent_time = now;
                *header_flags |= HEADER_FLAG_SENT_TIME;
                if has_packet {
                    self.reliable_in_transit += plen;
                }
                let c = self.outgoing.remove(i).expect("index in range");
                body.extend_from_slice(&c.hdr[..c.hdr_len]);
                body.extend_from_slice(&c.payload);
                self.sent.push_back(c);
            } else {
                if has_packet {
                    self.throttle_counter =
                        (self.throttle_counter + THROTTLE_COUNTER) % THROTTLE_SCALE;
                    if self.throttle_counter > self.throttle {
                        self.outgoing.remove(i);
                        continue;
                    }
                }
                let c = self.outgoing.remove(i).expect("index in range");
                body.extend_from_slice(&c.hdr[..c.hdr_len]);
                body.extend_from_slice(&c.payload);
            }
            *packet_size += size + plen;
            *commands += 1;
            self.packets_sent += 1;
        }
        can_ping
    }

    /// Milliseconds from `now` until the machine next needs
    /// [`Machine::poll_transmit`], or `None` when only input can wake it.
    pub(crate) fn next_deadline(&self, now: u32) -> Option<u32> {
        if self.finished() {
            return None;
        }
        let until = |t: u32| {
            if time_less(t, now) {
                0
            } else {
                t.wrapping_sub(now)
            }
        };
        let mut best: Option<u32> = None;
        let mut offer = |d: u32| best = Some(best.map_or(d, |b| b.min(d)));
        for c in &self.sent {
            offer(until(c.sent_time.wrapping_add(c.rto)));
        }
        if self.state == State::Connected && self.sent.is_empty() {
            offer(until(
                self.last_receive_time.wrapping_add(self.ping_interval),
            ));
        }
        best
    }
}
