// SPDX-License-Identifier: GPL-3.0-only
//! A small, wire-compatible translation of the ENet reliable-UDP protocol
//! (protocol 1.3.x) into safe async Rust.
//!
//! ENet is an MIT-licensed library by Lee Salzman and contributors; this
//! module follows the fork the reference game-stream client pins (its
//! `ENET_HOST_DEFAULT_MTU` of 900, its retransmission-timeout changes and its
//! unreliable-fragment command), so it talks to that C implementation in both
//! directions.
//!
//! One background task owns the socket and the protocol state
//! ([`proto::Machine`]); an [`EnetPeer`] is a cheap handle that talks to it
//! over channels, so [`EnetPeer::send`] can be called from sync code. The task
//! sleeps until the next real deadline (a retransmission, the 500 ms ping, the
//! disconnect linger) or until a datagram or command arrives; it never ticks.
//!
//! Implemented: connect and verify (MTU, window and channel negotiation),
//! reliable, unreliable and unsequenced delivery, fragmentation and
//! reassembly (reliable and unreliable fragments), acknowledgements,
//! round-trip estimation and retransmission with ENet's timeout rules, the
//! unreliable throttle, pings, graceful and immediate disconnects, and
//! timeouts. Not implemented: packet compression and checksums (the client
//! never enables them), bandwidth limits (incoming limit commands are
//! accepted, none are sent), and more than one peer per socket.

mod proto;

use bytes::Bytes;
use proto::{Event, Machine, SendError, State};
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

pub use proto::Delivery;

const RECEIVE_BUFFER: usize = 4096;
/// Datagrams handled per wakeup before the machine gets to send again.
const BATCH: usize = 64;

/// What [`EnetPeer::recv`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnetEvent {
    /// A message arrived.
    Receive { channel: u8, data: Bytes },
    /// The connection ended: the host sent a disconnect (its `data`), the
    /// peer timed out (`data` is 0), or the connection was torn down. It is
    /// always the last event.
    Disconnect { data: u32 },
}

enum Ev {
    Receive { channel: u8, data: Bytes },
    Disconnect(u32),
}

enum Cmd {
    Send {
        channel: u8,
        data: Bytes,
        delivery: Delivery,
    },
    SetTimeout {
        limit: u32,
        minimum: u32,
        maximum: u32,
    },
    Disconnect {
        data: u32,
        linger: Duration,
        done: oneshot::Sender<bool>,
    },
    DisconnectNow(u32),
}

/// State the task publishes for the handle to read without waiting.
#[derive(Default)]
struct Shared {
    rtt: AtomicU32,
    rtt_variance: AtomicU32,
    loss: AtomicU32,
    /// Reliable messages the task has been told about and not yet taken up.
    pending_reliable: AtomicU32,
    /// Reliable messages queued or sent and not yet acknowledged.
    unacked_reliable: AtomicU32,
    /// `1 << 32 | data` once the host's DISCONNECT has been read.
    peer_disconnect: AtomicU64,
}

/// One end of an ENet connection.
pub struct EnetPeer {
    cmd_tx: mpsc::UnboundedSender<Cmd>,
    events: mpsc::UnboundedReceiver<Ev>,
    shared: Arc<Shared>,
    channels: u8,
    mtu: u32,
    local: SocketAddr,
    remote: SocketAddr,
    ended: bool,
}

#[derive(Clone, Copy)]
struct Clock(Instant);

impl Clock {
    /// Milliseconds since the connection started, never zero (zero means
    /// "never" in the timing code).
    fn now(&self) -> u32 {
        (self.0.elapsed().as_millis() as u32).wrapping_add(1)
    }
}

fn duration_ms(d: Duration) -> u32 {
    u32::try_from(d.as_millis()).unwrap_or(u32::MAX)
}

/// Connects to `remote` from `local` (port 0 picks one) with `channels`
/// channels and `connect_data` for the host, waiting up to `timeout`.
pub async fn connect(
    local: SocketAddr,
    remote: SocketAddr,
    channels: u8,
    connect_data: u32,
    timeout: Duration,
) -> io::Result<EnetPeer> {
    let socket = UdpSocket::bind(local).await?;
    let clock = Clock(Instant::now());
    let id = RandomState::new().hash_one(0u8) as u32;
    let machine = Machine::new_client(id, connect_data, channels, clock.now());
    let (peer, ready) = spawn_connection(machine, socket, remote, clock)?;
    match tokio::time::timeout(timeout, ready).await {
        Ok(Ok(Ok(e))) => Ok(EnetPeer {
            channels: e.channels,
            mtu: e.mtu,
            ..peer
        }),
        Ok(Ok(Err(e))) => Err(e),
        Ok(Err(_)) => Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "connection task ended",
        )),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out")),
    }
}

/// What the handshake settled.
struct Established {
    channels: u8,
    data: u32,
    mtu: u32,
}

type Ready = oneshot::Receiver<io::Result<Established>>;

fn spawn_connection(
    machine: Machine,
    socket: UdpSocket,
    remote: SocketAddr,
    clock: Clock,
) -> io::Result<(EnetPeer, Ready)> {
    let local = socket.local_addr()?;
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (ev_tx, ev_rx) = mpsc::unbounded_channel();
    let (ready_tx, ready_rx) = oneshot::channel();
    let shared = Arc::new(Shared::default());
    tokio::spawn(run(Task {
        machine,
        socket,
        remote,
        clock,
        cmd_rx,
        ev_tx,
        shared: shared.clone(),
        ready: Some(ready_tx),
    }));
    let peer = EnetPeer {
        cmd_tx,
        events: ev_rx,
        shared,
        channels: 0,
        mtu: 0,
        local,
        remote,
        ended: false,
    };
    Ok((peer, ready_rx))
}

impl EnetPeer {
    /// Queues a copy of `data`. Messages larger than the MTU allows are
    /// fragmented and always sent reliably, as ENet does. Callable from
    /// sync code; it does not wait.
    pub fn send(&self, channel: u8, data: &[u8], delivery: Delivery) -> io::Result<()> {
        self.send_bytes(channel, Bytes::copy_from_slice(data), delivery)
    }

    /// As [`EnetPeer::send`] without copying.
    pub fn send_bytes(&self, channel: u8, data: Bytes, delivery: Delivery) -> io::Result<()> {
        queue_send(
            &self.cmd_tx,
            &self.shared,
            self.channels,
            self.mtu,
            channel,
            data,
            delivery,
        )
    }

    /// A cloneable, thread-safe handle that can send and read the live
    /// statistics while another task owns this peer for [`EnetPeer::recv`].
    pub fn sender(&self) -> EnetSender {
        EnetSender {
            cmd_tx: self.cmd_tx.clone(),
            shared: self.shared.clone(),
            channels: self.channels,
            mtu: self.mtu,
        }
    }

    /// The next event; `None` once the [`EnetEvent::Disconnect`] has been
    /// delivered. Messages are delivered in the order they were accepted, and
    /// the disconnect comes after them. See [`EnetPeer::disconnect_pending`]
    /// to learn of a disconnect without draining first.
    pub async fn recv(&mut self) -> Option<EnetEvent> {
        if self.ended {
            return None;
        }
        match self.events.recv().await {
            Some(Ev::Receive { channel, data }) => Some(EnetEvent::Receive { channel, data }),
            Some(Ev::Disconnect(data)) => {
                self.ended = true;
                Some(EnetEvent::Disconnect { data })
            }
            None => {
                self.ended = true;
                Some(EnetEvent::Disconnect { data: 0 })
            }
        }
    }

    /// The data of the host's DISCONNECT as soon as it has been read from the
    /// wire, even while earlier messages still wait in [`EnetPeer::recv`].
    pub fn disconnect_pending(&self) -> Option<u32> {
        let v = self.shared.peer_disconnect.load(Ordering::SeqCst);
        (v >> 32 != 0).then_some(v as u32)
    }

    /// Smoothed round-trip time.
    pub fn round_trip_time(&self) -> Duration {
        self.shared.rtt()
    }

    /// Round-trip time variance.
    pub fn round_trip_time_variance(&self) -> Duration {
        Duration::from_millis(u64::from(self.shared.rtt_variance.load(Ordering::Relaxed)))
    }

    /// Mean packet loss of reliable packets, 0.0 to 1.0, over 10 s windows.
    pub fn packet_loss(&self) -> f32 {
        self.shared.loss.load(Ordering::Relaxed) as f32 / 65536.0
    }

    /// Whether any reliable message is queued or sent and not yet
    /// acknowledged.
    pub fn reliable_in_transit(&self) -> bool {
        self.shared.in_transit()
    }

    /// ENet's peer timeout: the connection is dropped when a reliable packet
    /// stays unacknowledged for `maximum`, or for `minimum` once its
    /// retransmission backoff reached `limit`. Zero means the default (32,
    /// 5 s, 30 s).
    pub fn set_timeout(&self, limit: u32, minimum: Duration, maximum: Duration) {
        let _ = self.cmd_tx.send(Cmd::SetTimeout {
            limit,
            minimum: duration_ms(minimum),
            maximum: duration_ms(maximum),
        });
    }

    /// Graceful disconnect: sends what is queued, then DISCONNECT with `data`,
    /// and waits up to `linger` for the host to acknowledge. Returns whether
    /// it did.
    pub async fn disconnect(self, data: u32, linger: Duration) -> bool {
        let (done, wait) = oneshot::channel();
        let cmd = Cmd::Disconnect { data, linger, done };
        if self.cmd_tx.send(cmd).is_err() {
            return false;
        }
        wait.await.unwrap_or(false)
    }

    /// Sends one unacknowledged DISCONNECT and drops the connection.
    pub fn disconnect_now(&self, data: u32) {
        let _ = self.cmd_tx.send(Cmd::DisconnectNow(data));
    }

    /// Channels negotiated with the host.
    pub fn channel_count(&self) -> u8 {
        self.channels
    }

    /// The local socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The host's address.
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote
    }
}

fn queue_send(
    cmd_tx: &mpsc::UnboundedSender<Cmd>,
    shared: &Shared,
    channels: u8,
    mtu: u32,
    channel: u8,
    data: Bytes,
    delivery: Delivery,
) -> io::Result<()> {
    if channel >= channels {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "channel out of range",
        ));
    }
    let reliable = proto::is_reliable(delivery, data.len(), mtu);
    if reliable {
        shared.pending_reliable.fetch_add(1, Ordering::SeqCst);
    }
    let cmd = Cmd::Send {
        channel,
        data,
        delivery,
    };
    if cmd_tx.send(cmd).is_err() {
        if reliable {
            shared.pending_reliable.fetch_sub(1, Ordering::SeqCst);
        }
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "connection closed",
        ));
    }
    Ok(())
}

impl Shared {
    fn in_transit(&self) -> bool {
        self.pending_reliable.load(Ordering::SeqCst) > 0
            || self.unacked_reliable.load(Ordering::SeqCst) > 0
    }

    fn rtt(&self) -> Duration {
        Duration::from_millis(u64::from(self.rtt.load(Ordering::Relaxed)))
    }
}

/// A cloneable handle to a connection's sending side and statistics; see
/// [`EnetPeer::sender`]. Every call after the connection ended returns an
/// error or a neutral value; none panics.
#[derive(Clone)]
pub struct EnetSender {
    cmd_tx: mpsc::UnboundedSender<Cmd>,
    shared: Arc<Shared>,
    channels: u8,
    mtu: u32,
}

impl EnetSender {
    /// As [`EnetPeer::send`].
    pub fn send(&self, channel: u8, data: &[u8], delivery: Delivery) -> io::Result<()> {
        self.send_bytes(channel, Bytes::copy_from_slice(data), delivery)
    }

    /// As [`EnetPeer::send_bytes`].
    pub fn send_bytes(&self, channel: u8, data: Bytes, delivery: Delivery) -> io::Result<()> {
        queue_send(
            &self.cmd_tx,
            &self.shared,
            self.channels,
            self.mtu,
            channel,
            data,
            delivery,
        )
    }

    /// As [`EnetPeer::reliable_in_transit`].
    pub fn reliable_in_transit(&self) -> bool {
        self.shared.in_transit()
    }

    /// As [`EnetPeer::round_trip_time`].
    pub fn round_trip_time(&self) -> Duration {
        self.shared.rtt()
    }

    /// As [`EnetPeer::disconnect_now`].
    pub fn disconnect_now(&self, data: u32) {
        let _ = self.cmd_tx.send(Cmd::DisconnectNow(data));
    }

    /// Whether the connection is still running.
    pub fn is_connected(&self) -> bool {
        !self.cmd_tx.is_closed()
    }
}

/// For tests: a host's side of one connection.
#[doc(hidden)]
pub struct EnetListener {
    socket: Option<UdpSocket>,
    local: SocketAddr,
}

impl EnetListener {
    /// Binds the socket that will serve one connection.
    pub async fn bind(addr: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr).await?;
        let local = socket.local_addr()?;
        Ok(EnetListener {
            socket: Some(socket),
            local,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Waits for one client, completes the handshake and returns the
    /// connection with the client's connect data. The listener serves one
    /// connection only.
    pub async fn accept(&mut self) -> io::Result<(EnetPeer, u32)> {
        let socket = self.socket.take().ok_or_else(|| {
            io::Error::new(io::ErrorKind::AlreadyExists, "listener already accepted")
        })?;
        let clock = Clock(Instant::now());
        let mut buf = vec![0u8; RECEIVE_BUFFER];
        let (machine, remote) = loop {
            let (n, from) = match socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) if transient(&e) => continue,
                Err(e) => return Err(e),
            };
            let mut m = Machine::new_server();
            m.handle_datagram(clock.now(), &buf[..n]);
            if m.state == State::AcknowledgingConnect {
                break (m, from);
            }
        };
        let (peer, ready) = spawn_connection(machine, socket, remote, clock)?;
        match ready.await {
            Ok(Ok(e)) => Ok((
                EnetPeer {
                    channels: e.channels,
                    mtu: e.mtu,
                    ..peer
                },
                e.data,
            )),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection failed before it was established",
            )),
        }
    }
}

fn transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}

struct Task {
    machine: Machine,
    socket: UdpSocket,
    remote: SocketAddr,
    clock: Clock,
    cmd_rx: mpsc::UnboundedReceiver<Cmd>,
    ev_tx: mpsc::UnboundedSender<Ev>,
    shared: Arc<Shared>,
    ready: Option<oneshot::Sender<io::Result<Established>>>,
}

async fn flush(t: &mut Task, out: &mut Vec<u8>) {
    let now = t.clock.now();
    while t.machine.poll_transmit(now, out) {
        // A datagram that cannot be sent is a lost datagram.
        let _ = t.socket.send_to(out, t.remote).await;
    }
}

/// What ended the run loop.
#[derive(Default)]
struct Outcome {
    /// The disconnect handshake finished (acknowledged, or the host's own
    /// DISCONNECT arrived).
    disconnected: bool,
}

async fn run(mut t: Task) {
    let mut rbuf = vec![0u8; RECEIVE_BUFFER];
    let mut sbuf = Vec::with_capacity(2048);
    let mut linger: Option<(Instant, oneshot::Sender<bool>)> = None;
    let mut out = Outcome::default();
    let mut connected = false;
    let mut taken = 0u32;
    let mut stop = false;

    while !stop {
        flush(&mut t, &mut sbuf).await;

        while let Some(ev) = t.machine.events.pop_front() {
            match ev {
                Event::Connect(data) => {
                    connected = true;
                    if let Some(r) = t.ready.take() {
                        let _ = r.send(Ok(Established {
                            channels: t.machine.channel_count() as u8,
                            data,
                            mtu: t.machine.mtu(),
                        }));
                    }
                }
                Event::Receive { channel, data } => {
                    let _ = t.ev_tx.send(Ev::Receive { channel, data });
                }
                Event::Disconnect(data) => {
                    out.disconnected = true;
                    if !connected && let Some(r) = t.ready.take() {
                        let _ = r.send(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "no answer from the host",
                        )));
                    }
                    let _ = t.ev_tx.send(Ev::Disconnect(data));
                }
            }
        }
        if let Some(d) = t.machine.peer_disconnect {
            t.shared
                .peer_disconnect
                .store(1 << 32 | u64::from(d), Ordering::SeqCst);
        }
        publish(&t, taken);
        taken = 0;

        if t.machine.finished() {
            break;
        }
        if let Some((deadline, _)) = &linger
            && Instant::now() >= *deadline
        {
            break;
        }

        let now = t.clock.now();
        let mut wake = Instant::now() + Duration::from_secs(24 * 3600);
        if let Some(ms) = t.machine.next_deadline(now) {
            wake = Instant::now() + Duration::from_millis(u64::from(ms));
        }
        if let Some((deadline, _)) = &linger {
            wake = wake.min(*deadline);
        }

        tokio::select! {
            r = t.socket.recv_from(&mut rbuf) => {
                let mut next = Some(r);
                let mut n = 0;
                while let Some(r) = next.take() {
                    match r {
                        Ok((len, from)) => {
                            if from == t.remote {
                                t.machine.handle_datagram(t.clock.now(), &rbuf[..len]);
                            }
                        }
                        Err(e) if transient(&e) => {}
                        Err(_) => { stop = true; break; }
                    }
                    n += 1;
                    if n < BATCH {
                        next = t.socket.try_recv_from(&mut rbuf).ok().map(Ok);
                    }
                }
            }
            c = t.cmd_rx.recv() => {
                let mut next = c;
                let mut n = 0;
                loop {
                    match next {
                        Some(cmd) => {
                            if apply(&mut t, cmd, &mut linger, &mut taken, &mut sbuf).await {
                                stop = true;
                                break;
                            }
                        }
                        None => {
                            // The handle is gone: leave politely.
                            t.machine.disconnect_now(0);
                            flush(&mut t, &mut sbuf).await;
                            stop = true;
                            break;
                        }
                    }
                    n += 1;
                    if n >= BATCH {
                        break;
                    }
                    match t.cmd_rx.try_recv() {
                        Ok(cmd) => next = Some(cmd),
                        Err(_) => break,
                    }
                }
            }
            () = tokio::time::sleep_until(wake) => {}
        }
    }
    if let Some((_, done)) = linger {
        let _ = done.send(out.disconnected);
    }
}

/// Applies one command; `true` ends the task.
async fn apply(
    t: &mut Task,
    cmd: Cmd,
    linger: &mut Option<(Instant, oneshot::Sender<bool>)>,
    taken: &mut u32,
    sbuf: &mut Vec<u8>,
) -> bool {
    match cmd {
        Cmd::Send {
            channel,
            data,
            delivery,
        } => {
            let reliable = proto::is_reliable(delivery, data.len(), t.machine.mtu());
            let r = t.machine.send(channel, data, delivery);
            debug_assert!(!matches!(r, Err(SendError::BadChannel)));
            if reliable {
                *taken += 1;
            }
            false
        }
        Cmd::SetTimeout {
            limit,
            minimum,
            maximum,
        } => {
            t.machine.set_timeout(limit, minimum, maximum);
            false
        }
        Cmd::Disconnect {
            data,
            linger: l,
            done,
        } => {
            if t.machine.state == State::Connected && linger.is_none() {
                t.machine.disconnect_later(data);
                *linger = Some((Instant::now() + l, done));
                false
            } else {
                t.machine.disconnect_now(data);
                flush(t, sbuf).await;
                let _ = done.send(false);
                true
            }
        }
        Cmd::DisconnectNow(data) => {
            t.machine.disconnect_now(data);
            flush(t, sbuf).await;
            true
        }
    }
}

/// Publishes the numbers handles read. `taken` reliable sends were queued
/// since the last call; they are removed from `pending` only after
/// `unacked` accounts for them.
fn publish(t: &Task, taken: u32) {
    let s = &t.shared;
    s.rtt.store(t.machine.round_trip_time(), Ordering::Relaxed);
    s.rtt_variance
        .store(t.machine.round_trip_time_variance(), Ordering::Relaxed);
    s.loss.store(t.machine.packet_loss(), Ordering::Relaxed);
    s.unacked_reliable
        .store(t.machine.unacked_reliable(), Ordering::SeqCst);
    if taken > 0 {
        s.pending_reliable.fetch_sub(taken, Ordering::SeqCst);
    }
}
