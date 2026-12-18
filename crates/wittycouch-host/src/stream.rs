// SPDX-License-Identifier: GPL-3.0-only
//! One stream: the handshake, the control, video and audio sockets, and the
//! input path, run as tasks that exist only while the stream does.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{MissedTickBehavior, interval, sleep, sleep_until};

use crate::audio::{AudioParams, AudioReceiver};
use crate::config::{AppVersion, Logger, OpusConfig, Remote, Stage, StreamConfig, termination};
use crate::control::{self, CHANNEL_COUNT, CHANNEL_GENERIC, Codec, ControlSender};
use crate::enet::{self, Delivery};
use crate::input::{Input, InputEncoder, InputPacket, LegacyInputCipher};
use crate::rtsp::{self, ENC_CONTROL_V2, ENC_VIDEO, Handshake};
use crate::video::{VideoOut, VideoParams, VideoReceiver};

const PING_INTERVAL: Duration = Duration::from_millis(500);
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);
const EVENT_QUEUE: usize = 256;
const INPUT_QUEUE: usize = 1024;
const DEFAULT_RTSP_PORT: u16 = 48010;

/// Something the stream reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Everything is connected and the host is sending.
    Started,
    /// A step of starting failed; `code` is the error the step reported (an
    /// OS error number or an RTSP status). Nothing follows.
    Failed { stage: Stage, code: i32 },
    /// The stream ended without [`Stream::stop`]. `reason` is 0 when the host
    /// PC ended it normally; see [`crate::termination`] for the rest. Nothing
    /// follows.
    Terminated { reason: i32 },
    /// The connection got poor (`true`) or recovered (`false`).
    PoorStatus(bool),
    /// The video that was negotiated; comes before the first frame.
    VideoSetup {
        format: u32,
        width: u32,
        height: u32,
        fps: u32,
    },
    /// The Opus layout the audio packets use; comes before the first packet.
    AudioSetup(OpusConfig),
    /// One whole frame in Annex B form, with the host's 90 kHz timestamp.
    Video { data: Bytes, key: bool, pts90k: u32 },
    /// One Opus packet. An empty one stands for a packet that was lost: run
    /// the decoder's loss concealment for it.
    Audio(Bytes),
    /// The host asks for the controller to rumble.
    Rumble {
        controller: u16,
        low: u16,
        high: u16,
    },
}

/// Why [`Stream::send`] did not take an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// The stream has ended.
    Closed,
    /// The input queue is full; the input was dropped.
    Full,
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SendError::Closed => "the stream has ended",
            SendError::Full => "the input queue is full",
        })
    }
}

impl std::error::Error for SendError {}

/// A running stream. Dropping it stops the stream without waiting.
pub struct Stream {
    input: mpsc::Sender<Input>,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl Stream {
    /// Starts connecting and returns at once. Everything is reported on the
    /// receiver, which ends after [`Event::Failed`] or [`Event::Terminated`],
    /// or once the stream is stopped. Must be called inside a tokio runtime.
    pub fn start(config: StreamConfig) -> (Stream, mpsc::Receiver<Event>) {
        let (events, rx) = mpsc::channel(EVENT_QUEUE);
        let (input, input_rx) = mpsc::channel(INPUT_QUEUE);
        let (stop, stop_rx) = watch::channel(false);
        let (term, term_rx) = watch::channel(None);
        let shared = Arc::new(Shared {
            events,
            log: config.log.clone(),
            idr: Notify::new(),
            last_seen_frame: AtomicU32::new(0),
            last_good_frame: AtomicU32::new(0),
            term,
        });
        let task = tokio::spawn(run(config, shared, input_rx, stop_rx, term_rx));
        (
            Stream {
                input,
                stop,
                task: Some(task),
            },
            rx,
        )
    }

    /// Queues one input for the host PC. Never waits.
    pub fn send(&self, input: Input) -> Result<(), SendError> {
        self.input.try_send(input).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => SendError::Full,
            mpsc::error::TrySendError::Closed(_) => SendError::Closed,
        })
    }

    /// Ends the stream gracefully: what is queued (key releases among it)
    /// reaches the host first. No event is sent for it.
    pub async fn stop(mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

/// What every task of a stream shares.
pub(crate) struct Shared {
    events: mpsc::Sender<Event>,
    log: Option<Logger>,
    /// Fires when a key frame must be requested.
    pub idr: Notify,
    pub last_seen_frame: AtomicU32,
    pub last_good_frame: AtomicU32,
    term: watch::Sender<Option<i32>>,
}

impl Shared {
    pub(crate) fn log(&self, line: &str) {
        if let Some(log) = &self.log {
            log(line);
        }
    }

    /// Reports an event; waits when the consumer is behind, and does nothing
    /// once it is gone.
    pub(crate) async fn emit(&self, event: Event) {
        let _ = self.events.send(event).await;
    }

    /// Ends the stream from inside; only the first reason counts.
    pub(crate) fn terminate(&self, reason: i32) {
        self.term.send_if_modified(|t| {
            if t.is_none() {
                *t = Some(reason);
                true
            } else {
                false
            }
        });
    }
}

/// Whether an address is on a private network (the reference client's test).
fn is_private(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => a.is_private() || a.is_loopback() || a.is_link_local(),
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return v4.is_private() || v4.is_loopback() || v4.is_link_local();
            }
            let s = a.segments();
            a.is_loopback() || (s[0] & 0xFE00) == 0xFC00 || (s[0] & 0xFFC0) == 0xFE80
        }
    }
}

fn rtsp_port(url: Option<&str>) -> u16 {
    let Some(url) = url else {
        return DEFAULT_RTSP_PORT;
    };
    let after = url.find("//").map_or(0, |i| i + 2);
    let tail = &url[after..];
    let tail = tail.split('/').next().unwrap_or(tail);
    tail.rsplit_once(':')
        .filter(|(host, _)| !host.ends_with(':') || host.contains(']'))
        .and_then(|(_, p)| p.parse().ok())
        .filter(|p| *p != 0)
        .unwrap_or(DEFAULT_RTSP_PORT)
}

fn local_for(remote: &SocketAddr) -> SocketAddr {
    match remote {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

fn io_code(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(-1)
}

/// What a started stream runs on.
struct Running {
    tasks: Vec<JoinHandle<()>>,
    control: JoinHandle<()>,
}

async fn run(
    cfg: StreamConfig,
    shared: Arc<Shared>,
    input_rx: mpsc::Receiver<Input>,
    mut stop: watch::Receiver<bool>,
    mut term: watch::Receiver<Option<i32>>,
) {
    let (task_stop_tx, task_stop_rx) = watch::channel(false);
    let setup = tokio::select! {
        r = setup(&cfg, &shared, input_rx, task_stop_rx) => r,
        _ = async { let _ = stop.wait_for(|s| *s).await; } => return,
    };
    let running = match setup {
        Ok(r) => r,
        Err((stage, code)) => {
            shared.log(&format!("Starting failed at {stage}: {code}\n"));
            shared.emit(Event::Failed { stage, code }).await;
            return;
        }
    };
    shared.emit(Event::Started).await;

    let Running { tasks, control } = running;
    tokio::select! {
        _ = async { let _ = stop.wait_for(|s| *s).await; } => {
            // Input first, then the control stream says goodbye.
            let _ = task_stop_tx.send(true);
            let _ = control.await;
            for t in &tasks {
                t.abort();
            }
        }
        r = async { term.wait_for(|t| t.is_some()).await.ok().and_then(|t| *t) } => {
            let reason = r.unwrap_or(-1);
            for t in &tasks {
                t.abort();
            }
            control.abort();
            shared.emit(Event::Terminated { reason }).await;
        }
    }
}

async fn setup(
    cfg: &StreamConfig,
    shared: &Arc<Shared>,
    input_rx: mpsc::Receiver<Input>,
    task_stop: watch::Receiver<bool>,
) -> Result<Running, (Stage, i32)> {
    let version = AppVersion::parse(&cfg.app_version);
    if cfg.packet_size < 16
        || cfg.width == 0
        || cfg.height == 0
        || cfg.fps == 0
        || cfg.codec_modes == 0
    {
        return Err((Stage::None, -1));
    }
    let mut packet_size = cfg.packet_size - cfg.packet_size % 16;

    // Name resolution.
    let resolved = tokio::net::lookup_host((cfg.address.as_str(), 0))
        .await
        .map_err(|e| (Stage::NameResolution, io_code(&e)))?;
    let mut addrs: Vec<SocketAddr> = resolved.collect();
    addrs.sort_by_key(|a| a.is_ipv6());
    let remote = *addrs.first().ok_or((Stage::NameResolution, -1))?;
    shared.log(&format!("Resolved the host PC: {remote}\n"));

    let remote_kind = match cfg.remote {
        Remote::Auto => {
            if is_private(&remote.ip()) {
                Remote::Local
            } else {
                packet_size = if remote.is_ipv4() { 1024 } else { 1184 };
                Remote::Remote
            }
        }
        other => other,
    };

    // The RTSP handshake. The audio socket comes up as soon as audio's SETUP
    // answers, because the host wants its first ping before the rest.
    let mut audio_sock: Option<(UdpSocket, u16, Option<[u8; 16]>)> = None;
    let log_line = |s: &str| shared.log(s);
    let h = Handshake {
        cfg,
        version,
        remote,
        rtsp_port: rtsp_port(cfg.rtsp_url.as_deref()),
        remote_kind,
        packet_size,
        log: &log_line,
    };
    let local = local_for(&remote);
    let n = rtsp::handshake(&h, &mut |port, ping| {
        let std_sock = std::net::UdpSocket::bind(local).map_err(|e| io_code(&e))?;
        std_sock.set_nonblocking(true).map_err(|e| io_code(&e))?;
        let sock = UdpSocket::from_std(std_sock).map_err(|e| io_code(&e))?;
        let _ = sock.try_send_to(&ping_packet(ping, 1), SocketAddr::new(remote.ip(), port));
        audio_sock = Some((sock, port, ping));
        Ok(())
    })
    .await
    .map_err(|e| (Stage::RtspHandshake, e.0))?;
    shared.log(&format!(
        "RTSP handshake done: video format {:#x}, packet size {}\n",
        n.video_format, n.packet_size
    ));
    let (audio_sock, audio_port, audio_ping) = audio_sock.ok_or((Stage::AudioStreamInit, -1))?;

    // Video socket.
    let video_sock = UdpSocket::bind(local)
        .await
        .map_err(|e| (Stage::VideoStreamInit, io_code(&e)))?;
    let video_params = VideoParams {
        version,
        video_format: n.video_format,
        packet_size: n.packet_size,
        encrypted: (n.encryption_enabled & ENC_VIDEO != 0).then_some(cfg.ri_key),
    };
    let audio_params = AudioParams {
        version,
        packet_duration_ms: n.audio_duration_ms,
        encryption: n.audio_encryption.then(|| {
            (
                cfg.ri_key,
                u32::from_be_bytes([cfg.ri_iv[0], cfg.ri_iv[1], cfg.ri_iv[2], cfg.ri_iv[3]]),
            )
        }),
    };
    shared
        .emit(Event::VideoSetup {
            format: n.video_format,
            width: cfg.width,
            height: cfg.height,
            fps: cfg.fps,
        })
        .await;
    shared.emit(Event::AudioSetup(n.opus)).await;

    // The control stream.
    let control_remote = SocketAddr::new(remote.ip(), n.control_port);
    let peer = enet::connect(
        local,
        control_remote,
        CHANNEL_COUNT,
        n.connect_data,
        control::CONNECT_TIMEOUT,
    )
    .await
    .map_err(|e| (Stage::ControlStreamStart, io_code(&e)))?;
    shared.log("Control stream connected\n");
    peer.set_timeout(2, Duration::from_secs(10), Duration::from_secs(10));
    let encrypted = version.at_least(7, 1, 431);
    let v2 = n.encryption_enabled & ENC_CONTROL_V2 != 0;
    let types = control::types_for(&version);
    let ctl = Arc::new(ControlSender::new(
        peer.sender(),
        peer.channel_count(),
        version.extended(),
        Codec::new(&cfg.ri_key, encrypted, v2),
        types,
    ));
    let codec_in = Codec::new(&cfg.ri_key, encrypted, v2);
    let (fec_tx, fec_rx) = mpsc::channel(32);
    let periodic_ping = version.at_least(7, 1, 415);
    ctl.send(
        types.start_a.0,
        types.start_a.1,
        CHANNEL_GENERIC,
        Delivery::Reliable,
    )
    .map_err(|e| (Stage::ControlStreamStart, io_code(&e)))?;
    ctl.send(
        types.start_b.0,
        types.start_b.1,
        CHANNEL_GENERIC,
        Delivery::Reliable,
    )
    .map_err(|e| (Stage::ControlStreamStart, io_code(&e)))?;
    let control = tokio::spawn(control::run(
        peer,
        ctl.clone(),
        codec_in,
        shared.clone(),
        periodic_ping,
        fec_rx,
        task_stop.clone(),
    ));

    // Video and audio.
    let tasks = vec![
        tokio::spawn(video_task(
            video_sock,
            SocketAddr::new(remote.ip(), n.video_port),
            n.video_ping,
            VideoReceiver::new(video_params),
            shared.clone(),
            fec_tx,
        )),
        tokio::spawn(audio_task(
            audio_sock,
            SocketAddr::new(remote.ip(), audio_port),
            audio_ping,
            AudioReceiver::new(audio_params),
            shared.clone(),
        )),
        tokio::spawn(input_task(
            input_rx,
            ctl,
            version,
            (cfg.ri_key, cfg.ri_iv),
            shared.clone(),
            task_stop,
        )),
    ];
    Ok(Running { tasks, control })
}

/// The ping the host waits for before it sends: its payload and a counter, or
/// the old fixed word.
fn ping_packet(payload: Option<[u8; 16]>, count: u32) -> Vec<u8> {
    match payload {
        Some(p) if p[0] != 0 => {
            let mut v = Vec::with_capacity(20);
            v.extend_from_slice(&p);
            v.extend_from_slice(&count.to_be_bytes());
            v
        }
        _ => b"PING".to_vec(),
    }
}

/// Tracks frame loss the way the reference client does, to say when the
/// connection turns poor or recovers.
struct LossTracker {
    last_seen: u32,
    first_time: Option<Instant>,
    interval_start: Instant,
    total: u32,
    good: u32,
    last_percent: i32,
    poor: bool,
    reported_okay_once: bool,
}

impl LossTracker {
    fn new() -> Self {
        LossTracker {
            last_seen: 0,
            first_time: None,
            interval_start: Instant::now(),
            total: 0,
            good: 0,
            last_percent: 0,
            poor: false,
            reported_okay_once: false,
        }
    }

    fn good_frame(&mut self) {
        self.good += 1;
    }

    /// Called with the newest frame number seen; returns a status change.
    fn saw_frame(&mut self, frame: u32, now: Instant) -> Option<bool> {
        if frame == self.last_seen {
            return None;
        }
        if self.last_seen == 0 {
            self.last_seen = frame;
            self.first_time = Some(now);
            return None;
        }
        if now.duration_since(self.first_time.unwrap_or(now)) < Duration::from_secs(3) {
            self.last_seen = frame;
            return None;
        }
        let mut change = None;
        if now.duration_since(self.interval_start) >= Duration::from_secs(3) {
            if let Some(percent) = (self.good.min(self.total) * 100)
                .checked_div(self.total)
                .map(|g| 100 - g as i32)
            {
                if !self.poor && (percent >= 30 || (percent >= 15 && self.last_percent >= 15)) {
                    self.poor = true;
                    change = Some(true);
                } else if percent <= 5 && (self.poor || !self.reported_okay_once) {
                    if self.poor {
                        change = Some(false);
                    }
                    self.poor = false;
                    self.reported_okay_once = true;
                }
                self.last_percent = percent;
            }
            self.interval_start = now;
            self.good = 0;
            self.total = 0;
        }
        self.total += frame.wrapping_sub(self.last_seen);
        self.last_seen = frame;
        change
    }
}

fn benign(e: &std::io::Error) -> bool {
    // A ping sent before the host listened comes back as an ICMP error on
    // some systems; that is not the end of the stream.
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::Interrupted
    )
}

async fn video_task(
    sock: UdpSocket,
    host: SocketAddr,
    ping: Option<[u8; 16]>,
    mut rx: VideoReceiver,
    shared: Arc<Shared>,
    fec_tx: mpsc::Sender<[u8; 21]>,
) {
    let mut buf = vec![0u8; 65536];
    let mut out = Vec::new();
    let mut tick = interval(PING_INTERVAL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut pings = 0u32;
    let started = Instant::now();
    let mut first_data: Option<Instant> = None;
    let mut loss = LossTracker::new();
    loop {
        let deadline = match first_data {
            None => Some((started + FIRST_FRAME_TIMEOUT, termination::NO_VIDEO_TRAFFIC)),
            Some(t) if !rx.received_full_frame() => {
                Some((t + FIRST_FRAME_TIMEOUT, termination::NO_VIDEO_FRAME))
            }
            Some(_) => None,
        };
        tokio::select! {
            r = sock.recv_from(&mut buf) => {
                let (n, from) = match r {
                    Ok(x) => x,
                    Err(e) if benign(&e) => continue,
                    Err(e) => {
                        shared.log(&format!("Video receive failed: {e}\n"));
                        shared.terminate(io_code(&e));
                        return;
                    }
                };
                if from.ip() != host.ip() {
                    continue;
                }
                let now = Instant::now();
                first_data.get_or_insert(now);
                out.clear();
                rx.on_packet(&buf[..n], &mut out);
                shared.last_seen_frame.store(rx.last_seen_frame(), Ordering::Relaxed);
                shared.last_good_frame.store(rx.last_good_frame(), Ordering::Relaxed);
                for o in out.drain(..) {
                    match o {
                        VideoOut::Frame { data, key, pts90k } => {
                            loss.good_frame();
                            shared.emit(Event::Video { data, key, pts90k }).await;
                        }
                        VideoOut::RequestIdr => shared.idr.notify_one(),
                        VideoOut::FecStatus(s) => {
                            let _ = fec_tx.try_send(s);
                        }
                    }
                }
                if let Some(poor) = loss.saw_frame(rx.last_seen_frame(), now) {
                    shared.emit(Event::PoorStatus(poor)).await;
                }
            }
            _ = tick.tick() => {
                pings += 1;
                let _ = sock.send_to(&ping_packet(ping, pings), host).await;
            }
            _ = async { match deadline { Some((t, _)) => sleep_until(t.into()).await, None => std::future::pending().await } } => {
                let reason = deadline.map_or(-1, |d| d.1);
                shared.log("Terminating: no usable video\n");
                shared.terminate(reason);
                return;
            }
        }
    }
}

async fn audio_task(
    sock: UdpSocket,
    host: SocketAddr,
    ping: Option<[u8; 16]>,
    mut rx: AudioReceiver,
    shared: Arc<Shared>,
) {
    let mut buf = vec![0u8; 65536];
    let mut out: Vec<Bytes> = Vec::new();
    let mut tick = interval(PING_INTERVAL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut pings = 1u32;
    loop {
        let wake = rx.next_deadline();
        tokio::select! {
            r = sock.recv_from(&mut buf) => {
                let (n, from) = match r {
                    Ok(x) => x,
                    Err(e) if benign(&e) => continue,
                    Err(e) => {
                        shared.log(&format!("Audio receive failed: {e}\n"));
                        return;
                    }
                };
                if from.ip() != host.ip() {
                    continue;
                }
                out.clear();
                rx.on_packet(&buf[..n], Instant::now(), &mut out);
            }
            _ = tick.tick() => {
                pings += 1;
                let _ = sock.send_to(&ping_packet(ping, pings), host).await;
                continue;
            }
            _ = async { match wake { Some(t) => sleep_until(t.into()).await, None => std::future::pending().await } } => {
                out.clear();
                rx.on_timer(Instant::now(), &mut out);
            }
        }
        for p in out.drain(..) {
            shared.emit(Event::Audio(p)).await;
        }
    }
}

async fn input_task(
    mut rx: mpsc::Receiver<Input>,
    ctl: Arc<ControlSender>,
    version: AppVersion,
    ri: ([u8; 16], [u8; 16]),
    shared: Arc<Shared>,
    mut stop: watch::Receiver<bool>,
) {
    let mut enc = InputEncoder::new(&version);
    let mut legacy = (!version.at_least(7, 1, 431)).then(|| LegacyInputCipher::new(&ri.0, &ri.1));
    let mut packets: Vec<InputPacket> = Vec::new();
    let send = |p: &InputPacket, legacy: &mut Option<LegacyInputCipher>| {
        let payload = match legacy {
            Some(c) => c.seal(&p.bytes),
            None => p.bytes.clone(),
        };
        let _ = ctl.send(ctl.types.input, &payload, p.channel, p.delivery);
    };
    // The host sends no rumble until it has been asked.
    send(&InputEncoder::enable_haptics(), &mut legacy);
    loop {
        let input = tokio::select! {
            biased;
            i = rx.recv() => match i { Some(i) => i, None => return },
            _ = async { let _ = stop.wait_for(|s| *s).await; } => {
                // Take what is already queued, so a key release is not lost.
                while let Ok(i) = rx.try_recv() {
                    packets.clear();
                    enc.encode(&i, &mut packets);
                    for p in &packets {
                        send(p, &mut legacy);
                    }
                }
                return;
            }
        };
        if let Input::RequestKeyFrame = input {
            shared.idr.notify_one();
            continue;
        }
        packets.clear();
        if let Input::Text(_) = input
            && enc.text_needs_settling()
        {
            // Hosts without the extensions take text only after what came
            // before it has arrived.
            for _ in 0..100 {
                if !ctl.reliable_in_transit() {
                    break;
                }
                sleep(Duration::from_millis(5)).await;
            }
        }
        enc.encode(&input, &mut packets);
        for p in &packets {
            send(p, &mut legacy);
        }
    }
}

#[cfg(test)]
mod loss_tests {
    use super::*;

    /// Plays a stream through the tracker, a step a little over a second: how many frames came
    /// and how many of them arrived whole. What it says, in order.
    fn play(steps: &[(u32, u32)]) -> Vec<bool> {
        let mut t = LossTracker::new();
        let t0 = Instant::now();
        let mut said = Vec::new();
        let mut frame = 0u32;
        for (i, (frames, whole)) in steps.iter().enumerate() {
            frame += frames;
            for _ in 0..*whole {
                t.good_frame();
            }
            let now = t0 + Duration::from_millis(1_050 * i as u64);
            if let Some(poor) = t.saw_frame(frame, now) {
                said.push(poor);
            }
        }
        said
    }

    /// CHO-011: the "status" event. A connection that loses most of its frames turns poor once,
    /// and recovers once when frames come whole again; a clean one, or one losing a tenth, says
    /// nothing at all.
    #[test]
    fn a_poor_connection_is_told_once_and_so_is_its_recovery() {
        let clean = vec![(10, 10); 30];
        assert_eq!(
            play(&clean),
            Vec::<bool>::new(),
            "a clean stream says nothing"
        );
        assert_eq!(
            play(&vec![(10, 9); 30]),
            Vec::<bool>::new(),
            "a tenth lost is not worth a word"
        );
        let mut bad = vec![(10, 10); 6];
        bad.extend(vec![(10, 3); 12]);
        assert_eq!(play(&bad), [true], "poor, once");
        let mut mended = bad.clone();
        mended.extend(vec![(10, 10); 12]);
        assert_eq!(play(&mended), [true, false], "poor, then recovered");
    }
}
