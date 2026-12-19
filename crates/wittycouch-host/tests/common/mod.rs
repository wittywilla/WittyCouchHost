// SPDX-License-Identifier: GPL-3.0-only
//! A fake host PC on 127.0.0.1: an RTSP server, a UDP socket each for video
//! and audio, and an ENet control stream, speaking what a real host PC
//! speaks (version 7.1.431.-1: sealed control, encrypted video and
//! audio). The tests drive it by hand.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;
use wittycouch_host::enet::{Delivery, EnetEvent, EnetListener};
use wittycouch_host::testing::{Codec, Packetizer, audio_packetize};
use wittycouch_host::{AppVersion, StreamConfig};

pub const VERSION: &str = "7.1.431.-1";
pub const KEY: [u8; 16] = *b"0123456789abcdef";
pub const IV: [u8; 16] = [
    0xA1, 0xB2, 0xC3, 0xD4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
];
pub const WAIT: Duration = Duration::from_secs(15);
pub const CONNECT_DATA: u32 = 0x1234_5678;

/// What the client sent on the control stream, decoded, or the end of it.
#[derive(Debug, PartialEq, Eq)]
pub enum Control {
    Message(u16, Vec<u8>),
    Disconnected,
}

pub struct FakeHost {
    pub rtsp_port: u16,
    pub video: Arc<UdpSocket>,
    pub audio: Arc<UdpSocket>,
    pub announce: Arc<Mutex<Option<String>>>,
    pub from_client: mpsc::UnboundedReceiver<Control>,
    to_client: mpsc::UnboundedSender<(u16, Vec<u8>)>,
}

/// How the host answers.
#[derive(Clone, Copy, Default)]
pub struct Behaviour {
    /// Answers OPTIONS with this status instead of 200.
    pub options_status: Option<u32>,
}

impl FakeHost {
    pub async fn start() -> FakeHost {
        Self::start_with(Behaviour::default()).await
    }

    pub async fn start_with(b: Behaviour) -> FakeHost {
        let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let rtsp = TcpListener::bind(lo).await.unwrap();
        let video = Arc::new(UdpSocket::bind(lo).await.unwrap());
        let audio = Arc::new(UdpSocket::bind(lo).await.unwrap());
        let mut enet = EnetListener::bind(lo).await.unwrap();
        let ports = (
            video.local_addr().unwrap().port(),
            audio.local_addr().unwrap().port(),
            enet.local_addr().port(),
        );
        let announce = Arc::new(Mutex::new(None));
        let rtsp_port = rtsp.local_addr().unwrap().port();

        let ann = announce.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = rtsp.accept().await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // One request per connection: read to the end of the headers
                // and the body they announce.
                while let Ok(n) = s.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..at]).to_string();
                        let want = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if buf.len() >= at + 4 + want {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                let first = text.lines().next().unwrap_or("").to_string();
                let cseq = text
                    .lines()
                    .find_map(|l| l.strip_prefix("CSeq:"))
                    .unwrap_or("0")
                    .trim()
                    .to_string();
                let command = first.split(' ').next().unwrap_or("").to_string();
                let mut extra = String::new();
                let mut body = String::new();
                let mut status = "200 OK".to_string();
                match (command.as_str(), first.as_str()) {
                    ("OPTIONS", _) => {
                        if let Some(code) = b.options_status {
                            status = format!("{code} Not Found");
                        }
                    }
                    ("DESCRIBE", _) => {
                        body = "a=x-ss-general.featureFlags:3\r\na=x-ss-general.encryptionSupported:7\r\na=x-ss-general.encryptionRequested:0\r\n".into();
                    }
                    ("SETUP", l) if l.contains("streamid=audio") => {
                        extra = format!(
                            "Session: DEADBEEF;timeout = 90\r\nTransport: server_port={}\r\nX-SS-Ping-Payload: ABCDEFGHIJKLMNOP\r\n",
                            ports.1
                        );
                    }
                    ("SETUP", l) if l.contains("streamid=video") => {
                        extra = format!(
                            "Transport: server_port={}\r\nX-SS-Ping-Payload: 0123456789ABCDEF\r\n",
                            ports.0
                        );
                    }
                    ("SETUP", _) => {
                        extra = format!(
                            "Transport: server_port={}\r\nX-SS-Connect-Data: {CONNECT_DATA}\r\n",
                            ports.2
                        );
                    }
                    ("ANNOUNCE", _) => {
                        let at = text.find("\r\n\r\n").map_or(text.len(), |i| i + 4);
                        *ann.lock().unwrap() = Some(text[at..].to_string());
                    }
                    _ => {}
                }
                let resp = format!(
                    "RTSP/1.0 {status}\r\nCSeq: {cseq}\r\n{extra}Content-length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            }
        });

        let (ctl_tx, from_client) = mpsc::unbounded_channel();
        let (to_client, mut cmd_rx) = mpsc::unbounded_channel::<(u16, Vec<u8>)>();
        tokio::spawn(async move {
            let Ok((mut peer, data)) = enet.accept().await else {
                return;
            };
            assert_eq!(
                data, CONNECT_DATA,
                "the control stream connects with the RTSP connect data"
            );
            let inbound = Codec::new(&KEY, true, true);
            let mut outbound = Codec::new(&KEY, true, true);
            loop {
                tokio::select! {
                    ev = peer.recv() => match ev {
                        Some(EnetEvent::Receive { data, .. }) => {
                            if let Some((t, p)) = inbound.decode(&data, false) {
                                let _ = ctl_tx.send(Control::Message(t, p));
                            }
                        }
                        _ => {
                            let _ = ctl_tx.send(Control::Disconnected);
                            return;
                        }
                    },
                    cmd = cmd_rx.recv() => match cmd {
                        Some((t, p)) => {
                            let msg = outbound.encode_host(t, &p);
                            let _ = peer.send(0, &msg, Delivery::Reliable);
                        }
                        None => return,
                    },
                }
            }
        });
        FakeHost {
            rtsp_port,
            video,
            audio,
            announce,
            from_client,
            to_client,
        }
    }

    pub fn config(&self) -> StreamConfig {
        let mut cfg = StreamConfig::new("127.0.0.1", VERSION, KEY, IV);
        cfg.rtsp_url = Some(format!("rtsp://127.0.0.1:{}", self.rtsp_port));
        cfg
    }

    /// Sends a control message to the client, sealed.
    pub fn control(&self, ptype: u16, payload: &[u8]) {
        let _ = self.to_client.send((ptype, payload.to_vec()));
    }

    /// Waits for the client's first ping on a socket and returns where it came from.
    pub async fn client_of(sock: &UdpSocket) -> SocketAddr {
        let mut buf = [0u8; 64];
        let (n, from) = timeout(WAIT, sock.recv_from(&mut buf))
            .await
            .expect("a ping arrives")
            .unwrap();
        assert!(
            n == 20 || n == 4,
            "a ping is the payload and a counter, or PING"
        );
        from
    }

    /// The next message the client sent on the control stream.
    pub async fn next_control(&mut self) -> Control {
        timeout(WAIT, self.from_client.recv())
            .await
            .expect("a control message arrives")
            .expect("the control task lives")
    }

    /// The next control message that is not a periodic ping.
    pub async fn next_control_message(&mut self) -> (u16, Vec<u8>) {
        loop {
            match self.next_control().await {
                Control::Message(0x0200, _) => continue,
                Control::Message(t, p) => return (t, p),
                Control::Disconnected => panic!("the control stream ended"),
            }
        }
    }
}

/// The video datagrams the host sends: the negotiated packet size is the
/// configured 1024 less the 32-byte encryption header.
pub fn video_packetizer() -> Packetizer {
    Packetizer::new(AppVersion::parse(VERSION), 992, Some(KEY))
}

/// Bytes with no zeros, so they never form a start code; deterministic.
pub fn noise(len: usize, seed: u32) -> Vec<u8> {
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

pub fn h264_idr(len: usize, seed: u32) -> Vec<u8> {
    let mut f = nal(0x67, &noise(12, seed));
    f.extend(nal(0x68, &noise(4, seed + 1)));
    f.extend(nal(0x65, &noise(len, seed + 2)));
    f
}

pub fn h264_p(len: usize, seed: u32) -> Vec<u8> {
    nal(0x41, &noise(len, seed))
}

/// Opus-sized payloads, each its own, and the datagrams carrying them (FEC
/// and encryption as the host does it).
pub fn audio_datagrams(count: usize) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let payloads: Vec<Vec<u8>> = (0..count).map(|i| noise(160, 1000 + i as u32)).collect();
    let key_id = u32::from_be_bytes([IV[0], IV[1], IV[2], IV[3]]);
    let dgrams = audio_packetize(&payloads, 0, 0, 0x1234, 5, Some((KEY, key_id)));
    (payloads, dgrams)
}
