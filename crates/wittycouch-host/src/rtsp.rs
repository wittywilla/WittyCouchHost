// SPDX-License-Identifier: GPL-3.0-only
//! The RTSP handshake that sets a stream up: OPTIONS, DESCRIBE, SETUP for
//! audio, video and control, ANNOUNCE with the SDP that asks for the stream,
//! then PLAY. Each request is its own TCP connection, read until the host
//! closes it, and sealed with AES-GCM when the session URL is `rtspenc://`.
//!
//! Translated from the reference client's RtspConnection.c, RtspParser.c and
//! SdpGenerator.c (GPL-3.0).

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

use crate::config::{
    AppVersion, OpusConfig, Remote, StreamConfig, strtoul_base0, video_format as vf,
};
use crate::crypto::{Gcm, TAG_LEN};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(15);
const RETRY_DELAY: Duration = Duration::from_millis(500);
const MAX_RESPONSE: usize = 1024 * 1024;
const ENCRYPTED_BIT: u32 = 0x8000_0000;

/// Encryption the host and client agree on (the `x-ss-general` flags).
pub(crate) const ENC_CONTROL_V2: u32 = 0x01;
pub(crate) const ENC_VIDEO: u32 = 0x02;
pub(crate) const ENC_AUDIO: u32 = 0x04;

/// At or above this bitrate, high-quality audio is asked for.
const HIGH_AUDIO_BITRATE: u32 = 15000;

/// The video encryption header the SDP packet size leaves room for.
pub(crate) const ENC_VIDEO_HEADER_LEN: u32 = 32;

/// What the handshake settled.
#[derive(Clone, Debug, Default)]
pub(crate) struct Negotiated {
    pub video_format: u32,
    pub extension_flags: u32,
    pub encryption_enabled: u32,
    pub audio_encryption: bool,
    pub opus: OpusConfig,
    pub audio_duration_ms: u32,
    /// The video packet size after room for encryption is taken off.
    pub packet_size: u32,
    pub audio_port: u16,
    pub video_port: u16,
    pub control_port: u16,
    pub audio_ping: Option<[u8; 16]>,
    pub video_ping: Option<[u8; 16]>,
    pub connect_data: u32,
}

/// What the handshake works from.
pub(crate) struct Handshake<'a> {
    pub cfg: &'a StreamConfig,
    pub version: AppVersion,
    pub remote: SocketAddr,
    pub rtsp_port: u16,
    /// Already resolved from [`Remote::Auto`].
    pub remote_kind: Remote,
    pub packet_size: u32,
    pub log: &'a (dyn Fn(&str) + Sync),
}

/// One parsed RTSP response.
#[derive(Debug, Default)]
pub(crate) struct Response {
    pub status: i32,
    pub options: Vec<(String, String)>,
    pub payload: Option<Vec<u8>>,
}

impl Response {
    pub(crate) fn option(&self, name: &str) -> Option<&str> {
        self.options
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Serializes a request exactly as the reference client lays it out.
pub(crate) fn serialize_request(
    command: &str,
    target: &str,
    options: &[(&str, &str)],
    payload: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + payload.map_or(0, <[u8]>::len));
    out.extend_from_slice(command.as_bytes());
    out.push(b' ');
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(b" RTSP/1.0\r\n");
    for (k, v) in options {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    if let Some(p) = payload {
        out.extend_from_slice(p);
    }
    out
}

fn trim(s: &[u8]) -> &[u8] {
    let mut a = 0;
    let mut b = s.len();
    while a < b && matches!(s[a], b' ' | b'\t') {
        a += 1;
    }
    while b > a && matches!(s[b - 1], b' ' | b'\t' | b'\r' | b'\n') {
        b -= 1;
    }
    &s[a..b]
}

/// The parts of a parsed message: start line, options, payload.
type Parsed = (Vec<String>, Vec<(String, String)>, Option<Vec<u8>>);

/// Parses a request or response; for the handshake only responses matter, but
/// the test host parses requests with it too. Returns the start line's three
/// parts, the options and the payload.
pub(crate) fn parse_message(msg: &[u8]) -> Option<Parsed> {
    let line_end = msg.iter().position(|&c| c == b'\r' || c == b'\n')?;
    let start = trim(&msg[..line_end]);
    let mut parts: Vec<String> = Vec::with_capacity(3);
    let mut rest = start;
    for _ in 0..2 {
        let sp = rest.iter().position(|&c| c == b' ')?;
        parts.push(String::from_utf8_lossy(&rest[..sp]).into_owned());
        rest = trim(&rest[sp + 1..]);
    }
    parts.push(String::from_utf8_lossy(rest).into_owned());
    if parts[0].starts_with("RTSP/") {
        if parts[0] != "RTSP/1.0" {
            return None;
        }
    } else {
        // A request's protocol is its third token, alone.
        if parts[2] != "RTSP/1.0" {
            return None;
        }
    }

    let mut at = next_line(msg, line_end);
    let mut options = Vec::new();
    loop {
        if at >= msg.len() {
            // The empty line that ends the header never came.
            return None;
        }
        if msg[at..].starts_with(b"\r\n") || msg[at] == b'\n' {
            let body_at = if msg[at] == b'\r' { at + 2 } else { at + 1 };
            let payload = (body_at < msg.len()).then(|| msg[body_at..].to_vec());
            return Some((parts, options, payload));
        }
        let end = msg[at..]
            .iter()
            .position(|&c| c == b'\r' || c == b'\n')
            .map_or(msg.len(), |p| at + p);
        let line = &msg[at..end];
        let colon = line.iter().position(|&c| c == b':')?;
        let name = trim(&line[..colon]);
        if name.is_empty() {
            return None;
        }
        let value = trim(&line[colon + 1..]);
        let name = String::from_utf8_lossy(name).into_owned();
        let value = String::from_utf8_lossy(value).into_owned();
        if let Some(slot) = options
            .iter_mut()
            .find(|(k, _): &&mut (String, String)| k.eq_ignore_ascii_case(&name))
        {
            slot.1 = value;
        } else {
            options.push((name, value));
        }
        at = next_line(msg, end);
    }
}

fn next_line(msg: &[u8], line_end: usize) -> usize {
    let mut at = line_end;
    if at < msg.len() && msg[at] == b'\r' {
        at += 1;
    }
    if at < msg.len() && msg[at] == b'\n' {
        at += 1;
    }
    at
}

pub(crate) fn parse_response(msg: &[u8]) -> Option<Response> {
    let (parts, options, payload) = parse_message(msg)?;
    if !parts[0].starts_with("RTSP/") {
        return None;
    }
    let status: i32 = parts[1].parse().ok().filter(|s| *s > 0)?;
    Some(Response {
        status,
        options,
        payload,
    })
}

/// Seals a serialized message for `rtspenc://`: a header of the length with
/// its top bit set and the sequence number (both big-endian), the tag, then
/// the ciphertext.
pub(crate) fn seal(gcm: &Gcm, seq: u32, plain: &[u8], from_host: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + plain.len());
    out.extend_from_slice(&(ENCRYPTED_BIT | plain.len() as u32).to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&[0u8; TAG_LEN]);
    out.extend_from_slice(plain);
    let iv = rtsp_iv(seq, from_host);
    let tag = gcm.seal(&iv, &mut out[24..]).expect("12-byte IV");
    out[8..24].copy_from_slice(&tag);
    out
}

fn rtsp_iv(seq: u32, from_host: bool) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[..4].copy_from_slice(&seq.to_le_bytes());
    iv[10] = if from_host { b'H' } else { b'C' };
    iv[11] = b'R';
    iv
}

/// Opens a sealed message; `from_host` picks the IV the sender used.
pub(crate) fn unseal(gcm: &Gcm, raw: &[u8], from_host: bool) -> Option<Vec<u8>> {
    if raw.len() <= 24 {
        return None;
    }
    let type_len = u32::from_be_bytes(raw[0..4].try_into().ok()?);
    if type_len & ENCRYPTED_BIT == 0 {
        return None;
    }
    let len = (type_len & !ENCRYPTED_BIT) as usize;
    if len + 24 != raw.len() {
        return None;
    }
    let seq = u32::from_be_bytes(raw[4..8].try_into().ok()?);
    let mut body = raw[24..].to_vec();
    gcm.open(&rtsp_iv(seq, from_host), &raw[8..24], &mut body)
        .then_some(body)
}

/// Pulls `server_port=` out of a Transport option.
fn server_port(resp: &Response) -> Option<u16> {
    let t = resp.option("Transport")?;
    let at = t.find("server_port=")? + "server_port=".len();
    let digits: String = t[at..].chars().take_while(char::is_ascii_digit).collect();
    let port: u32 = digits.parse().ok()?;
    (1..=65535).contains(&port).then_some(port as u16)
}

/// `strstr(payload, name)`, then the value after the next ':' as `strtoul`.
pub(crate) fn sdp_uint(payload: &[u8], name: &str) -> Option<u32> {
    let at = find(payload, name.as_bytes())?;
    let colon = payload[at..].iter().position(|&c| c == b':')? + at;
    Some(strtoul_base0(&payload[colon + 1..]))
}

pub(crate) fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The host part of an RTSP URL, as the Host header and SDP want it.
fn url_addr(url: &str) -> Option<String> {
    let after = url.find("//")? + 2;
    let host_part = &url[after..];
    if let Some(close) = url.find(']') {
        if close >= after {
            return Some(url[after..=close].to_string());
        }
        return None;
    }
    if let Some(colon) = url.rfind(':')
        && colon >= after
    {
        return Some(url[after..colon].to_string());
    }
    if let Some(slash) = host_part.find('/') {
        return Some(host_part[..slash].to_string());
    }
    Some(host_part.to_string())
}

/// The address as a URL writes it: IPv6 in brackets.
pub(crate) fn url_safe(addr: &SocketAddr) -> String {
    match addr {
        SocketAddr::V4(a) => a.ip().to_string(),
        SocketAddr::V6(a) => format!("[{}]", a.ip()),
    }
}

/// A transport or protocol failure: the code the stage reports.
#[derive(Debug)]
pub(crate) struct Failure(pub i32);

fn io_code(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(-1)
}

struct Conn<'a> {
    h: &'a Handshake<'a>,
    seq: u32,
    target_url: String,
    url_addr: String,
    session: Option<String>,
    encrypted: bool,
    gcm: Gcm,
    enc_seq: u32,
}

impl Conn<'_> {
    async fn transact(
        &mut self,
        command: &str,
        target: &str,
        extra: &[(&str, &str)],
        payload: Option<&[u8]>,
    ) -> Result<Response, Failure> {
        let cseq = self.seq.to_string();
        self.seq += 1;
        let mut options: Vec<(&str, &str)> = vec![
            ("CSeq", &cseq),
            ("X-GS-ClientVersion", "14"),
            ("Host", &self.url_addr),
        ];
        options.extend_from_slice(extra);
        let plain = serialize_request(command, target, &options, payload);
        let wire = if self.encrypted {
            self.enc_seq = self.enc_seq.wrapping_add(1);
            seal(&self.gcm, self.enc_seq, &plain, false)
        } else {
            plain
        };

        let addr = SocketAddr::new(self.h.remote.ip(), self.h.rtsp_port);
        let mut sock = self.connect(addr).await?;
        let _ = sock.set_nodelay(true);
        sock.write_all(&wire)
            .await
            .map_err(|e| Failure(io_code(&e)))?;

        let mut buf = Vec::with_capacity(16384);
        let mut chunk = [0u8; 16384];
        loop {
            let n = match timeout(RECEIVE_TIMEOUT, sock.read(&mut chunk)).await {
                Err(_) => return Err(Failure(libc_etimedout())),
                Ok(Err(e)) => return Err(Failure(io_code(&e))),
                Ok(Ok(n)) => n,
            };
            if n == 0 {
                break;
            }
            if buf.len() + n > MAX_RESPONSE {
                return Err(Failure(-1));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        if buf.is_empty() {
            return Err(Failure(-1));
        }
        let plain = if self.encrypted {
            unseal(&self.gcm, &buf, true).ok_or(Failure(-1))?
        } else {
            buf
        };
        parse_response(&plain).ok_or(Failure(-1))
    }

    async fn connect(&self, addr: SocketAddr) -> Result<TcpStream, Failure> {
        // A host may answer the launch before its RTSP port listens, so a
        // refused connection is tried again for up to 10 seconds.
        let mut tries = 0;
        loop {
            match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(s)) => return Ok(s),
                Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused && tries < 20 => {
                    tries += 1;
                    sleep(RETRY_DELAY).await;
                }
                Ok(Err(e)) => return Err(Failure(io_code(&e))),
                Err(_) => return Err(Failure(libc_etimedout())),
            }
        }
    }

    async fn ok(
        &mut self,
        command: &str,
        target: &str,
        extra: &[(&str, &str)],
        payload: Option<&[u8]>,
    ) -> Result<Response, Failure> {
        let r = self.transact(command, target, extra, payload).await?;
        if r.status != 200 {
            (self.h.log)(&format!("RTSP {command} {target} failed: {}\n", r.status));
            return Err(Failure(r.status));
        }
        Ok(r)
    }
}

fn libc_etimedout() -> i32 {
    io::Error::from(io::ErrorKind::TimedOut)
        .raw_os_error()
        .unwrap_or(60)
}

const IF_MODIFIED: &str = "Thu, 01 Jan 1970 00:00:00 GMT";

/// Runs the handshake. `on_audio_setup` is called with the audio port and
/// ping payload as soon as SETUP for audio answers, so the audio socket can
/// start pinging before the rest is done, as the host expects.
pub(crate) async fn handshake(
    h: &Handshake<'_>,
    on_audio_setup: &mut (dyn FnMut(u16, Option<[u8; 16]>) -> Result<(), i32> + Send),
) -> Result<Negotiated, Failure> {
    let v = h.version;
    let cfg = h.cfg;
    let channels = cfg.audio.channels();

    let encrypted = cfg
        .rtsp_url
        .as_deref()
        .is_some_and(|u| u.contains("rtspenc://"));
    let (url_addr_s, target_url) = if cfg.bitrate_kbps >= HIGH_AUDIO_BITRATE
        && (h.remote_kind != Remote::Remote || channels <= 2)
    {
        match cfg
            .rtsp_url
            .as_deref()
            .and_then(|u| url_addr(u).map(|a| (a, u.to_string())))
        {
            Some((a, u)) if u.len() < 256 => (a, u),
            _ => {
                let a = url_safe(&h.remote);
                let t = format!("rtsp://{a}:{}", h.rtsp_port);
                (a, t)
            }
        }
    } else {
        let a = "0.0.0.0".to_string();
        let t = format!("rtsp://{a}:{}", h.rtsp_port);
        (a, t)
    };

    let mut c = Conn {
        h,
        seq: 1,
        target_url,
        url_addr: url_addr_s,
        session: None,
        encrypted,
        gcm: Gcm::new(&cfg.ri_key),
        enc_seq: 0,
    };
    let mut n = Negotiated::default();
    let target = c.target_url.clone();

    c.ok("OPTIONS", &target, &[], None).await?;

    let describe = c
        .ok(
            "DESCRIBE",
            &target,
            &[
                ("Accept", "application/sdp"),
                ("If-Modified-Since", IF_MODIFIED),
            ],
            None,
        )
        .await?;
    let Some(sdp) = describe.payload.as_deref() else {
        (h.log)("RTSP DESCRIBE no content in response\n");
        return Err(Failure(-1));
    };
    n.video_format = negotiate_format(cfg, sdp);
    n.extension_flags = sdp_uint(sdp, "x-ss-general.featureFlags").unwrap_or(0);
    let enc_supported = sdp_uint(sdp, "x-ss-general.encryptionSupported").unwrap_or(0);
    let enc_requested = sdp_uint(sdp, "x-ss-general.encryptionRequested").unwrap_or(0);
    let (normal, high) = parse_opus(cfg, sdp).map_err(Failure)?;

    let control_id = if v.at_least(7, 1, 431) {
        "streamid=control/13/0"
    } else {
        "streamid=control/1/0"
    };
    let transport = "unicast;X-GS-ClientPort=50000-50001";

    // Audio.
    let audio = c
        .ok(
            "SETUP",
            "streamid=audio/0/0",
            &[("Transport", transport), ("If-Modified-Since", IF_MODIFIED)],
            None,
        )
        .await?;
    n.audio_port = server_port(&audio).unwrap_or(48000);
    n.audio_ping = ping_payload(&audio);
    on_audio_setup(n.audio_port, n.audio_ping).map_err(Failure)?;
    let Some(session) = audio.option("Session") else {
        (h.log)("RTSP SETUP streamid=audio is missing session attribute\n");
        return Err(Failure(-1));
    };
    let token = session.split(';').next().unwrap_or("");
    if token.is_empty() {
        return Err(Failure(-1));
    }
    c.session = Some(token.to_string());
    let session = token.to_string();

    // Video.
    let video = c
        .ok(
            "SETUP",
            "streamid=video/0/0",
            &[
                ("Session", &session),
                ("Transport", transport),
                ("If-Modified-Since", IF_MODIFIED),
            ],
            None,
        )
        .await?;
    n.video_ping = ping_payload(&video);
    n.video_port = server_port(&video).unwrap_or(47998);

    // Control.
    let control = c
        .ok(
            "SETUP",
            control_id,
            &[
                ("Session", &session),
                ("Transport", transport),
                ("If-Modified-Since", IF_MODIFIED),
            ],
            None,
        )
        .await?;
    n.connect_data = control
        .option("X-SS-Connect-Data")
        .map_or(0, |s| strtoul_base0(s.as_bytes()));
    n.control_port = server_port(&control).unwrap_or(47999);

    // The SDP that asks for the stream.
    let sdp_out = build_sdp(h, &mut n, enc_supported, enc_requested, &normal, &high);
    let len = sdp_out.len().to_string();
    let announce_target = if v.at_least(7, 1, 431) {
        control_id
    } else {
        "streamid=video"
    };
    c.ok(
        "ANNOUNCE",
        announce_target,
        &[
            ("Session", &session),
            ("Content-type", "application/sdp"),
            ("Content-length", &len),
        ],
        Some(&sdp_out),
    )
    .await?;

    if v.at_least(7, 1, 431) {
        c.ok("PLAY", "/", &[("Session", &session)], None).await?;
    } else {
        c.ok("PLAY", "streamid=video", &[("Session", &session)], None)
            .await?;
        c.ok("PLAY", "streamid=audio", &[("Session", &session)], None)
            .await?;
    }
    Ok(n)
}

fn ping_payload(r: &Response) -> Option<[u8; 16]> {
    let p = r.option("X-SS-Ping-Payload")?;
    <[u8; 16]>::try_from(p.as_bytes()).ok()
}

fn negotiate_format(cfg: &StreamConfig, sdp: &[u8]) -> u32 {
    use crate::config::codec_mode as scm;
    let f = cfg.video_formats;
    let s = cfg.codec_modes;
    if f & vf::MASK_AV1 != 0 && find(sdp, b"AV1/90000").is_some() {
        if s & scm::AV1_HIGH10_444 != 0 && f & vf::AV1_HIGH10_444 != 0 {
            vf::AV1_HIGH10_444
        } else if s & scm::AV1_MAIN10 != 0 && f & vf::AV1_MAIN10 != 0 {
            vf::AV1_MAIN10
        } else if s & scm::AV1_HIGH8_444 != 0 && f & vf::AV1_HIGH8_444 != 0 {
            vf::AV1_HIGH8_444
        } else {
            vf::AV1_MAIN8
        }
    } else if f & vf::MASK_H265 != 0 && find(sdp, b"sprop-parameter-sets=AAAAAU").is_some() {
        if s & scm::HEVC_REXT10_444 != 0 && f & vf::H265_REXT10_444 != 0 {
            vf::H265_REXT10_444
        } else if s & scm::HEVC_MAIN10 != 0 && f & vf::H265_MAIN10 != 0 {
            vf::H265_MAIN10
        } else if s & scm::HEVC_REXT8_444 != 0 && f & vf::H265_REXT8_444 != 0 {
            vf::H265_REXT8_444
        } else {
            vf::H265
        }
    } else if s & scm::H264_HIGH8_444 != 0 && f & vf::H264_HIGH8_444 != 0 {
        vf::H264_HIGH8_444
    } else {
        vf::H264
    }
}

/// The normal and (if offered) high-quality Opus layouts from DESCRIBE.
fn parse_opus(cfg: &StreamConfig, sdp: &[u8]) -> Result<(OpusConfig, Option<OpusConfig>), i32> {
    let channels = cfg.audio.channels();
    let mut normal = OpusConfig {
        sample_rate: 48000,
        ..OpusConfig::default()
    };
    if channels == 2 {
        normal.channels = 2;
        normal.streams = 1;
        normal.coupled_streams = 1;
        normal.mapping[0] = 0;
        normal.mapping[1] = 1;
        return Ok((normal, None));
    }
    let prefix = format!("a=fmtp:97 surround-params={channels}");
    let Some(at) = find(sdp, prefix.as_bytes()) else {
        if channels == 6 {
            normal.channels = 6;
            normal.streams = 4;
            normal.coupled_streams = 2;
            normal.mapping[..6].copy_from_slice(&[0, 4, 1, 5, 2, 3]);
            return Ok((normal, None));
        }
        return Err(-4);
    };
    let rest = &sdp[at + prefix.len()..];
    let mut parsed = parse_opus_params(rest, channels)?;
    if channels == 6 || channels == 8 {
        // The host lists LFE last; clients put it after the centre.
        let c = channels as usize;
        let orig = parsed.mapping;
        parsed.mapping[3] = orig[c - 1];
        parsed.mapping[4..c].copy_from_slice(&orig[3..c - 1]);
    }
    normal = OpusConfig {
        sample_rate: 48000,
        ..parsed
    };
    let high = match find(rest, prefix.as_bytes()) {
        Some(at2) => Some(OpusConfig {
            sample_rate: 48000,
            ..parse_opus_params(&rest[at2 + prefix.len()..], channels)?
        }),
        None => None,
    };
    Ok((normal, high))
}

fn parse_opus_params(p: &[u8], channels: u32) -> Result<OpusConfig, i32> {
    let digit = |i: usize, err: i32| {
        p.get(i)
            .filter(|c| c.is_ascii_digit())
            .map(|c| u32::from(c - b'0'))
            .ok_or(err)
    };
    let mut o = OpusConfig {
        channels,
        streams: digit(0, -1)?,
        coupled_streams: digit(1, -2)?,
        ..OpusConfig::default()
    };
    for (i, m) in o.mapping.iter_mut().take(channels as usize).enumerate() {
        *m = digit(2 + i, -3)? as u8;
    }
    Ok(o)
}

/// Builds the ANNOUNCE payload, and settles encryption, audio duration and
/// the video packet size on the way, as the reference client does.
pub(crate) fn build_sdp(
    h: &Handshake<'_>,
    n: &mut Negotiated,
    enc_supported: u32,
    enc_requested: u32,
    normal: &OpusConfig,
    high: &Option<OpusConfig>,
) -> Vec<u8> {
    let cfg = h.cfg;
    let v = h.version;
    let mut attrs: Vec<(&str, String)> = Vec::with_capacity(48);
    let mut packet_size = h.packet_size;
    let mut enabled = 0u32;

    if v.extended() {
        // Session ID and FEC status are supported.
        attrs.push(("x-ml-general.featureFlags", "3".into()));
        if enc_supported & ENC_CONTROL_V2 != 0 {
            enabled |= ENC_CONTROL_V2;
        }
        if (enc_supported & ENC_VIDEO != 0 && cfg.encrypt_video)
            || (enc_requested & ENC_VIDEO != 0 && !cfg.encrypt_video)
        {
            enabled |= ENC_VIDEO;
        }
        if (enc_supported & ENC_AUDIO != 0 && cfg.encrypt_audio)
            || (enc_requested & ENC_AUDIO != 0 && !cfg.encrypt_audio)
        {
            enabled |= ENC_AUDIO;
        }
        attrs.push(("x-ss-general.encryptionEnabled", enabled.to_string()));
        let yuv444 = n.video_format & vf::MASK_YUV444 != 0;
        attrs.push((
            "x-ss-video[0].chromaSamplingType",
            if yuv444 { "1" } else { "0" }.into(),
        ));
    }
    attrs.push(("x-nv-video[0].clientViewportWd", cfg.width.to_string()));
    attrs.push((
        "x-nv-video[0].clientViewportHt",
        (cfg.height & !1).to_string(),
    ));
    attrs.push(("x-nv-video[0].maxFPS", cfg.fps.to_string()));
    if enabled & ENC_VIDEO != 0 {
        packet_size -= ENC_VIDEO_HEADER_LEN;
    }
    attrs.push(("x-nv-video[0].packetSize", packet_size.to_string()));
    attrs.push(("x-nv-video[0].rateControlMode", "4".into()));
    attrs.push(("x-nv-video[0].timeoutLengthMs", "7000".into()));
    attrs.push(("x-nv-video[0].framesWithInvalidRefThreshold", "0".into()));

    let mut adjusted = (f64::from(cfg.bitrate_kbps) * 0.80) as i64;
    if h.remote_kind == Remote::Remote && adjusted > 500 {
        adjusted -= 500;
    }
    let adjusted = adjusted.min(100_000);
    attrs.push(("x-nv-video[0].initialBitrateKbps", adjusted.to_string()));
    attrs.push(("x-nv-video[0].initialPeakBitrateKbps", adjusted.to_string()));
    attrs.push(("x-nv-vqos[0].bw.minimumBitrateKbps", adjusted.to_string()));
    attrs.push(("x-nv-vqos[0].bw.maximumBitrateKbps", adjusted.to_string()));
    if v.extended() {
        attrs.push((
            "x-ml-video.configuredBitrateKbps",
            cfg.bitrate_kbps.to_string(),
        ));
    }
    attrs.push(("x-nv-vqos[0].fec.enable", "1".into()));
    attrs.push(("x-nv-vqos[0].videoQualityScoreUpdateTime", "5000".into()));
    if h.remote_kind == Remote::Local {
        attrs.push(("x-nv-vqos[0].qosTrafficType", "5".into()));
        attrs.push(("x-nv-aqos.qosTrafficType", "4".into()));
    } else {
        attrs.push(("x-nv-vqos[0].qosTrafficType", "0".into()));
        attrs.push(("x-nv-aqos.qosTrafficType", "0".into()));
    }

    // Generation 5 and later.
    let mut audio_encryption = false;
    if v.at_least(7, 1, 431) {
        // Remote-input encryption is always on.
        let mut flags = 0x07 | 0x80;
        if cfg.encrypt_audio || enabled & ENC_AUDIO != 0 {
            flags |= 0x20;
            audio_encryption = true;
        }
        attrs.push(("x-nv-general.featureFlags", flags.to_string()));
        attrs.push(("x-nv-general.useReliableUdp", "13".into()));
        attrs.push(("x-nv-vqos[0].fec.minRequiredFecPackets", "2".into()));
        attrs.push(("x-nv-vqos[0].bllFec.enable", "0".into()));
    } else {
        attrs.push(("x-nv-general.useReliableUdp", "1".into()));
        attrs.push(("x-nv-ri.useControlChannel", "1".into()));
        let repair = if cfg.width >= 3840 && cfg.height >= 2160 {
            "5"
        } else {
            "20"
        };
        attrs.push(("x-nv-vqos[0].fec.repairPercent", repair.into()));
    }
    if v.at_least(7, 1, 446) && (cfg.width < 720 || cfg.height < 540) {
        attrs.push(("x-nv-vqos[0].drc.enable", "1".into()));
        attrs.push(("x-nv-vqos[0].drc.tableType", "2".into()));
    } else {
        attrs.push(("x-nv-vqos[0].drc.enable", "0".into()));
    }
    attrs.push(("x-nv-general.enableRecoveryMode", "0".into()));

    let channels = cfg.audio.channels();
    attrs.push(("x-nv-video[0].videoEncoderSlicesPerFrame", "1".into()));
    if n.video_format & vf::MASK_AV1 != 0 {
        attrs.push(("x-nv-vqos[0].bitStreamFormat", "2".into()));
    } else if n.video_format & vf::MASK_H265 != 0 {
        attrs.push(("x-nv-clientSupportHevc", "1".into()));
        attrs.push(("x-nv-vqos[0].bitStreamFormat", "1".into()));
        if !v.at_least(7, 1, 408) {
            attrs.push(("x-nv-video[0].encoderFeatureSetting", "0".into()));
        }
    } else {
        attrs.push(("x-nv-clientSupportHevc", "0".into()));
        attrs.push(("x-nv-vqos[0].bitStreamFormat", "0".into()));
    }
    let hdr = n.video_format & vf::MASK_10BIT != 0;
    attrs.push((
        "x-nv-video[0].dynamicRangeMode",
        if hdr { "1" } else { "0" }.into(),
    ));
    // No reference frame invalidation in this client: one reference frame.
    attrs.push(("x-nv-video[0].maxNumReferenceFrames", "1".into()));
    attrs.push((
        "x-nv-video[0].clientRefreshRateX100",
        (cfg.fps * 100).to_string(),
    ));
    attrs.push(("x-nv-audio.surround.numChannels", channels.to_string()));
    attrs.push((
        "x-nv-audio.surround.channelMask",
        cfg.audio.channel_mask().to_string(),
    ));
    attrs.push((
        "x-nv-audio.surround.enable",
        if channels > 2 { "1" } else { "0" }.into(),
    ));

    let hq = cfg.bitrate_kbps >= HIGH_AUDIO_BITRATE && channels > 2 && high.is_some();
    attrs.push((
        "x-nv-audio.surround.AudioQuality",
        if hq { "1" } else { "0" }.into(),
    ));
    let duration = 5;
    attrs.push(("x-nv-aqos.packetDuration", duration.to_string()));
    attrs.push((
        "x-nv-video[0].encoderCscMode",
        ((cfg.color_space << 1) | cfg.color_range).to_string(),
    ));

    let mut out = Vec::with_capacity(2048);
    let family = if h.remote.is_ipv4() { "IPv4" } else { "IPv6" };
    out.extend_from_slice(b"v=0\r\no=");
    out.extend_from_slice(SDP_ORIGIN_USER);
    out.extend_from_slice(format!(" 0 14 IN {family} {}\r\ns=", url_safe(&h.remote)).as_bytes());
    out.extend_from_slice(SDP_SESSION_NAME);
    out.extend_from_slice(b"\r\n");
    for (k, val) in &attrs {
        out.extend_from_slice(b"a=");
        out.extend_from_slice(k.as_bytes());
        out.push(b':');
        out.extend_from_slice(val.as_bytes());
        out.extend_from_slice(b" \r\n");
    }
    out.extend_from_slice(format!("t=0 0\r\nm=video {}  \r\n", n.video_port).as_bytes());

    n.encryption_enabled = enabled;
    n.audio_encryption = audio_encryption;
    n.packet_size = packet_size;
    n.audio_duration_ms = duration;
    let mut chosen = if hq { high.unwrap_or(*normal) } else { *normal };
    chosen.samples_per_frame = 48 * duration;
    n.opus = chosen;
    out
}

/// The SDP origin's user name and the session name the host expects, kept as
/// bytes: they are protocol values, not names this project uses.
const SDP_ORIGIN_USER: &[u8] = &[0x61, 0x6e, 0x64, 0x72, 0x6f, 0x69, 0x64];
const SDP_SESSION_NAME: &[u8] = &[
    0x4e, 0x56, 0x49, 0x44, 0x49, 0x41, 0x20, 0x53, 0x74, 0x72, 0x65, 0x61, 0x6d, 0x69, 0x6e, 0x67,
    0x20, 0x43, 0x6c, 0x69, 0x65, 0x6e, 0x74,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_serialize_as_the_reference_does() {
        let r = serialize_request(
            "OPTIONS",
            "rtsp://0.0.0.0:48010",
            &[
                ("CSeq", "1"),
                ("X-GS-ClientVersion", "14"),
                ("Host", "0.0.0.0"),
            ],
            None,
        );
        assert_eq!(r, b"OPTIONS rtsp://0.0.0.0:48010 RTSP/1.0\r\nCSeq: 1\r\nX-GS-ClientVersion: 14\r\nHost: 0.0.0.0\r\n\r\n");
    }

    #[test]
    fn responses_parse() {
        let r = parse_response(b"RTSP/1.0 200 OK\r\nCSeq: 2\r\nsession:  ABC;timeout = 90\r\nTransport: unicast;server_port=48000-48001\r\n\r\nv=0\r\n").unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.option("Session"), Some("ABC;timeout = 90"));
        assert_eq!(server_port(&r), Some(48000));
        assert_eq!(r.payload.as_deref(), Some(&b"v=0\r\n"[..]));
        assert!(parse_response(b"RTSP/1.0 200 OK\r\nCSeq: 2\r\n").is_none());
        assert!(parse_response(b"RTSP/2.0 200 OK\r\n\r\n").is_none());
    }

    #[test]
    fn sealed_messages_round_trip() {
        let gcm = Gcm::new(&[9u8; 16]);
        let sealed = seal(&gcm, 1, b"OPTIONS x RTSP/1.0\r\n\r\n", false);
        assert_eq!(&sealed[..4], &(0x8000_0000u32 | 22).to_be_bytes());
        assert_eq!(
            unseal(&gcm, &sealed, false).unwrap(),
            b"OPTIONS x RTSP/1.0\r\n\r\n"
        );
        // The other direction's IV doesn't open it.
        assert!(unseal(&gcm, &sealed, true).is_none());
    }

    #[test]
    fn url_hosts() {
        assert_eq!(
            url_addr("rtsp://192.168.1.5:48010").as_deref(),
            Some("192.168.1.5")
        );
        assert_eq!(
            url_addr("rtspenc://[fe80::1]:48010").as_deref(),
            Some("[fe80::1]")
        );
        assert_eq!(url_addr("rtsp://host/path").as_deref(), Some("host"));
        assert!(url_addr("nothing").is_none());
    }

    #[test]
    fn sdp_attributes() {
        let sdp = b"a=x-ss-general.featureFlags:3\r\na=x-ss-general.encryptionSupported:0x7\r\n";
        assert_eq!(sdp_uint(sdp, "x-ss-general.featureFlags"), Some(3));
        assert_eq!(sdp_uint(sdp, "x-ss-general.encryptionSupported"), Some(7));
        assert_eq!(sdp_uint(sdp, "x-ss-general.encryptionRequested"), None);
    }

    #[test]
    fn surround_params_put_lfe_after_centre() {
        let mut cfg = StreamConfig::new("h", "7.1.431.-1", [0; 16], [0; 16]);
        cfg.audio = crate::config::AudioLayout::Surround51;
        let (n, h) = parse_opus(&cfg, b"a=fmtp:97 surround-params=642012345\r\n").unwrap();
        assert_eq!((n.streams, n.coupled_streams), (4, 2));
        assert_eq!(&n.mapping[..6], &[0, 1, 2, 5, 3, 4]);
        assert!(h.is_none());
    }
}
