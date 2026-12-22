// SPDX-License-Identifier: GPL-3.0-only
//! The messages of PROTOCOL.md, as the program speaks them over stdin and
//! stdout: reading the Start message, turning input messages into [`Input`]s,
//! and writing events.

use crate::config::{Remote, StreamConfig, codec_mode, video_format};
use crate::input::{ControllerState, Input};
use crate::stream::Event;

/// The version of the protocol in PROTOCOL.md.
pub const PROTOCOL_VERSION: u32 = 1;
/// The largest message taken or sent, but for video.
pub const MAX_MESSAGE: usize = 1 << 20;

/// Messages out.
pub const MSG_EVENT: u8 = 1;
pub const MSG_VIDEO: u8 = 2;
pub const MSG_AUDIO: u8 = 3;
pub const MSG_RUMBLE: u8 = 4;

/// Messages in.
pub const CMD_START: u8 = 64;
pub const CMD_PAD: u8 = 65;
pub const CMD_MOUSE_MOVE: u8 = 66;
pub const CMD_MOUSE_BUTTON: u8 = 67;
pub const CMD_KEY: u8 = 68;
pub const CMD_SCROLL: u8 = 69;
pub const CMD_IDR: u8 = 70;
pub const CMD_QUIT: u8 = 71;
pub const CMD_MOUSE_POSITION: u8 = 72;
pub const CMD_TEXT: u8 = 73;
pub const CMD_HSCROLL: u8 = 74;

/// A message's five-byte head.
pub fn head(kind: u8, len: usize) -> [u8; 5] {
    let mut h = [0u8; 5];
    h[0] = kind;
    h[1..].copy_from_slice(&(len as u32).to_le_bytes());
    h
}

/// The `version` text of the hello event, and what `--version` prints.
pub fn version_line(version: &str) -> String {
    format!("wittycouch-host {version} protocol {PROTOCOL_VERSION}")
}

pub fn hello_json(version: &str) -> String {
    format!("{{\"type\":\"hello\",\"version\":\"{version}\",\"protocol\":{PROTOCOL_VERSION}}}")
}

/// The event JSON for a library event, or `None` for one that goes out as a
/// message of its own.
pub fn event_json(e: &Event) -> Option<String> {
    Some(match e {
        Event::Started => "{\"type\":\"started\"}".to_string(),
        Event::Failed { stage, code } => format!(
            "{{\"type\":\"failed\",\"stage\":\"{}\",\"code\":{code}}}",
            stage.name()
        ),
        Event::Terminated { reason } => format!("{{\"type\":\"terminated\",\"code\":{reason}}}"),
        Event::PoorStatus(poor) => format!("{{\"type\":\"status\",\"poor\":{poor}}}"),
        Event::VideoSetup {
            format,
            width,
            height,
            fps,
        } => format!(
            "{{\"type\":\"video\",\"format\":{format},\"width\":{width},\"height\":{height},\"fps\":{fps}}}"
        ),
        Event::AudioSetup(o) => format!(
            "{{\"type\":\"audio\",\"rate\":{},\"channels\":{},\"streams\":{},\"coupled\":{},\"samples\":{}}}",
            o.sample_rate, o.channels, o.streams, o.coupled_streams, o.samples_per_frame
        ),
        Event::Video { .. } | Event::Audio(_) | Event::Rumble { .. } => return None,
    })
}

/// The rumble message's body.
pub fn rumble_body(controller: u16, low: u16, high: u16) -> [u8; 6] {
    let mut p = [0u8; 6];
    p[..2].copy_from_slice(&controller.to_le_bytes());
    p[2..4].copy_from_slice(&low.to_le_bytes());
    p[4..].copy_from_slice(&high.to_le_bytes());
    p
}

fn hex16(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        let hi = (b[i * 2] as char).to_digit(16)?;
        let lo = (b[i * 2 + 1] as char).to_digit(16)?;
        *o = (hi * 16 + lo) as u8;
    }
    Some(out)
}

/// Reads the Start message (`key=value` lines). `None` when what is needed is
/// missing: the address, the app version, and the key and IV.
pub fn parse_start(body: &[u8]) -> Option<StreamConfig> {
    let text = String::from_utf8_lossy(body);
    let get = |key: &str| -> Option<&str> {
        text.lines().find_map(|l| {
            let (k, v) = l.split_once('=')?;
            (k == key).then_some(v)
        })
    };
    // Numbers are read as C's atoi did: a prefix, otherwise the default.
    let int = |key: &str, def: i64| -> i64 {
        get(key).map_or(def, |v| {
            let v = v.trim_start();
            let end = v
                .char_indices()
                .find(|&(i, c)| !(c.is_ascii_digit() || (i == 0 && (c == '-' || c == '+'))))
                .map_or(v.len(), |(i, _)| i);
            v[..end].parse().unwrap_or(0)
        })
    };
    let address = get("address")?;
    let app_version = get("appversion")?;
    let key = hex16(get("rikey")?)?;
    let iv = hex16(get("riiv")?)?;
    if address.is_empty() || app_version.is_empty() {
        return None;
    }
    let mut cfg = StreamConfig::new(address, app_version, key, iv);
    cfg.rtsp_url = get("rtsp").map(str::to_string);
    cfg.codec_modes = int("scm", i64::from(codec_mode::H264)) as u32;
    cfg.width = int("width", 1280) as u32;
    cfg.height = int("height", 720) as u32;
    cfg.fps = int("fps", 60) as u32;
    cfg.bitrate_kbps = int("bitrate", 10000) as u32;
    cfg.packet_size = int("packetsize", 1024) as u32;
    cfg.remote = match int("remote", 2) {
        0 => Remote::Local,
        1 => Remote::Remote,
        _ => Remote::Auto,
    };
    cfg.video_formats = int("formats", i64::from(video_format::H264)) as u32;
    Some(cfg)
}

fn i16le(p: &[u8], at: usize) -> i16 {
    i16::from_le_bytes([p[at], p[at + 1]])
}

/// What an input message asks for, or `None` for a message of the wrong size
/// or an unknown one (both are ignored).
pub fn parse_input(kind: u8, p: &[u8]) -> Option<Input> {
    let n = p.len();
    Some(match kind {
        CMD_PAD if n == 18 => Input::Controller(ControllerState {
            controller: i16::from(p[0]),
            active_mask: i16le(p, 2),
            buttons: (u32::from(u16::from_le_bytes([p[4], p[5]]))
                | (u32::from(u16::from_le_bytes([p[6], p[7]])) << 16)) as i32,
            left_trigger: p[8],
            right_trigger: p[9],
            left_x: i16le(p, 10),
            left_y: i16le(p, 12),
            right_x: i16le(p, 14),
            right_y: i16le(p, 16),
        }),
        CMD_MOUSE_MOVE if n == 4 => Input::MouseMove {
            dx: i16le(p, 0),
            dy: i16le(p, 2),
        },
        CMD_MOUSE_POSITION if n == 8 => Input::MousePosition {
            x: i16le(p, 0),
            y: i16le(p, 2),
            width: i16le(p, 4),
            height: i16le(p, 6),
        },
        CMD_MOUSE_BUTTON if n == 2 => Input::MouseButton {
            action: p[0],
            button: p[1],
        },
        CMD_KEY if n == 4 => Input::Key {
            code: u16::from_le_bytes([p[0], p[1]]),
            action: p[2],
            modifiers: p[3],
        },
        CMD_SCROLL if n == 2 => Input::Scroll(i16le(p, 0)),
        CMD_HSCROLL if n == 2 => Input::HScroll(i16le(p, 0)),
        CMD_TEXT if n > 0 && n <= 256 => Input::Text(p.to_vec()),
        CMD_IDR => Input::RequestKeyFrame,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_message_is_read() {
        let body = b"address=10.0.0.2\nappversion=7.1.431.-1\nrtsp=rtspenc://10.0.0.2:48010\nscm=257\nwidth=1920\nheight=1080\nfps=120\nbitrate=20000\npacketsize=1392\nremote=0\nformats=257\nrikey=000102030405060708090a0b0c0d0e0f\nriiv=ffeeddccbbaa99887766554433221100";
        let c = parse_start(body).unwrap();
        assert_eq!(
            (c.width, c.height, c.fps, c.bitrate_kbps, c.packet_size),
            (1920, 1080, 120, 20000, 1392)
        );
        assert_eq!(c.remote, Remote::Local);
        assert_eq!(c.video_formats, 257);
        assert_eq!(c.codec_modes, 257);
        assert_eq!(c.ri_key[15], 15);
        assert_eq!(c.ri_iv[0], 0xff);
        assert_eq!(c.rtsp_url.as_deref(), Some("rtspenc://10.0.0.2:48010"));
    }

    #[test]
    fn start_message_needs_its_keys() {
        assert!(parse_start(b"address=a\nappversion=7.1.1.0\nrikey=00\nriiv=00").is_none());
        assert!(parse_start(b"appversion=7.1.1.0").is_none());
    }

    #[test]
    fn input_sizes_are_checked() {
        assert_eq!(
            parse_input(CMD_SCROLL, &[0x78, 0]),
            Some(Input::Scroll(120))
        );
        assert_eq!(parse_input(CMD_SCROLL, &[0x78]), None);
        assert_eq!(parse_input(CMD_TEXT, &[]), None);
        assert_eq!(parse_input(CMD_TEXT, &[0u8; 257]), None);
        assert_eq!(
            parse_input(CMD_KEY, &[0x41, 0x80, 3, 1]),
            Some(Input::Key {
                code: 0x8041,
                action: 3,
                modifiers: 1
            })
        );
        assert_eq!(parse_input(99, &[]), None);
    }

    #[test]
    fn pad_message_is_laid_out_as_documented() {
        let mut p = [0u8; 18];
        p[0] = 2;
        p[2] = 0x07;
        p[4..8].copy_from_slice(&0x0001_8000u32.to_le_bytes());
        p[8] = 9;
        p[9] = 10;
        p[10..12].copy_from_slice(&(-5i16).to_le_bytes());
        let Some(Input::Controller(c)) = parse_input(CMD_PAD, &p) else {
            panic!()
        };
        assert_eq!(
            (
                c.controller,
                c.active_mask,
                c.buttons,
                c.left_trigger,
                c.right_trigger,
                c.left_x
            ),
            (2, 7, 0x0001_8000, 9, 10, -5)
        );
    }

    /// CHO-011: every event is told in the words the module reads, key for key.
    #[test]
    fn events_are_told_exactly() {
        use crate::config::Stage;
        use crate::stream::Event;
        assert_eq!(
            event_json(&Event::Started).as_deref(),
            Some("{\"type\":\"started\"}")
        );
        assert_eq!(
            event_json(&Event::PoorStatus(true)).as_deref(),
            Some("{\"type\":\"status\",\"poor\":true}")
        );
        assert_eq!(
            event_json(&Event::PoorStatus(false)).as_deref(),
            Some("{\"type\":\"status\",\"poor\":false}")
        );
        assert_eq!(
            event_json(&Event::Terminated { reason: -100 }).as_deref(),
            Some("{\"type\":\"terminated\",\"code\":-100}")
        );
        assert_eq!(
            event_json(&Event::Failed {
                stage: Stage::RtspHandshake,
                code: 404
            })
            .as_deref(),
            Some("{\"type\":\"failed\",\"stage\":\"RTSP handshake\",\"code\":404}")
        );
        assert_eq!(
            event_json(&Event::VideoSetup {
                format: 1,
                width: 1920,
                height: 1080,
                fps: 60
            })
            .as_deref(),
            Some("{\"type\":\"video\",\"format\":1,\"width\":1920,\"height\":1080,\"fps\":60}")
        );
        assert_eq!(
            hello_json("1.2.3"),
            "{\"type\":\"hello\",\"version\":\"1.2.3\",\"protocol\":1}"
        );
        // Media and rumble go out as messages of their own, not as events.
        assert_eq!(
            event_json(&Event::Rumble {
                controller: 0,
                low: 1,
                high: 2
            }),
            None
        );
    }
}
