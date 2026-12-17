// SPDX-License-Identifier: GPL-3.0-only
//! What a stream is started with, and the constants the protocol names.

use std::fmt;
use std::sync::Arc;

/// Video formats a client can take (the `formats` mask). One is negotiated.
pub mod video_format {
    /// H.264 High.
    pub const H264: u32 = 0x0001;
    /// H.264 High 4:4:4, 8-bit.
    pub const H264_HIGH8_444: u32 = 0x0004;
    /// HEVC Main.
    pub const H265: u32 = 0x0100;
    /// HEVC Main10.
    pub const H265_MAIN10: u32 = 0x0200;
    /// HEVC RExt 4:4:4, 8-bit.
    pub const H265_REXT8_444: u32 = 0x0400;
    /// HEVC RExt 4:4:4, 10-bit.
    pub const H265_REXT10_444: u32 = 0x0800;
    /// AV1 Main, 8-bit.
    pub const AV1_MAIN8: u32 = 0x1000;
    /// AV1 Main, 10-bit.
    pub const AV1_MAIN10: u32 = 0x2000;
    /// AV1 High 4:4:4, 8-bit.
    pub const AV1_HIGH8_444: u32 = 0x4000;
    /// AV1 High 4:4:4, 10-bit.
    pub const AV1_HIGH10_444: u32 = 0x8000;

    pub const MASK_H264: u32 = 0x000F;
    pub const MASK_H265: u32 = 0x0F00;
    pub const MASK_AV1: u32 = 0xF000;
    pub const MASK_10BIT: u32 = 0xAA00;
    pub const MASK_YUV444: u32 = 0xCC04;
}

/// What the host PC says its encoder can do (the `scm` value).
pub mod codec_mode {
    pub const H264: u32 = 0x0000_0001;
    pub const HEVC: u32 = 0x0000_0100;
    pub const HEVC_MAIN10: u32 = 0x0000_0200;
    pub const AV1_MAIN8: u32 = 0x0001_0000;
    pub const AV1_MAIN10: u32 = 0x0002_0000;
    pub const H264_HIGH8_444: u32 = 0x0004_0000;
    pub const HEVC_REXT8_444: u32 = 0x0008_0000;
    pub const HEVC_REXT10_444: u32 = 0x0010_0000;
    pub const AV1_HIGH8_444: u32 = 0x0020_0000;
    pub const AV1_HIGH10_444: u32 = 0x0040_0000;
}

/// Termination reasons with a meaning of their own; any other value is the
/// host's own code, or a socket error.
pub mod termination {
    /// The host PC ended the stream normally.
    pub const GRACEFUL: i32 = 0;
    /// No video arrived within 10 seconds.
    pub const NO_VIDEO_TRAFFIC: i32 = -100;
    /// Video arrived, but no whole key frame within 10 seconds of it.
    pub const NO_VIDEO_FRAME: i32 = -101;
    /// The host ended the stream before sending any frame.
    pub const UNEXPECTED_EARLY_TERMINATION: i32 = -102;
    /// The host stopped because protected content was on screen.
    pub const PROTECTED_CONTENT: i32 = -103;
    /// The host's encoder could not convert a frame.
    pub const FRAME_CONVERSION: i32 = -104;
}

/// The host PC's version, as the four numbers of its `appversion`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct AppVersion(pub [i32; 4]);

impl AppVersion {
    /// Parses like the reference client: each part is read as a C `strtol`
    /// would, and missing parts are zero. Never fails.
    pub fn parse(s: &str) -> Self {
        let mut quad = [0i32; 4];
        let b = s.as_bytes();
        let mut at = 0;
        for q in &mut quad {
            let (value, used) = strtol_prefix(&b[at..]);
            *q = value;
            at += used;
            if at < b.len() {
                at += 1;
            }
        }
        AppVersion(quad)
    }

    /// Whether this version is `a.b.c` or newer.
    pub fn at_least(&self, a: i32, b: i32, c: i32) -> bool {
        let q = &self.0;
        q[0] > a || (q[0] == a && q[1] > b) || (q[0] == a && q[1] == b && q[2] >= c)
    }

    /// The host speaks the protocol's extensions: its fourth part is negative.
    pub fn extended(&self) -> bool {
        self.0[3] < 0
    }
}

/// A C `strtol` on a byte prefix, base 10: returns the value (saturated to
/// i32) and how many bytes it used. Leading whitespace and a sign are taken.
pub(crate) fn strtol_prefix(b: &[u8]) -> (i32, usize) {
    let mut i = 0;
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let digits_start = i;
    let mut v: i64 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        v = (v * 10 + i64::from(b[i] - b'0')).min(i64::from(i32::MAX) + 1);
        i += 1;
    }
    if i == digits_start {
        return (0, 0);
    }
    let v = if neg { -v } else { v };
    (v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32, i)
}

/// A C `strtoul(s, NULL, 0)` cut to 32 bits: decimal, `0x` hex or `0` octal.
pub(crate) fn strtoul_base0(s: &[u8]) -> u32 {
    let mut i = 0;
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    let mut base = 10u64;
    if i + 1 < s.len()
        && s[i] == b'0'
        && (s[i + 1] | 0x20) == b'x'
        && s.get(i + 2).is_some_and(|c| c.is_ascii_hexdigit())
    {
        base = 16;
        i += 2;
    } else if i < s.len() && s[i] == b'0' {
        base = 8;
    }
    let mut v: u64 = 0;
    let mut overflow = false;
    while i < s.len() {
        let d = match s[i] {
            c @ b'0'..=b'9' => u64::from(c - b'0'),
            c @ (b'a'..=b'f' | b'A'..=b'F') => u64::from((c | 0x20) - b'a' + 10),
            _ => break,
        };
        if d >= base {
            break;
        }
        match v.checked_mul(base).and_then(|x| x.checked_add(d)) {
            Some(x) => v = x,
            None => overflow = true,
        }
        i += 1;
    }
    let v = if overflow { u64::MAX } else { v };
    let v = if neg { v.wrapping_neg() } else { v };
    v as u32
}

/// Whether the stream crosses the internet, which caps the packet size and
/// asks the host for less.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Remote {
    Local,
    Remote,
    /// Local when the address is a private one, otherwise remote.
    #[default]
    Auto,
}

/// The audio channel layout to ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum AudioLayout {
    #[default]
    Stereo,
    Surround51,
    Surround71,
}

impl AudioLayout {
    pub fn channels(self) -> u32 {
        match self {
            AudioLayout::Stereo => 2,
            AudioLayout::Surround51 => 6,
            AudioLayout::Surround71 => 8,
        }
    }

    pub fn channel_mask(self) -> u32 {
        match self {
            AudioLayout::Stereo => 0x3,
            AudioLayout::Surround51 => 0x3F,
            AudioLayout::Surround71 => 0x63F,
        }
    }
}

/// Where the library's log lines go. Off unless set.
pub type Logger = Arc<dyn Fn(&str) + Send + Sync>;

/// Everything a stream is started with. The host PC's side (its address,
/// version and session URL) comes from the launch that came before.
#[derive(Clone)]
pub struct StreamConfig {
    /// The host PC's name or address.
    pub address: String,
    /// The host's `appversion`, such as `7.1.431.-1`.
    pub app_version: String,
    /// The RTSP session URL from the launch (`rtsp://…:port` or
    /// `rtspenc://…:port`); the port is taken from it.
    pub rtsp_url: Option<String>,
    /// The host's codec mode support (`scm`); 0 is refused.
    pub codec_modes: u32,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_kbps: u32,
    /// The video packet size to ask for; rounded down to a multiple of 16.
    pub packet_size: u32,
    pub remote: Remote,
    /// A mask of [`video_format`] values this client takes.
    pub video_formats: u32,
    pub audio: AudioLayout,
    /// 0 Rec. 601, 1 Rec. 709, 2 Rec. 2020.
    pub color_space: u32,
    /// 0 limited, 1 full.
    pub color_range: u32,
    /// Encrypt the optional parts (video, audio) where the host can.
    pub encrypt_video: bool,
    pub encrypt_audio: bool,
    /// The remote-input key and IV from the launch.
    pub ri_key: [u8; 16],
    pub ri_iv: [u8; 16],
    pub log: Option<Logger>,
}

impl fmt::Debug for StreamConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key and IV are secrets, and never printed.
        f.debug_struct("StreamConfig")
            .field("address", &self.address)
            .field("app_version", &self.app_version)
            .field("rtsp_url", &self.rtsp_url)
            .field("codec_modes", &self.codec_modes)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("fps", &self.fps)
            .field("bitrate_kbps", &self.bitrate_kbps)
            .field("packet_size", &self.packet_size)
            .field("remote", &self.remote)
            .field("video_formats", &self.video_formats)
            .field("audio", &self.audio)
            .finish_non_exhaustive()
    }
}

impl StreamConfig {
    /// The defaults the program uses: 1280x720 at 60 fps, 10 Mbps, 1024-byte
    /// packets, H.264, stereo, Rec. 709 limited, everything encrypted.
    pub fn new(
        address: impl Into<String>,
        app_version: impl Into<String>,
        ri_key: [u8; 16],
        ri_iv: [u8; 16],
    ) -> Self {
        StreamConfig {
            address: address.into(),
            app_version: app_version.into(),
            rtsp_url: None,
            codec_modes: codec_mode::H264,
            width: 1280,
            height: 720,
            fps: 60,
            bitrate_kbps: 10000,
            packet_size: 1024,
            remote: Remote::Auto,
            video_formats: video_format::H264,
            audio: AudioLayout::Stereo,
            color_space: 1,
            color_range: 0,
            encrypt_video: true,
            encrypt_audio: true,
            ri_key,
            ri_iv,
            log: None,
        }
    }
}

/// The Opus multistream layout the audio packets use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct OpusConfig {
    pub sample_rate: u32,
    pub channels: u32,
    pub streams: u32,
    pub coupled_streams: u32,
    pub samples_per_frame: u32,
    pub mapping: [u8; 8],
}

/// The steps of starting a stream, named as the program reports them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    None,
    PlatformInit,
    NameResolution,
    AudioStreamInit,
    RtspHandshake,
    ControlStreamInit,
    VideoStreamInit,
    InputStreamInit,
    ControlStreamStart,
    VideoStreamStart,
    AudioStreamStart,
    InputStreamStart,
}

impl Stage {
    pub fn name(self) -> &'static str {
        match self {
            Stage::None => "none",
            Stage::PlatformInit => "platform initialization",
            Stage::NameResolution => "name resolution",
            Stage::AudioStreamInit => "audio stream initialization",
            Stage::RtspHandshake => "RTSP handshake",
            Stage::ControlStreamInit => "control stream initialization",
            Stage::VideoStreamInit => "video stream initialization",
            Stage::InputStreamInit => "input stream initialization",
            Stage::ControlStreamStart => "control stream establishment",
            Stage::VideoStreamStart => "video stream establishment",
            Stage::AudioStreamStart => "audio stream establishment",
            Stage::InputStreamStart => "input stream establishment",
        }
    }
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_parse_like_strtol() {
        assert_eq!(AppVersion::parse("7.1.431.-1").0, [7, 1, 431, -1]);
        assert_eq!(AppVersion::parse("7.1.450.0").0, [7, 1, 450, 0]);
        assert_eq!(AppVersion::parse("7.1").0, [7, 1, 0, 0]);
        assert_eq!(AppVersion::parse("").0, [0, 0, 0, 0]);
        assert!(AppVersion::parse("7.1.431.-1").extended());
        assert!(AppVersion::parse("7.1.431.-1").at_least(7, 1, 431));
        assert!(!AppVersion::parse("7.1.430.0").at_least(7, 1, 431));
        assert!(AppVersion::parse("8.0.0.0").at_least(7, 1, 431));
    }

    #[test]
    fn strtoul_bases() {
        assert_eq!(strtoul_base0(b"123"), 123);
        assert_eq!(strtoul_base0(b"0x1F\r\n"), 31);
        assert_eq!(strtoul_base0(b" 017"), 15);
        assert_eq!(strtoul_base0(b"4294967295"), u32::MAX);
        assert_eq!(strtoul_base0(b"abc"), 0);
    }
}
