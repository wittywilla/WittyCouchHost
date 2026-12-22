// SPDX-License-Identifier: GPL-3.0-only
//! The client side of the game-stream protocol.
//!
//! Start a stream with [`Stream::start`], read what the host PC sends from
//! the returned receiver, and send input with [`Stream::send`]. Nothing runs
//! until a stream is started, and everything ends with [`Stream::stop`].
//!
//! ```no_run
//! # async fn demo() {
//! use wittycouch_host::{Event, Input, Stream, StreamConfig};
//! let cfg = StreamConfig::new("192.168.1.20", "7.1.431.-1", [0; 16], [0; 16]);
//! let (stream, mut events) = Stream::start(cfg);
//! while let Some(event) = events.recv().await {
//!     if let Event::Started = event {
//!         let _ = stream.send(Input::RequestKeyFrame);
//!     }
//! }
//! # }
//! ```

mod audio;
pub mod config;
mod control;
mod crypto;
pub mod enet;
pub mod fec;
pub mod input;
pub mod protocol;
mod rtsp;
pub mod stream;
mod video;

pub use bytes::Bytes;
pub use config::{
    AppVersion, AudioLayout, OpusConfig, Remote, Stage, StreamConfig, termination, video_format,
};
pub use input::{ControllerState, Input};
pub use stream::{Event, SendError, Stream};

/// Pieces of the host's side, for tests and the fake host. Not a stable API.
#[doc(hidden)]
pub mod testing {
    pub use crate::audio::packetize as audio_packetize;
    pub use crate::control::Codec;
    pub use crate::crypto::cbc_encrypt;
    pub use crate::video::Packetizer;
}
