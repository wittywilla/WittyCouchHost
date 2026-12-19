// SPDX-License-Identifier: GPL-3.0-only
//! Input events and the packets they become. Every packet starts with its
//! size (big-endian, not counting itself) and a little-endian magic number;
//! the rest is laid out as the host expects, with its mixed byte orders.
//!
//! Translated from the reference client's InputStream.c and Input.h (GPL-3.0).

use crate::control::{CHANNEL_GAMEPAD_BASE, CHANNEL_GENERIC, CHANNEL_KEYBOARD, CHANNEL_MOUSE};
use crate::crypto::Gcm;
use crate::enet::Delivery;

/// One input event for the host PC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Input {
    /// Relative mouse motion.
    MouseMove { dx: i16, dy: i16 },
    /// An absolute pointer position, measured against a reference size.
    MousePosition {
        x: i16,
        y: i16,
        width: i16,
        height: i16,
    },
    /// A mouse button; `action` is [`BUTTON_PRESS`] or [`BUTTON_RELEASE`],
    /// `button` 1 left, 2 middle, 3 right, 4 and 5 the side buttons.
    MouseButton { action: u8, button: u8 },
    /// A key, by Windows virtual key code; `action` is [`KEY_DOWN`] or
    /// [`KEY_UP`]; `modifiers` is a mask of the `MODIFIER_*` values.
    Key {
        code: u16,
        action: u8,
        modifiers: u8,
    },
    /// Vertical scroll, 120 per notch.
    Scroll(i16),
    /// Horizontal scroll, 120 per notch; only extended hosts take it.
    HScroll(i16),
    /// The whole state of one controller.
    Controller(ControllerState),
    /// Text as UTF-8, at most 256 bytes.
    Text(Vec<u8>),
    /// Asks the host for a key frame.
    RequestKeyFrame,
}

/// The state of one controller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ControllerState {
    pub controller: i16,
    /// Bit n set: controller n is plugged in.
    pub active_mask: i16,
    pub buttons: i32,
    pub left_trigger: u8,
    pub right_trigger: u8,
    pub left_x: i16,
    pub left_y: i16,
    pub right_x: i16,
    pub right_y: i16,
}

pub const KEY_DOWN: u8 = 0x03;
pub const KEY_UP: u8 = 0x04;
pub const BUTTON_PRESS: u8 = 0x07;
pub const BUTTON_RELEASE: u8 = 0x08;
pub const MODIFIER_SHIFT: u8 = 0x01;
pub const MODIFIER_CTRL: u8 = 0x02;
pub const MODIFIER_ALT: u8 = 0x04;
pub const MODIFIER_META: u8 = 0x08;
pub const MODIFIER_EXTENDED: u8 = 0x10;
pub const SPECIAL_FLAG: i32 = 0x0400;
pub const MISC_FLAG: i32 = 0x20_0000;

const MOUSE_MOVE_REL_MAGIC: u32 = 0x07;
const MOUSE_MOVE_ABS_MAGIC: u32 = 0x05;
const MULTI_CONTROLLER_MAGIC: u32 = 0x0C;
const SCROLL_MAGIC: u32 = 0x0A;
const HSCROLL_MAGIC: u32 = 0x5500_0001;
const UTF8_TEXT_MAGIC: u32 = 0x17;
const ENABLE_HAPTICS_MAGIC: u32 = 0x0D;
pub(crate) const UTF8_TEXT_MAX: usize = 32;
const WHEEL_DELTA: i32 = 120;
pub(crate) const MAX_GAMEPADS: i16 = 16;

/// One input packet and how it is sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputPacket {
    pub channel: u8,
    pub delivery: Delivery,
    pub bytes: Vec<u8>,
}

fn packet(channel: u8, magic: u32, body: &[u8]) -> InputPacket {
    let mut bytes = Vec::with_capacity(8 + body.len());
    bytes.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
    bytes.extend_from_slice(&magic.to_le_bytes());
    bytes.extend_from_slice(body);
    InputPacket {
        channel,
        delivery: Delivery::Reliable,
        bytes,
    }
}

/// The length of the UTF-8 code point starting with `b`, or 0 if `b` can't
/// start one.
fn utf8_len(b: u8) -> usize {
    if b & 0x80 == 0 {
        1
    } else if b & 0xE0 == 0xC0 {
        2
    } else if b & 0xF0 == 0xE0 {
        3
    } else if b & 0xF8 == 0xF0 {
        4
    } else {
        0
    }
}

/// Turns events into packets for one host.
#[derive(Debug)]
pub struct InputEncoder {
    /// The host speaks the protocol's extensions.
    extended: bool,
    /// Scrolls are sent in whole notches (hosts from 7.1.409 without the
    /// extensions take nothing else).
    batched_scroll: bool,
    scroll_delta: i32,
}

impl InputEncoder {
    pub fn new(version: &crate::config::AppVersion) -> Self {
        InputEncoder {
            extended: version.extended(),
            batched_scroll: !version.extended() && version.at_least(7, 1, 409),
            scroll_delta: 0,
        }
    }

    /// The packet that asks the host for rumble; sent when input starts.
    pub fn enable_haptics() -> InputPacket {
        packet(CHANNEL_GENERIC, ENABLE_HAPTICS_MAGIC, &1u16.to_le_bytes())
    }

    /// Relative mouse motion, of any size: split at the 16-bit limits.
    pub fn mouse_move(&self, mut dx: i32, mut dy: i32, out: &mut Vec<InputPacket>) {
        while dx != 0 || dy != 0 {
            let x = dx.clamp(i32::from(i16::MIN), i32::from(i16::MAX));
            let y = dy.clamp(i32::from(i16::MIN), i32::from(i16::MAX));
            dx -= x;
            dy -= y;
            let mut body = [0u8; 4];
            body[..2].copy_from_slice(&(x as i16).to_be_bytes());
            body[2..].copy_from_slice(&(y as i16).to_be_bytes());
            out.push(packet(CHANNEL_MOUSE, MOUSE_MOVE_REL_MAGIC, &body));
        }
    }

    /// Encodes one event; `MouseMove` here is a single event (see
    /// [`InputEncoder::mouse_move`] for summed motion). `RequestKeyFrame`
    /// makes no packet.
    pub fn encode(&mut self, input: &Input, out: &mut Vec<InputPacket>) {
        match *input {
            Input::MouseMove { dx, dy } => self.mouse_move(i32::from(dx), i32::from(dy), out),
            Input::MousePosition {
                x,
                y,
                width,
                height,
            } => {
                let mut body = [0u8; 10];
                body[0..2].copy_from_slice(&x.to_be_bytes());
                body[2..4].copy_from_slice(&y.to_be_bytes());
                body[6..8].copy_from_slice(&width.wrapping_sub(1).to_be_bytes());
                body[8..10].copy_from_slice(&height.wrapping_sub(1).to_be_bytes());
                out.push(packet(CHANNEL_MOUSE, MOUSE_MOVE_ABS_MAGIC, &body));
            }
            Input::MouseButton { action, button } => {
                out.push(packet(
                    CHANNEL_MOUSE,
                    u32::from(action.wrapping_add(1)),
                    &[button],
                ));
            }
            Input::Key {
                code,
                action,
                modifiers,
            } => {
                let mut modifiers = modifiers;
                if !self.extended {
                    // Fixes the host needs: the modifier flag of a key's own
                    // left-hand modifier is set, of its right-hand one cleared,
                    // and a meta key must not carry the meta flag.
                    match code & 0xFF {
                        0x5B | 0x5C => modifiers &= !MODIFIER_META,
                        0xA0 => modifiers |= MODIFIER_SHIFT,
                        0xA1 => modifiers &= !MODIFIER_SHIFT,
                        0xA2 => modifiers |= MODIFIER_CTRL,
                        0xA3 => modifiers &= !MODIFIER_CTRL,
                        0xA4 => modifiers |= MODIFIER_ALT,
                        0xA5 => modifiers &= !MODIFIER_ALT,
                        _ => {}
                    }
                    modifiers &= !MODIFIER_EXTENDED;
                }
                let mut body = [0u8; 6];
                // body[0] is the extended host's key flags, always 0 here.
                body[1..3].copy_from_slice(&code.to_le_bytes());
                body[3] = modifiers;
                out.push(packet(CHANNEL_KEYBOARD, u32::from(action), &body));
            }
            Input::Scroll(amount) => {
                if amount == 0 {
                    return;
                }
                let amount = i32::from(amount);
                if self.batched_scroll {
                    if (self.scroll_delta < 0 && amount > 0)
                        || (self.scroll_delta > 0 && amount < 0)
                    {
                        self.scroll_delta = 0;
                    }
                    self.scroll_delta += amount;
                    while self.scroll_delta.abs() >= WHEEL_DELTA {
                        let step = if self.scroll_delta > 0 {
                            WHEEL_DELTA
                        } else {
                            -WHEEL_DELTA
                        };
                        out.push(scroll_packet(step as i16));
                        self.scroll_delta -= step;
                    }
                } else {
                    out.push(scroll_packet(amount as i16));
                }
            }
            Input::HScroll(amount) => {
                if amount == 0 || !self.extended {
                    return;
                }
                out.push(packet(CHANNEL_MOUSE, HSCROLL_MAGIC, &amount.to_be_bytes()));
            }
            Input::Controller(s) => out.push(self.controller(&s)),
            Input::Text(ref text) => self.text(text, out),
            Input::RequestKeyFrame => {}
        }
    }

    /// The controller packet, after the host's limits are applied.
    pub fn controller(&self, s: &ControllerState) -> InputPacket {
        let mut buttons = s.buttons;
        if buttons < 0 {
            // Callers that sign-extended a 16-bit mask set every new button.
            buttons &= 0xFFFF;
        }
        let mut number = s.controller;
        let mut mask = s.active_mask;
        if !self.extended {
            number %= 4;
            mask &= 0xF;
            if buttons & MISC_FLAG != 0 {
                buttons |= SPECIAL_FLAG;
            }
        } else {
            number %= MAX_GAMEPADS;
        }
        let mut b = [0u8; 30];
        b[0..2].copy_from_slice(&0x001Au16.to_le_bytes());
        b[2..4].copy_from_slice(&number.to_le_bytes());
        b[4..6].copy_from_slice(&mask.to_le_bytes());
        b[6..8].copy_from_slice(&0x0014u16.to_le_bytes());
        b[8..10].copy_from_slice(&(buttons as i16).to_le_bytes());
        b[10] = s.left_trigger;
        b[11] = s.right_trigger;
        b[12..14].copy_from_slice(&s.left_x.to_le_bytes());
        b[14..16].copy_from_slice(&s.left_y.to_le_bytes());
        b[16..18].copy_from_slice(&s.right_x.to_le_bytes());
        b[18..20].copy_from_slice(&s.right_y.to_le_bytes());
        b[20..22].copy_from_slice(&0x009Cu16.to_le_bytes());
        let high = if self.extended {
            (buttons >> 16) as i16
        } else {
            0
        };
        b[22..24].copy_from_slice(&high.to_le_bytes());
        b[24..26].copy_from_slice(&0x0055u16.to_le_bytes());
        // `number` is non-negative after the modulo only for non-negative
        // input; the channel uses its low bits as the reference does.
        let channel = CHANNEL_GAMEPAD_BASE.wrapping_add(number as u8);
        packet(channel, MULTI_CONTROLLER_MAGIC, &b[..26])
    }

    /// Text, split so no code point straddles two packets: an extended host
    /// takes up to 32 bytes of whole code points at a time, others one code
    /// point each.
    fn text(&self, text: &[u8], out: &mut Vec<InputPacket>) {
        let mut i = 0;
        while i < text.len() {
            let remaining = text.len() - i;
            let mut chunk = 0;
            if self.extended {
                while chunk < remaining {
                    let n = utf8_len(text[i + chunk]);
                    if n == 0 || chunk + n > UTF8_TEXT_MAX {
                        break;
                    }
                    chunk += n;
                }
                if chunk == 0 {
                    break;
                }
            } else {
                chunk = utf8_len(text[i]);
                if chunk == 0 {
                    break;
                }
            }
            let chunk = chunk.min(remaining);
            out.push(packet(
                CHANNEL_KEYBOARD,
                UTF8_TEXT_MAGIC,
                &text[i..i + chunk],
            ));
            i += chunk;
        }
    }

    /// Whether text must wait until earlier input has reached the host.
    pub fn text_needs_settling(&self) -> bool {
        !self.extended
    }
}

fn scroll_packet(amount: i16) -> InputPacket {
    let mut body = [0u8; 6];
    body[0..2].copy_from_slice(&amount.to_be_bytes());
    body[2..4].copy_from_slice(&amount.to_be_bytes());
    packet(CHANNEL_MOUSE, SCROLL_MAGIC, &body)
}

/// The separate input encryption of hosts before 7.1.431: AES-GCM with a
/// 16-byte IV that starts as the launch's and then follows the end of each
/// message it sealed.
pub(crate) struct LegacyInputCipher {
    gcm: Gcm,
    iv: [u8; 16],
}

impl LegacyInputCipher {
    pub(crate) fn new(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        LegacyInputCipher {
            gcm: Gcm::new(key),
            iv: *iv,
        }
    }

    /// Seals one packet: big-endian length, tag, ciphertext.
    pub(crate) fn seal(&mut self, plain: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(20 + plain.len());
        out.extend_from_slice(&((16 + plain.len()) as u32).to_be_bytes());
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(plain);
        let tag = self.gcm.seal(&self.iv, &mut out[20..]).expect("16-byte IV");
        out[4..20].copy_from_slice(&tag);
        if out.len() - 4 >= 32 {
            self.iv.copy_from_slice(&out[out.len() - 16..]);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppVersion;

    #[test]
    fn rel_mouse_splits_at_the_limits() {
        let e = InputEncoder::new(&AppVersion::parse("7.1.431.-1"));
        let mut out = Vec::new();
        e.mouse_move(40000, -5, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(
            out[0].bytes,
            [0, 0, 0, 8, 7, 0, 0, 0, 0x7f, 0xff, 0xff, 0xfb]
        );
        assert_eq!(out[1].bytes, [0, 0, 0, 8, 7, 0, 0, 0, 0x1c, 0x41, 0, 0]);
    }

    #[test]
    fn batched_scroll_sends_whole_notches() {
        let mut e = InputEncoder::new(&AppVersion::parse("7.1.431.0"));
        let mut out = Vec::new();
        e.encode(&Input::Scroll(60), &mut out);
        assert!(out.is_empty());
        e.encode(&Input::Scroll(300), &mut out);
        assert_eq!(out.len(), 3);
        e.encode(&Input::Scroll(-10), &mut out);
        assert_eq!(out.len(), 3);
    }
}
