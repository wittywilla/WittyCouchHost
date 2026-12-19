// SPDX-License-Identifier: GPL-3.0-only
//! The input packets, byte for byte as the reference client lays them out.
//!
//! The expected bytes are written out by hand from the packet structures and
//! the encoding rules in the reference's `Input.h` and `InputStream.c`
//! (sizes and the mouse and scroll fields big-endian, magic numbers and the
//! controller fields little-endian). They were not produced by running the C.

use wittycouch_host::AppVersion;
use wittycouch_host::input::*;

fn encode(version: &str, input: Input) -> Vec<Vec<u8>> {
    let mut enc = InputEncoder::new(&AppVersion::parse(version));
    let mut out = Vec::new();
    enc.encode(&input, &mut out);
    out.into_iter().map(|p| p.bytes).collect()
}

const EXT: &str = "7.1.431.-1";
const PLAIN: &str = "7.1.431.0";

#[test]
fn controller_packet() {
    let s = ControllerState {
        controller: 1,
        active_mask: 3,
        buttons: 0x0001_1000,
        left_trigger: 255,
        right_trigger: 7,
        left_x: -1,
        left_y: 2,
        right_x: 0x0102,
        right_y: -2,
    };
    // size 30 | magic 0x0C | headerB | number | mask | midB | buttons | triggers | four sticks | tailA | buttons2 | tailB
    let want_ext: Vec<u8> = vec![
        0, 0, 0, 30, 0x0C, 0, 0, 0, 0x1A, 0, 1, 0, 3, 0, 0x14, 0, 0x00, 0x10, 255, 7, 0xFF, 0xFF,
        2, 0, 2, 1, 0xFE, 0xFF, 0x9C, 0, 1, 0, 0x55, 0,
    ];
    assert_eq!(encode(EXT, Input::Controller(s)), vec![want_ext]);
    // Hosts without the extensions take no second button word.
    let want_plain: Vec<u8> = vec![
        0, 0, 0, 30, 0x0C, 0, 0, 0, 0x1A, 0, 1, 0, 3, 0, 0x14, 0, 0x00, 0x10, 255, 7, 0xFF, 0xFF,
        2, 0, 2, 1, 0xFE, 0xFF, 0x9C, 0, 0, 0, 0x55, 0,
    ];
    assert_eq!(encode(PLAIN, Input::Controller(s)), vec![want_plain]);
}

#[test]
fn controller_numbers_wrap_where_the_host_has_four() {
    let s = ControllerState {
        controller: 5,
        active_mask: 0x1F,
        ..Default::default()
    };
    let p = &encode(PLAIN, Input::Controller(s))[0];
    assert_eq!(
        (p[10], p[12]),
        (1, 0x0F),
        "controller 5 is 1, the mask keeps four bits"
    );
    let p = &encode(EXT, Input::Controller(s))[0];
    assert_eq!((p[10], p[12]), (5, 0x1F));
}

#[test]
fn mouse_packets() {
    assert_eq!(
        encode(EXT, Input::MouseMove { dx: -2, dy: 300 }),
        vec![vec![0, 0, 0, 8, 7, 0, 0, 0, 0xFF, 0xFE, 0x01, 0x2C]]
    );
    assert_eq!(
        encode(
            EXT,
            Input::MousePosition {
                x: 100,
                y: 200,
                width: 1920,
                height: 1080
            }
        ),
        vec![vec![
            0, 0, 0, 14, 5, 0, 0, 0, 0, 100, 0, 200, 0, 0, 0x07, 0x7F, 0x04, 0x37
        ]]
    );
    assert_eq!(
        encode(
            EXT,
            Input::MouseButton {
                action: BUTTON_PRESS,
                button: 3
            }
        ),
        vec![vec![0, 0, 0, 5, 8, 0, 0, 0, 3]]
    );
    assert_eq!(
        encode(
            EXT,
            Input::MouseButton {
                action: BUTTON_RELEASE,
                button: 3
            }
        ),
        vec![vec![0, 0, 0, 5, 9, 0, 0, 0, 3]]
    );
}

#[test]
fn rel_mouse_motion_beyond_16_bits_is_split() {
    let enc = InputEncoder::new(&AppVersion::parse(EXT));
    let mut out = Vec::new();
    enc.mouse_move(40000, -40000, &mut out);
    let v: Vec<_> = out.iter().map(|p| p.bytes.clone()).collect();
    assert_eq!(v[0][8..], [0x7F, 0xFF, 0x80, 0x00]);
    // What is left over: 40000 - 32767 and -40000 + 32768.
    assert_eq!(v[1][8..], [0x1C, 0x41, 0xE3, 0xC0]);
}

#[test]
fn key_packets() {
    // flags, key code (little-endian), modifiers, two zero bytes
    assert_eq!(
        encode(
            EXT,
            Input::Key {
                code: 0x8041,
                action: KEY_DOWN,
                modifiers: MODIFIER_SHIFT
            }
        ),
        vec![vec![0, 0, 0, 10, 3, 0, 0, 0, 0, 0x41, 0x80, 1, 0, 0]]
    );
    assert_eq!(
        encode(
            EXT,
            Input::Key {
                code: 0x8041,
                action: KEY_UP,
                modifiers: 0
            }
        ),
        vec![vec![0, 0, 0, 10, 4, 0, 0, 0, 0, 0x41, 0x80, 0, 0, 0]]
    );
    // Without the extensions the left shift key sets its own flag, and a right-hand one clears it.
    assert_eq!(
        encode(
            PLAIN,
            Input::Key {
                code: 0x80A0,
                action: KEY_DOWN,
                modifiers: 0
            }
        )[0][11],
        MODIFIER_SHIFT
    );
    assert_eq!(
        encode(
            PLAIN,
            Input::Key {
                code: 0x80A1,
                action: KEY_DOWN,
                modifiers: MODIFIER_SHIFT
            }
        )[0][11],
        0
    );
    assert_eq!(
        encode(
            PLAIN,
            Input::Key {
                code: 0x805B,
                action: KEY_DOWN,
                modifiers: MODIFIER_META
            }
        )[0][11],
        0
    );
    assert_eq!(
        encode(
            EXT,
            Input::Key {
                code: 0x80A1,
                action: KEY_DOWN,
                modifiers: MODIFIER_SHIFT
            }
        )[0][11],
        MODIFIER_SHIFT,
        "extended hosts take it as sent"
    );
}

#[test]
fn scroll_packets() {
    assert_eq!(
        encode(EXT, Input::Scroll(-240)),
        vec![vec![0, 0, 0, 10, 10, 0, 0, 0, 0xFF, 0x10, 0xFF, 0x10, 0, 0]]
    );
    assert_eq!(
        encode(EXT, Input::HScroll(120)),
        vec![vec![0, 0, 0, 6, 1, 0, 0, 0x55, 0, 0x78]]
    );
    assert!(
        encode(PLAIN, Input::HScroll(120)).is_empty(),
        "only extended hosts take horizontal scroll"
    );
    // A host from 7.1.409 without the extensions takes whole notches only.
    let mut enc = InputEncoder::new(&AppVersion::parse(PLAIN));
    let mut out = Vec::new();
    enc.encode(&Input::Scroll(60), &mut out);
    assert!(out.is_empty());
    enc.encode(&Input::Scroll(60), &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].bytes[8..10], [0, 120]);
}

#[test]
fn text_packets() {
    assert_eq!(
        encode(EXT, Input::Text("héllo".as_bytes().to_vec())),
        vec![[&[0u8, 0, 0, 10, 0x17, 0, 0, 0][..], "héllo".as_bytes()].concat()]
    );
    // Extended hosts take 32 bytes at a time, cut between characters.
    let long = "é".repeat(20); // 40 bytes
    let v = encode(EXT, Input::Text(long.as_bytes().to_vec()));
    assert_eq!(
        v.iter().map(|p| p.len() - 8).collect::<Vec<_>>(),
        vec![32, 8]
    );
    // Other hosts take one character per packet.
    let v = encode(PLAIN, Input::Text("aé".as_bytes().to_vec()));
    assert_eq!(
        v.iter().map(|p| p.len() - 8).collect::<Vec<_>>(),
        vec![1, 2]
    );
}

#[test]
fn haptics_request() {
    assert_eq!(
        InputEncoder::enable_haptics().bytes,
        vec![0, 0, 0, 6, 0x0D, 0, 0, 0, 1, 0]
    );
}
