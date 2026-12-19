// SPDX-License-Identifier: GPL-3.0-only
//! The library against a fake host on 127.0.0.1: start, frames, input,
//! rumble, ending, and the ways it fails.

mod common;

use std::time::Duration;

use common::*;
use tokio::time::timeout;
use wittycouch_host::input::{BUTTON_PRESS, ControllerState, KEY_DOWN, MODIFIER_SHIFT};
use wittycouch_host::{Event, Input, Stage, Stream, termination};

async fn next(rx: &mut tokio::sync::mpsc::Receiver<Event>) -> Event {
    timeout(WAIT, rx.recv())
        .await
        .expect("an event arrives")
        .expect("the stream is alive")
}

/// Runs until `want` matches an event, returning it.
async fn until(
    rx: &mut tokio::sync::mpsc::Receiver<Event>,
    mut want: impl FnMut(&Event) -> bool,
) -> Event {
    loop {
        let e = next(rx).await;
        if want(&e) {
            return e;
        }
    }
}

/// Gives the client a stream to work with: pings seen, frames sent.
async fn video_peer(host: &FakeHost) -> std::net::SocketAddr {
    FakeHost::client_of(&host.video).await
}

#[tokio::test]
async fn start_frames_input_and_terminate() {
    let mut host = FakeHost::start().await;
    let (stream, mut events) = Stream::start(host.config());

    // The order the program promises: setup first, then started.
    assert_eq!(
        next(&mut events).await,
        Event::VideoSetup {
            format: 1,
            width: 1280,
            height: 720,
            fps: 60
        }
    );
    let Event::AudioSetup(opus) = next(&mut events).await else {
        panic!("audio setup")
    };
    assert_eq!(
        (
            opus.sample_rate,
            opus.channels,
            opus.streams,
            opus.coupled_streams,
            opus.samples_per_frame
        ),
        (48000, 2, 1, 1, 240)
    );
    assert_eq!(next(&mut events).await, Event::Started);

    // The SDP the client announced asks for what the config says.
    let sdp = host.announce.lock().unwrap().clone().expect("announced");
    assert!(sdp.contains("a=x-nv-video[0].clientViewportWd:1280 \r\n"));
    assert!(sdp.contains("a=x-nv-video[0].maxFPS:60 \r\n"));
    assert!(
        sdp.contains("a=x-nv-video[0].packetSize:992 \r\n"),
        "1024 less the encryption header"
    );
    assert!(sdp.contains("a=x-ss-general.encryptionEnabled:7 \r\n"));

    // The control stream opens with start A and B.
    assert_eq!(host.next_control_message().await, (0x0302, vec![0, 0]));
    assert_eq!(host.next_control_message().await, (0x0307, vec![0]));

    // Video: a key frame, then two frames with a packet lost from each; the
    // parity gets them back, bit for bit.
    let client = video_peer(&host).await;
    let mut tx = video_packetizer();
    let frames = [
        (1u32, h264_idr(4000, 1), true),
        (2, h264_p(3000, 7), false),
        (3, h264_p(2500, 9), false),
    ];
    for (i, (n, data, key)) in frames.iter().enumerate() {
        let pts = 3000 * n;
        let mut dgrams = tx.packetize(*n, data, *key, pts, 30);
        if i > 0 {
            dgrams.remove(1);
        }
        for d in dgrams {
            host.video.send_to(&d, client).await.unwrap();
        }
    }
    for (n, data, key) in &frames {
        let Event::Video {
            data: got,
            key: k,
            pts90k,
        } = until(&mut events, |e| matches!(e, Event::Video { .. })).await
        else {
            unreachable!()
        };
        assert_eq!(&got[..], &data[..], "frame {n}");
        assert_eq!(k, *key);
        assert_eq!(pts90k, 3000 * n);
    }

    // Audio: the first half second is dropped as backlog; after it the
    // packets arrive in order and whole. One data packet of each block is
    // lost on the way and comes back from parity.
    let aclient = FakeHost::client_of(&host.audio).await;
    let (payloads, dgrams) = audio_datagrams(160);
    for (i, d) in dgrams.iter().enumerate() {
        if i % 6 == 1 && i > 6 {
            continue; // the second packet of a block
        }
        host.audio.send_to(d, aclient).await.unwrap();
    }
    let mut got = Vec::new();
    while got.len() < 20 {
        if let Event::Audio(p) = next(&mut events).await {
            got.push(p);
        }
    }
    let first = payloads
        .iter()
        .position(|p| p[..] == got[0][..])
        .expect("a packet that was sent");
    assert!(first >= 100, "the backlog was dropped");
    for (k, p) in got.iter().enumerate() {
        assert_eq!(
            &p[..],
            &payloads[first + k][..],
            "audio packet {k} in order"
        );
    }

    // Rumble from the host.
    let mut rumble = vec![0u8; 4];
    rumble.extend_from_slice(&2u16.to_le_bytes());
    rumble.extend_from_slice(&0x1111u16.to_le_bytes());
    rumble.extend_from_slice(&0x2222u16.to_le_bytes());
    host.control(0x010b, &rumble);
    assert_eq!(
        until(&mut events, |e| matches!(e, Event::Rumble { .. })).await,
        Event::Rumble {
            controller: 2,
            low: 0x1111,
            high: 0x2222
        }
    );

    // Input, as the host receives it: the haptics request first, then each
    // packet exactly as the reference client lays it out.
    let (t, p) = host.next_control_message().await;
    assert_eq!((t, p), (0x0206, vec![0, 0, 0, 6, 0x0D, 0, 0, 0, 1, 0]));
    stream.send(Input::MouseMove { dx: 5, dy: -3 }).unwrap();
    stream
        .send(Input::MouseButton {
            action: BUTTON_PRESS,
            button: 1,
        })
        .unwrap();
    stream
        .send(Input::Key {
            code: 0x8041,
            action: KEY_DOWN,
            modifiers: MODIFIER_SHIFT,
        })
        .unwrap();
    stream.send(Input::Scroll(120)).unwrap();
    stream.send(Input::Text("hi".as_bytes().to_vec())).unwrap();
    stream
        .send(Input::Controller(ControllerState {
            controller: 1,
            active_mask: 3,
            buttons: 0x1000,
            left_trigger: 255,
            ..Default::default()
        }))
        .unwrap();
    let expect: Vec<Vec<u8>> = vec![
        vec![0, 0, 0, 8, 7, 0, 0, 0, 0, 5, 0xff, 0xfd],
        vec![0, 0, 0, 5, 8, 0, 0, 0, 1],
        vec![0, 0, 0, 10, 3, 0, 0, 0, 0, 0x41, 0x80, 1, 0, 0],
        vec![0, 0, 0, 10, 10, 0, 0, 0, 0, 0x78, 0, 0x78, 0, 0],
        vec![0, 0, 0, 6, 0x17, 0, 0, 0, b'h', b'i'],
    ];
    for want in &expect {
        let (t, p) = host.next_control_message().await;
        assert_eq!(t, 0x0206);
        assert_eq!(&p, want);
    }
    let (t, p) = host.next_control_message().await;
    assert_eq!(t, 0x0206);
    assert_eq!(
        p.len(),
        4 + 4 + 26,
        "a controller packet: head, magic, 26 bytes"
    );

    // A key frame request goes out as its own message.
    stream.send(Input::RequestKeyFrame).unwrap();
    assert_eq!(host.next_control_message().await, (0x0302, vec![0, 0]));

    // The host ends the stream: 0x80030023 is the normal end.
    host.control(0x0109, &0x8003_0023u32.to_be_bytes());
    assert_eq!(
        until(&mut events, |e| matches!(e, Event::Terminated { .. })).await,
        Event::Terminated {
            reason: termination::GRACEFUL
        }
    );
    assert!(
        timeout(WAIT, events.recv()).await.unwrap().is_none(),
        "nothing follows"
    );
    stream.stop().await;
}

#[tokio::test]
async fn stop_says_goodbye_and_reports_nothing() {
    let mut host = FakeHost::start().await;
    let (stream, mut events) = Stream::start(host.config());
    until(&mut events, |e| *e == Event::Started).await;
    assert_eq!(host.next_control_message().await.0, 0x0302);
    stream
        .send(Input::Key {
            code: 0x8041,
            action: KEY_DOWN,
            modifiers: 0,
        })
        .unwrap();
    stream.stop().await;
    // What was queued reached the host before the disconnect.
    let mut saw_key = false;
    loop {
        match host.next_control().await {
            Control::Message(0x0206, p) if p.len() == 14 => saw_key = true,
            Control::Message(..) => {}
            Control::Disconnected => break,
        }
    }
    assert!(saw_key);
    while let Some(e) = timeout(WAIT, events.recv()).await.unwrap() {
        assert!(
            !matches!(e, Event::Terminated { .. } | Event::Failed { .. }),
            "{e:?}"
        );
    }
}

#[tokio::test]
async fn a_refused_options_request_fails_the_handshake() {
    let host = FakeHost::start_with(Behaviour {
        options_status: Some(404),
    })
    .await;
    let (_stream, mut events) = Stream::start(host.config());
    assert_eq!(
        next(&mut events).await,
        Event::Failed {
            stage: Stage::RtspHandshake,
            code: 404
        }
    );
    assert!(timeout(WAIT, events.recv()).await.unwrap().is_none());
}

#[tokio::test]
async fn an_unknown_name_fails_name_resolution() {
    let mut cfg = StreamConfig::new("no-such-host.invalid", VERSION, KEY, IV);
    cfg.rtsp_url = None;
    let (_stream, mut events) = Stream::start(cfg);
    let Event::Failed { stage, .. } = next(&mut events).await else {
        panic!("failed")
    };
    assert_eq!(stage, Stage::NameResolution);
}

use wittycouch_host::StreamConfig;

#[tokio::test]
async fn silence_from_the_host_ends_the_stream() {
    let host = FakeHost::start().await;
    let (_stream, mut events) = Stream::start(host.config());
    until(&mut events, |e| *e == Event::Started).await;
    // No video ever arrives: after ten seconds the stream ends.
    let t = until(&mut events, |e| matches!(e, Event::Terminated { .. })).await;
    assert_eq!(
        t,
        Event::Terminated {
            reason: termination::NO_VIDEO_TRAFFIC
        }
    );
    let _ = Duration::from_secs(0);
}
