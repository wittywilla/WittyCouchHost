// SPDX-License-Identifier: GPL-3.0-only
//! The program itself: `--version`, the stdin and stdout framing, the 1 MiB
//! limit, and a whole stream through it against the fake host.

mod common;

use std::process::Stdio;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::timeout;

const BIN: &str = env!("CARGO_BIN_EXE_wittycouch-host");
const MAX: usize = 1 << 20;

struct Program {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
}

fn spawn(log: bool) -> Program {
    let mut cmd = Command::new(BIN);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd.env_remove("WITTYCOUCH_HOST_LOG");
    if log {
        cmd.env("WITTYCOUCH_HOST_LOG", "1");
    }
    let mut child = cmd.spawn().unwrap();
    let stdin = child.stdin.take();
    let stdout = child.stdout.take().unwrap();
    Program {
        child,
        stdin,
        stdout,
    }
}

impl Program {
    async fn send(&mut self, kind: u8, body: &[u8]) {
        let stdin = self.stdin.as_mut().unwrap();
        let mut m = vec![kind];
        m.extend_from_slice(&(body.len() as u32).to_le_bytes());
        m.extend_from_slice(body);
        stdin.write_all(&m).await.unwrap();
        stdin.flush().await.unwrap();
    }

    /// The next message, or `None` at the end of the output.
    async fn read(&mut self) -> Option<(u8, Vec<u8>)> {
        let mut head = [0u8; 5];
        timeout(WAIT, self.stdout.read_exact(&mut head))
            .await
            .expect("a message arrives")
            .ok()?;
        let n = u32::from_le_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let mut body = vec![0u8; n];
        self.stdout.read_exact(&mut body).await.ok()?;
        Some((head[0], body))
    }

    async fn event(&mut self) -> String {
        loop {
            let (kind, body) = self.read().await.expect("output");
            if kind == 1 {
                return String::from_utf8(body).unwrap();
            }
        }
    }

    async fn exit_code(&mut self) -> Option<i32> {
        self.stdin = None;
        timeout(WAIT, self.child.wait())
            .await
            .expect("it exits")
            .unwrap()
            .code()
    }
}

fn start_message(host: &FakeHost) -> Vec<u8> {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    format!(
        "address=127.0.0.1\nappversion={VERSION}\ngfeversion=3.23.0.74\nrtsp=rtsp://127.0.0.1:{}\nscm=1\nwidth=1280\nheight=720\nfps=60\nbitrate=10000\npacketsize=1024\nremote=0\nformats=1\nrikey={}\nriiv={}",
        host.rtsp_port,
        hex(&KEY),
        hex(&IV)
    )
    .into_bytes()
}

#[test]
fn version_line() {
    let out = std::process::Command::new(BIN)
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("wittycouch-host {} protocol 1\n", env!("CARGO_PKG_VERSION"))
    );
}

#[tokio::test]
async fn says_hello_first_and_ends_when_stdin_closes() {
    let mut p = spawn(false);
    assert_eq!(
        p.event().await,
        format!(
            "{{\"type\":\"hello\",\"version\":\"{}\",\"protocol\":1}}",
            env!("CARGO_PKG_VERSION")
        )
    );
    assert_eq!(p.exit_code().await, Some(0));
    assert!(p.read().await.is_none(), "nothing else was written");
}

#[tokio::test]
async fn a_message_over_one_mebibyte_is_refused() {
    let mut p = spawn(false);
    p.event().await;
    // Only the head: the program must not wait for a body it will never take.
    let mut head = vec![66u8];
    head.extend_from_slice(&((MAX + 1) as u32).to_le_bytes());
    p.stdin.as_mut().unwrap().write_all(&head).await.unwrap();
    p.stdin.as_mut().unwrap().flush().await.unwrap();
    let code = timeout(WAIT, p.child.wait())
        .await
        .expect("it ends by itself")
        .unwrap()
        .code();
    assert_eq!(code, Some(0));
}

#[tokio::test]
async fn a_message_of_exactly_one_mebibyte_is_taken() {
    let mut p = spawn(false);
    p.event().await;
    // An unknown type is ignored, but it must be read whole.
    p.send(99, &vec![0u8; MAX]).await;
    p.send(71, &[]).await; // quit
    assert_eq!(p.exit_code().await, Some(0));
}

#[tokio::test]
async fn a_bad_start_fails_with_exit_code_1() {
    let mut p = spawn(false);
    p.event().await;
    p.send(
        64,
        b"address=127.0.0.1\nappversion=7.1.431.-1\nrikey=zz\nriiv=zz",
    )
    .await;
    assert_eq!(
        p.event().await,
        "{\"type\":\"failed\",\"stage\":\"start message\",\"code\":0}"
    );
    assert_eq!(p.exit_code().await, Some(1));
}

#[tokio::test]
async fn a_whole_stream_through_the_program() {
    let mut host = FakeHost::start().await;
    let mut p = spawn(false);
    p.event().await;
    let start = start_message(&host);
    p.send(64, &start).await;
    p.send(64, &start).await; // a second Start is ignored

    assert_eq!(
        p.event().await,
        "{\"type\":\"video\",\"format\":1,\"width\":1280,\"height\":720,\"fps\":60}"
    );
    assert_eq!(
        p.event().await,
        "{\"type\":\"audio\",\"rate\":48000,\"channels\":2,\"streams\":1,\"coupled\":1,\"samples\":240}"
    );
    assert_eq!(p.event().await, "{\"type\":\"started\"}");
    assert_eq!(host.next_control_message().await.0, 0x0302);
    assert_eq!(host.next_control_message().await.0, 0x0307);

    // A frame out: flags, the 90 kHz timestamp, the frame.
    let client = FakeHost::client_of(&host.video).await;
    let frame = h264_idr(3000, 5);
    for d in video_packetizer().packetize(1, &frame, true, 0x0102_0304, 20) {
        host.video.send_to(&d, client).await.unwrap();
    }
    let (kind, body) = p.read().await.unwrap();
    assert_eq!(kind, 2);
    assert_eq!(body[0], 1, "a key frame");
    assert_eq!(&body[1..5], &0x0102_0304u32.to_le_bytes());
    assert_eq!(&body[5..], &frame[..]);

    // Audio out: one Opus packet per message, after the backlog.
    let aclient = FakeHost::client_of(&host.audio).await;
    let (payloads, dgrams) = audio_datagrams(130);
    for d in &dgrams {
        host.audio.send_to(d, aclient).await.unwrap();
    }
    let (kind, body) = p.read().await.unwrap();
    assert_eq!(kind, 3);
    assert!(payloads.contains(&body));

    // Rumble out: controller, low, high, little-endian.
    let mut rumble = vec![0u8; 4];
    for v in [3u16, 0xAAAA, 0x5555] {
        rumble.extend_from_slice(&v.to_le_bytes());
    }
    host.control(0x010b, &rumble);
    loop {
        let (kind, body) = p.read().await.unwrap();
        if kind == 4 {
            assert_eq!(body, [3, 0, 0xAA, 0xAA, 0x55, 0x55]);
            break;
        }
    }

    // Input in, as each message is documented.
    assert_eq!(host.next_control_message().await.0, 0x0206); // haptics
    p.send(66, &[5, 0, 0xfd, 0xff]).await; // mouse move (5, -3)
    p.send(67, &[7, 1]).await; // press the left button
    p.send(68, &[0x41, 0x80, 3, 1]).await; // key down, shift
    p.send(69, &[0x78, 0]).await; // one notch
    p.send(73, b"hi").await;
    p.send(72, &[10, 0, 20, 0, 0x80, 0x07, 0x38, 0x04]).await; // position
    p.send(
        65,
        &[0, 0, 1, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    )
    .await; // controller
    p.send(74, &[0x78, 0]).await; // horizontal scroll
    p.send(70, &[]).await; // key frame
    let want: Vec<Vec<u8>> = vec![
        vec![0, 0, 0, 8, 7, 0, 0, 0, 0, 5, 0xff, 0xfd],
        vec![0, 0, 0, 5, 8, 0, 0, 0, 1],
        vec![0, 0, 0, 10, 3, 0, 0, 0, 0, 0x41, 0x80, 1, 0, 0],
        vec![0, 0, 0, 10, 10, 0, 0, 0, 0, 0x78, 0, 0x78, 0, 0],
        vec![0, 0, 0, 6, 0x17, 0, 0, 0, b'h', b'i'],
        // x, y, 0, reference width - 1, height - 1, all big-endian
        vec![
            0, 0, 0, 14, 5, 0, 0, 0, 0, 10, 0, 20, 0, 0, 0x07, 0x7f, 0x04, 0x37,
        ],
    ];
    for w in &want {
        let (t, got) = host.next_control_message().await;
        assert_eq!(t, 0x0206);
        assert_eq!(&got, w);
    }
    let (t, got) = host.next_control_message().await;
    assert_eq!((t, got.len()), (0x0206, 4 + 4 + 26), "controller");
    let (t, got) = host.next_control_message().await;
    assert_eq!(t, 0x0206);
    assert_eq!(
        got[..8],
        [0, 0, 0, 6, 0x01, 0, 0, 0x55],
        "horizontal scroll"
    );
    assert_eq!(
        host.next_control_message().await,
        (0x0302, vec![0, 0]),
        "key frame"
    );

    // The host ends it: terminated, code 0, and the program exits 0.
    host.control(0x0109, &0x8003_0023u32.to_be_bytes());
    loop {
        let (kind, body) = p.read().await.unwrap();
        if kind == 1 {
            assert_eq!(
                String::from_utf8(body).unwrap(),
                "{\"type\":\"terminated\",\"code\":0}"
            );
            break;
        }
    }
    assert_eq!(p.exit_code().await, Some(0));
}

#[tokio::test]
async fn closing_stdin_stops_the_stream() {
    let mut host = FakeHost::start().await;
    let mut p = spawn(false);
    p.event().await;
    let start = start_message(&host);
    p.send(64, &start).await;
    loop {
        if p.event().await == "{\"type\":\"started\"}" {
            break;
        }
    }
    assert_eq!(host.next_control_message().await.0, 0x0302);
    assert_eq!(p.exit_code().await, Some(0));
    loop {
        if host.next_control().await == Control::Disconnected {
            break;
        }
    }
}

#[tokio::test]
async fn logs_only_when_asked() {
    for log in [false, true] {
        let host = FakeHost::start().await;
        let mut p = spawn(log);
        p.event().await;
        let start = start_message(&host);
        p.send(64, &start).await;
        loop {
            if p.event().await == "{\"type\":\"started\"}" {
                break;
            }
        }
        p.send(71, &[]).await;
        assert_eq!(p.exit_code().await, Some(0));
        let mut err = String::new();
        p.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .await
            .unwrap();
        assert_eq!(!err.is_empty(), log, "stderr was {err:?}");
    }
}
