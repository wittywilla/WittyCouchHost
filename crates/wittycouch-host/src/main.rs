// SPDX-License-Identifier: GPL-3.0-only
//! `wittycouch-host`: one stream, carried over stdin and stdout in the
//! protocol of PROTOCOL.md. A Start message, then frames out and input in,
//! until stdin closes.

mod hardening;

use std::process::ExitCode;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};
use tokio::sync::mpsc;
use wittycouch_host::protocol::*;
use wittycouch_host::{Event, Stream};

const VERSION: &str = env!("CARGO_PKG_VERSION");

struct Message {
    kind: u8,
    body: Vec<u8>,
}

/// Reads whole messages until stdin closes or one is too big.
async fn read_messages(tx: mpsc::Sender<Message>) {
    let mut stdin = tokio::io::stdin();
    loop {
        let mut head = [0u8; 5];
        if stdin.read_exact(&mut head).await.is_err() {
            return;
        }
        let n = u32::from_le_bytes([head[1], head[2], head[3], head[4]]) as usize;
        if n > MAX_MESSAGE {
            return;
        }
        let mut body = vec![0u8; n];
        if n > 0 && stdin.read_exact(&mut body).await.is_err() {
            return;
        }
        if tx
            .send(Message {
                kind: head[0],
                body,
            })
            .await
            .is_err()
        {
            return;
        }
    }
}

type Out = BufWriter<tokio::io::Stdout>;

async fn write_msg(out: &mut Out, kind: u8, parts: &[&[u8]]) -> std::io::Result<()> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    out.write_all(&head(kind, len)).await?;
    for p in parts {
        out.write_all(p).await?;
    }
    out.flush().await
}

async fn write_event(out: &mut Out, json: &str) -> std::io::Result<()> {
    write_msg(out, MSG_EVENT, &[json.as_bytes()]).await
}

async fn next_event(rx: &mut Option<mpsc::Receiver<Event>>) -> Option<Event> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn run() -> ExitCode {
    let mut out: Out = BufWriter::with_capacity(1 << 16, tokio::io::stdout());
    if write_event(&mut out, &hello_json(VERSION)).await.is_err() {
        return ExitCode::SUCCESS;
    }
    let (tx, mut cmds) = mpsc::channel(256);
    tokio::spawn(read_messages(tx));
    let mut stream: Option<Stream> = None;
    let mut events: Option<mpsc::Receiver<Event>> = None;
    let mut ended = false;
    loop {
        tokio::select! {
            msg = cmds.recv() => {
                let Some(msg) = msg else { break };
                match msg.kind {
                    CMD_QUIT => break,
                    CMD_START => {
                        if stream.is_some() {
                            continue;
                        }
                        let Some(mut cfg) = parse_start(&msg.body) else {
                            let _ = write_event(&mut out, "{\"type\":\"failed\",\"stage\":\"start message\",\"code\":0}").await;
                            return ExitCode::from(1);
                        };
                        // Logs name addresses and timings; they go out only when asked for.
                        if std::env::var_os("WITTYCOUCH_HOST_LOG").is_some() {
                            cfg.log = Some(Arc::new(|s: &str| eprint!("{s}")));
                        }
                        let (s, rx) = Stream::start(cfg);
                        stream = Some(s);
                        events = Some(rx);
                    }
                    kind => {
                        if let (Some(s), Some(input)) = (&stream, parse_input(kind, &msg.body)) {
                            let _ = s.send(input);
                        }
                    }
                }
            }
            ev = next_event(&mut events) => {
                let Some(ev) = ev else {
                    events = None;
                    ended = true;
                    continue;
                };
                let written = match &ev {
                    Event::Video { data, key, pts90k } => {
                        let mut lead = [0u8; 5];
                        lead[0] = u8::from(*key);
                        lead[1..].copy_from_slice(&pts90k.to_le_bytes());
                        write_msg(&mut out, MSG_VIDEO, &[&lead, data]).await
                    }
                    Event::Audio(p) if p.is_empty() => Ok(()),
                    Event::Audio(p) => write_msg(&mut out, MSG_AUDIO, &[p]).await,
                    Event::Rumble { controller, low, high } => write_msg(&mut out, MSG_RUMBLE, &[&rumble_body(*controller, *low, *high)]).await,
                    other => write_event(&mut out, &event_json(other).unwrap_or_default()).await,
                };
                if written.is_err() {
                    break;
                }
                match ev {
                    Event::Failed { .. } => return ExitCode::from(1),
                    Event::Terminated { .. } => return ExitCode::SUCCESS,
                    _ => {}
                }
            }
        }
        if ended {
            break;
        }
    }
    if let Some(s) = stream {
        s.stop().await;
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("{}", version_line(VERSION));
        return ExitCode::SUCCESS;
    }
    hardening::apply();
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return ExitCode::from(1),
    };
    rt.block_on(run())
}
