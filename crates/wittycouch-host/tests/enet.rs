// SPDX-License-Identifier: GPL-3.0-only
//! Loopback tests for the ENet translation: the client and the test listener
//! talk to each other directly, or through a relay that drops datagrams.
//! The `#[ignore]`d tests at the end talk to the reference C implementation;
//! see their docs.

use bytes::Bytes;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use wittycouch_host::enet::{Delivery, EnetEvent, EnetListener, EnetPeer, connect};

const WAIT: Duration = Duration::from_secs(8);

fn lo() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

async fn pair_via(remote_of: impl FnOnce(SocketAddr) -> SocketAddr) -> (EnetPeer, EnetPeer, u32) {
    let mut listener = EnetListener::bind(lo()).await.unwrap();
    let addr = listener.local_addr();
    let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
    let client = connect(lo(), remote_of(addr), 0x30, 0xC0FF_EE01, WAIT)
        .await
        .unwrap();
    let (server, data) = accept.await.unwrap();
    (client, server, data)
}

async fn pair() -> (EnetPeer, EnetPeer) {
    let (c, s, _) = pair_via(|a| a).await;
    (c, s)
}

async fn next(p: &mut EnetPeer) -> EnetEvent {
    timeout(WAIT, p.recv())
        .await
        .expect("timed out waiting for an event")
        .expect("connection already reported its end")
}

async fn next_msg(p: &mut EnetPeer) -> (u8, Bytes) {
    match next(p).await {
        EnetEvent::Receive { channel, data } => (channel, data),
        other => panic!("expected a message, got {other:?}"),
    }
}

fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(salt))
        .collect()
}

struct Relay {
    addr: SocketAddr,
    blackhole: Arc<AtomicBool>,
    forwarded: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A UDP relay in front of `server` that drops every `drop_every`-th datagram
/// in each direction (0 drops none) and everything once `blackhole` is set.
async fn relay(server: SocketAddr, drop_every: usize) -> Relay {
    let front = UdpSocket::bind(lo()).await.unwrap();
    let back = UdpSocket::bind(lo()).await.unwrap();
    let addr = front.local_addr().unwrap();
    let blackhole = Arc::new(AtomicBool::new(false));
    let forwarded = Arc::new(AtomicUsize::new(0));
    let (hole, count) = (blackhole.clone(), forwarded.clone());
    let task = tokio::spawn(async move {
        let (mut a, mut b) = ([0u8; 4096], [0u8; 4096]);
        let (mut client, mut up, mut down) = (None, 0usize, 0usize);
        loop {
            tokio::select! {
                r = front.recv_from(&mut a) => {
                    let Ok((n, from)) = r else { continue };
                    client = Some(from);
                    up += 1;
                    if hole.load(Ordering::SeqCst) || (drop_every > 0 && up % drop_every == 0) {
                        continue;
                    }
                    count.fetch_add(1, Ordering::SeqCst);
                    let _ = back.send_to(&a[..n], server).await;
                }
                r = back.recv_from(&mut b) => {
                    let Ok((n, _)) = r else { continue };
                    down += 1;
                    if hole.load(Ordering::SeqCst) || (drop_every > 0 && down % drop_every == 0) {
                        continue;
                    }
                    if let Some(c) = client {
                        count.fetch_add(1, Ordering::SeqCst);
                        let _ = front.send_to(&b[..n], c).await;
                    }
                }
            }
        }
    });
    Relay {
        addr,
        blackhole,
        forwarded,
        task,
    }
}

async fn relayed_pair(drop_every: usize) -> (EnetPeer, EnetPeer, Relay) {
    let mut listener = EnetListener::bind(lo()).await.unwrap();
    let r = relay(listener.local_addr(), drop_every).await;
    let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
    let client = connect(lo(), r.addr, 0x30, 1, WAIT).await.unwrap();
    let (server, _) = accept.await.unwrap();
    (client, server, r)
}

#[tokio::test(flavor = "current_thread")]
async fn handshake_carries_connect_data_and_channels() {
    let (client, server, data) = pair_via(|a| a).await;
    assert_eq!(data, 0xC0FF_EE01);
    assert_eq!(client.channel_count(), 0x30);
    assert_eq!(server.channel_count(), 0x30);
    assert_eq!(client.remote_addr().ip(), server.local_addr().ip());
    assert!(client.round_trip_time() <= Duration::from_millis(500));
    // Channels that were not negotiated are refused up front.
    assert!(client.send(0x30, b"x", Delivery::Reliable).is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn connect_to_nobody_times_out() {
    let dead = UdpSocket::bind(lo()).await.unwrap();
    let err = connect(
        lo(),
        dead.local_addr().unwrap(),
        4,
        0,
        Duration::from_millis(400),
    )
    .await
    .err()
    .expect("nobody answers");
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
}

#[tokio::test(flavor = "current_thread")]
async fn reliable_in_order_both_directions_on_several_channels() {
    let (mut client, mut server) = pair().await;
    let channels = [0u8, 1, 7, 0x2F];
    for i in 0..400u32 {
        let ch = channels[(i % 4) as usize];
        client
            .send(ch, &i.to_be_bytes(), Delivery::Reliable)
            .unwrap();
        server
            .send(ch, &(i + 1000).to_be_bytes(), Delivery::Reliable)
            .unwrap();
    }
    let mut seen_s = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    let mut seen_c = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for _ in 0..400 {
        let (ch, d) = next_msg(&mut server).await;
        let slot = channels.iter().position(|&c| c == ch).unwrap();
        seen_s[slot].push(u32::from_be_bytes(d[..].try_into().unwrap()));
        let (ch, d) = next_msg(&mut client).await;
        let slot = channels.iter().position(|&c| c == ch).unwrap();
        seen_c[slot].push(u32::from_be_bytes(d[..].try_into().unwrap()));
    }
    for slot in 0..4 {
        let want: Vec<u32> = (0..400).filter(|i| i % 4 == slot as u32).collect();
        assert_eq!(seen_s[slot], want, "client to server, channel {slot}");
        let want: Vec<u32> = want.iter().map(|i| i + 1000).collect();
        assert_eq!(seen_c[slot], want, "server to client, channel {slot}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn fragmented_reliable_messages_both_directions() {
    let (mut client, mut server) = pair().await;
    let big = pattern(10 * 1024, 3);
    let huge = pattern(300_000, 9);
    client.send(2, b"before", Delivery::Reliable).unwrap();
    client.send(2, &big, Delivery::Reliable).unwrap();
    client.send(2, b"after", Delivery::Reliable).unwrap();
    client.send(3, &huge, Delivery::Reliable).unwrap();
    server.send(5, &big, Delivery::Reliable).unwrap();
    server.send(5, b"tail", Delivery::Reliable).unwrap();
    server.send(6, &huge, Delivery::Reliable).unwrap();
    // A big message sent as unreliable is fragmented and made reliable.
    server.send(7, &big, Delivery::Unreliable).unwrap();

    let mut got = Vec::new();
    for _ in 0..4 {
        got.push(next_msg(&mut server).await);
    }
    let ch2: Vec<_> = got.iter().filter(|(c, _)| *c == 2).collect();
    assert_eq!(ch2.len(), 3);
    assert_eq!(&ch2[0].1[..], b"before");
    assert_eq!(&ch2[1].1[..], &big[..]);
    assert_eq!(&ch2[2].1[..], b"after");
    assert_eq!(&got.iter().find(|(c, _)| *c == 3).unwrap().1[..], &huge[..]);

    let mut got = Vec::new();
    for _ in 0..4 {
        got.push(next_msg(&mut client).await);
    }
    let ch5: Vec<_> = got.iter().filter(|(c, _)| *c == 5).collect();
    assert_eq!(&ch5[0].1[..], &big[..]);
    assert_eq!(&ch5[1].1[..], b"tail");
    assert_eq!(&got.iter().find(|(c, _)| *c == 6).unwrap().1[..], &huge[..]);
    assert_eq!(&got.iter().find(|(c, _)| *c == 7).unwrap().1[..], &big[..]);
}

#[tokio::test(flavor = "current_thread")]
async fn unsequenced_and_unreliable_arrive_on_a_clean_link() {
    let (client, mut server) = pair().await;
    for i in 0..50u8 {
        client.send(4, &[i; 40], Delivery::Unsequenced).unwrap();
    }
    let mut seen = [false; 50];
    for _ in 0..50 {
        let (ch, d) = next_msg(&mut server).await;
        assert_eq!(ch, 4);
        assert_eq!(d.len(), 40);
        assert!(!seen[d[0] as usize], "delivered twice");
        seen[d[0] as usize] = true;
    }
    for i in 0..20u8 {
        client.send(9, &[i], Delivery::Unreliable).unwrap();
    }
    // Unreliable messages arrive in order; none repeat.
    let mut last = None;
    for _ in 0..20 {
        let (_, d) = next_msg(&mut server).await;
        assert!(last.is_none_or(|l| d[0] > l));
        last = Some(d[0]);
    }
    // A reliable message after them proves the link still works.
    client.send(9, b"done", Delivery::Reliable).unwrap();
    assert_eq!(&next_msg(&mut server).await.1[..], b"done");
}

#[tokio::test(flavor = "current_thread")]
async fn retransmission_survives_every_third_datagram_lost() {
    let (mut client, mut server, relay) = relayed_pair(3).await;
    let big = pattern(20_000, 5);
    for i in 0..60u32 {
        let ch = (i % 3) as u8;
        client
            .send(ch, &i.to_be_bytes(), Delivery::Reliable)
            .unwrap();
        server
            .send(ch, &(i + 500).to_be_bytes(), Delivery::Reliable)
            .unwrap();
        if i == 30 {
            client.send(0, &big, Delivery::Reliable).unwrap();
            server.send(1, &big, Delivery::Reliable).unwrap();
        }
    }
    let mut per_channel: [Vec<Vec<u8>>; 3] = Default::default();
    for _ in 0..61 {
        let (ch, d) = next_msg(&mut server).await;
        per_channel[ch as usize].push(d.to_vec());
    }
    for (ch, msgs) in per_channel.iter().enumerate() {
        let mut want: Vec<Vec<u8>> = (0..60u32)
            .filter(|i| (i % 3) as usize == ch)
            .map(|i| i.to_be_bytes().to_vec())
            .collect();
        if ch == 0 {
            // The big one went in after message 30 on channel 0.
            let at = want.iter().position(|m| m == &30u32.to_be_bytes()).unwrap();
            want.insert(at + 1, big.clone());
        }
        assert_eq!(msgs, &want, "client to server, channel {ch}");
    }
    let mut per_channel: [Vec<Vec<u8>>; 3] = Default::default();
    for _ in 0..61 {
        let (ch, d) = next_msg(&mut client).await;
        per_channel[ch as usize].push(d.to_vec());
    }
    for (ch, msgs) in per_channel.iter().enumerate() {
        let mut want: Vec<Vec<u8>> = (0..60u32)
            .filter(|i| (i % 3) as usize == ch)
            .map(|i| (i + 500).to_be_bytes().to_vec())
            .collect();
        if ch == 1 {
            let at = want
                .iter()
                .position(|m| m == &528u32.to_be_bytes())
                .unwrap();
            want.insert(at + 1, big.clone());
        }
        assert_eq!(msgs, &want, "server to client, channel {ch}");
    }
    assert!(relay.forwarded.load(Ordering::SeqCst) > 0);
}

#[tokio::test(flavor = "current_thread")]
async fn graceful_disconnect_from_the_client() {
    let (client, mut server) = pair().await;
    client.send(0, b"last words", Delivery::Reliable).unwrap();
    let acked = client.disconnect(77, Duration::from_secs(3)).await;
    assert!(acked, "the host acknowledged the disconnect");
    // Data sent before the disconnect still arrives, then the disconnect.
    assert_eq!(&next_msg(&mut server).await.1[..], b"last words");
    assert_eq!(next(&mut server).await, EnetEvent::Disconnect { data: 77 });
    assert_eq!(server.recv().await, None);
}

#[tokio::test(flavor = "current_thread")]
async fn graceful_disconnect_from_the_host() {
    let (mut client, server) = pair().await;
    let acked = server.disconnect(7, Duration::from_secs(3)).await;
    assert!(acked);
    assert_eq!(next(&mut client).await, EnetEvent::Disconnect { data: 7 });
    assert_eq!(client.recv().await, None);
    assert!(client.send(0, b"late", Delivery::Reliable).is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn disconnect_is_visible_before_queued_data_is_drained() {
    let (mut client, server) = pair().await;
    for i in 0..20u8 {
        server.send(1, &[i], Delivery::Reliable).unwrap();
    }
    server.disconnect_now(5);
    // Never touching recv, the disconnect still shows up.
    timeout(WAIT, async {
        while client.disconnect_pending().is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("disconnect surfaced");
    assert_eq!(client.disconnect_pending(), Some(5));
    // Whatever was already accepted is still delivered, in order, first.
    let mut n = 0u8;
    loop {
        match next(&mut client).await {
            EnetEvent::Receive { data, .. } => {
                assert_eq!(data[0], n);
                n += 1;
            }
            EnetEvent::Disconnect { data } => {
                assert_eq!(data, 5);
                break;
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn vanished_peer_times_out() {
    let (mut client, _server, relay) = relayed_pair(0).await;
    client.set_timeout(2, Duration::from_millis(300), Duration::from_millis(600));
    // Let the link settle, then cut it and send something reliable.
    tokio::time::sleep(Duration::from_millis(50)).await;
    relay.blackhole.store(true, Ordering::SeqCst);
    client.send(0, b"anyone?", Delivery::Reliable).unwrap();
    let started = tokio::time::Instant::now();
    assert_eq!(next(&mut client).await, EnetEvent::Disconnect { data: 0 });
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(client.recv().await, None);
}

#[tokio::test(flavor = "current_thread")]
async fn dropped_handle_ends_the_other_side() {
    let (client, mut server) = pair().await;
    drop(client);
    assert_eq!(next(&mut server).await, EnetEvent::Disconnect { data: 0 });
}

#[tokio::test(flavor = "current_thread")]
async fn reliable_in_transit_flips_false_after_the_ack() {
    let (client, mut server) = pair().await;
    assert!(!client.reliable_in_transit());
    client.send(0, b"ping", Delivery::Reliable).unwrap();
    assert!(client.reliable_in_transit());
    assert_eq!(&next_msg(&mut server).await.1[..], b"ping");
    timeout(WAIT, async {
        while client.reliable_in_transit() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("acknowledged");
    // Unreliable traffic never counts.
    client.send(0, b"u", Delivery::Unsequenced).unwrap();
    assert!(!client.reliable_in_transit());
}

#[tokio::test(flavor = "current_thread")]
async fn idle_connection_costs_only_pings() {
    let (client, _server, relay) = relayed_pair(0).await;
    let before = relay.forwarded.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1700)).await;
    let idle = relay.forwarded.load(Ordering::SeqCst) - before;
    // A ping and its acknowledgement each way, about every 500 ms.
    assert!(idle > 0, "pings keep the link alive");
    assert!(idle <= 16, "{idle} datagrams in 1.7 s of idle");
    assert!(client.packet_loss() < 0.01);
}

/// Interop with the reference C implementation, client side: connects to the
/// helper host started by the one-off interop script, whose address is in
/// `ENET_INTEROP_ADDR`. The host echoes reliable messages, counts unsequenced
/// ones and finally sends a disconnect with data 7.
#[tokio::test(flavor = "current_thread")]
#[ignore = "needs the C helper host; see ENET_INTEROP_ADDR"]
async fn interop_client_against_c_host() {
    let remote: SocketAddr = std::env::var("ENET_INTEROP_ADDR").unwrap().parse().unwrap();
    let mut client = connect(lo(), remote, 0x30, 0xABCD_1234, Duration::from_secs(5))
        .await
        .unwrap();
    println!("connected: mtu-less channels {}", client.channel_count());
    let big = pattern(10_000, 1);
    client.send(0, b"hello", Delivery::Reliable).unwrap();
    client.send(1, &big, Delivery::Reliable).unwrap();
    for i in 0..5u8 {
        client.send(2, &[i; 16], Delivery::Unsequenced).unwrap();
    }
    client.send(3, b"unreliable", Delivery::Unreliable).unwrap();
    let mut echoes = Vec::new();
    loop {
        match next(&mut client).await {
            EnetEvent::Receive { channel, data } => echoes.push((channel, data)),
            EnetEvent::Disconnect { data } => {
                assert_eq!(data, 7, "the C host disconnects with 7");
                break;
            }
        }
    }
    assert!(echoes.iter().any(|(c, d)| *c == 0 && &d[..] == b"hello"));
    assert!(echoes.iter().any(|(c, d)| *c == 1 && d[..] == big[..]));
    println!("interop client ok: {} echoes", echoes.len());
}

/// Interop with the reference C implementation, host side: serves one
/// connection on `ENET_INTEROP_BIND` (default 127.0.0.1:47123), echoes
/// reliable messages, then disconnects with 7.
#[tokio::test(flavor = "current_thread")]
#[ignore = "needs the C helper client; see ENET_INTEROP_BIND"]
async fn interop_listener_for_c_client() {
    let bind: SocketAddr = std::env::var("ENET_INTEROP_BIND")
        .unwrap_or_else(|_| "127.0.0.1:47123".into())
        .parse()
        .unwrap();
    let mut listener = EnetListener::bind(bind).await.unwrap();
    println!("listening on {}", listener.local_addr());
    let (mut peer, data) = timeout(Duration::from_secs(20), listener.accept())
        .await
        .expect("a client connects")
        .unwrap();
    println!("accepted, connect data {data:#x}");
    let mut got = 0;
    while got < 2 {
        let (ch, d) = next_msg(&mut peer).await;
        println!("got {} bytes on channel {ch}", d.len());
        peer.send_bytes(ch, d, Delivery::Reliable).unwrap();
        got += 1;
    }
    let acked = peer.disconnect(7, Duration::from_secs(3)).await;
    println!("interop host done, disconnect acknowledged: {acked}");
    assert!(acked);
}

#[tokio::test(flavor = "current_thread")]
async fn sender_handle_works_from_other_tasks_and_after_the_end() {
    let (mut client, mut server) = pair().await;
    let tx = client.sender();
    assert!(tx.is_connected());
    let t2 = tx.clone();
    tokio::spawn(async move { t2.send(1, b"from a task", Delivery::Reliable).unwrap() });
    assert_eq!(&next_msg(&mut server).await.1[..], b"from a task");
    assert!(tx.round_trip_time() <= Duration::from_millis(500));
    server.disconnect_now(3);
    assert_eq!(next(&mut client).await, EnetEvent::Disconnect { data: 3 });
    timeout(WAIT, async {
        while tx.is_connected() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("task ended");
    assert!(tx.send(1, b"late", Delivery::Reliable).is_err());
    assert!(!tx.reliable_in_transit());
    tx.disconnect_now(0);
}
