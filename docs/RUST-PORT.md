# The Rust port

WittyCouch Host was a C program around a game-stream client library. It is now Rust: the crate
`crates/wittycouch-host` is the client (a library) and the `wittycouch-host` program that carries it over
stdin and stdout. This page says what was ported, which test proves each row of the parity list
(`CHO-001` to `CHO-025`), what is **not** proven, and why the choices were made.

## What it is

| Part | Where |
|---|---|
| Library: `Stream::start(config) -> (Stream, Receiver<Event>)`, `Stream::send(Input)`, `Stream::stop()` | `src/stream.rs`, `src/lib.rs` |
| The program (protocol 1 of [PROTOCOL.md](../PROTOCOL.md)) | `src/main.rs`, `src/protocol.rs` |
| RTSP handshake and SDP | `src/rtsp.rs` |
| Control stream (ENet over UDP, sealed from host version 7.1.431) | `src/control.rs`, `src/enet/` |
| Video: reassembly, Reed-Solomon recovery, depacketising | `src/video.rs`, `src/fec.rs` |
| Audio: reorder, parity recovery, decryption | `src/audio.rs` |
| Input packets | `src/input.rs` |
| Hardening (Linux and Windows) | `crates/wittycouch-harden` |

The library API in short:

```rust
let (stream, mut events) = Stream::start(config);   // inside a tokio runtime; returns at once
while let Some(event) = events.recv().await { /* Started, Failed, Terminated, PoorStatus,
    VideoSetup, AudioSetup, Video { data, key, pts90k }, Audio, Rumble */ }
stream.send(Input::MouseMove { dx, dy })?;           // never waits; Err(Full | Closed)
stream.stop().await;                                  // graceful; no event
```

Nothing runs until `Stream::start`. A started stream is a few tokio tasks (control, video, audio, input)
that end when the stream does, and no timer runs for a stream that doesn't exist. The program uses a
single-threaded runtime.

## Parity rows

| Row | What | Rust test | Status |
|---|---|---|---|
| CHO-001 | `--version` | `tests/binary.rs::version_line` | done |
| CHO-002 | Start message | `src/protocol.rs` tests (`start_message_is_read`, `start_message_needs_its_keys`); `tests/binary.rs::a_whole_stream_through_the_program`, `a_bad_start_fails_with_exit_code_1` | done |
| CHO-003 | Mouse move, mouse position | `tests/input_bytes.rs::mouse_packets`, `rel_mouse_motion_beyond_16_bits_is_split`; `tests/binary.rs::a_whole_stream_through_the_program` | done |
| CHO-004 | Mouse button | `tests/input_bytes.rs::mouse_packets`; `tests/stream.rs::start_frames_input_and_terminate` | done |
| CHO-005 | Key | `tests/input_bytes.rs::key_packets`; `tests/binary.rs` | done |
| CHO-006 | Scroll, horizontal scroll | `tests/input_bytes.rs::scroll_packets`; `tests/binary.rs` | done |
| CHO-007 | Controller state (18 bytes in) | `src/protocol.rs::pad_message_is_laid_out_as_documented`; `tests/input_bytes.rs::controller_packet`, `controller_numbers_wrap_where_the_host_has_four` | done |
| CHO-008 | Text | `tests/input_bytes.rs::text_packets`; `src/protocol.rs::input_sizes_are_checked` (the 256-byte limit) | done |
| CHO-009 | Key frame request | `tests/stream.rs::start_frames_input_and_terminate`; `tests/binary.rs` | done |
| CHO-010 | Quit | `tests/binary.rs::a_message_of_exactly_one_mebibyte_is_taken` (ends with Quit), `closing_stdin_stops_the_stream` | done |
| CHO-011 | Event messages | `tests/binary.rs::says_hello_first_and_ends_when_stdin_closes`, `a_whole_stream_through_the_program`, `a_bad_start_fails_with_exit_code_1`; `tests/stream.rs` (`Failed`, `Terminated`, `NO_VIDEO_TRAFFIC`); `protocol::tests::events_are_told_exactly` (every event's words, `status` poor and recovered included); `stream::loss_tests::a_poor_connection_is_told_once_and_so_is_its_recovery` (the tracker that makes the `status` event: poor once, recovered once, a clean stream or a tenth lost says nothing) | done |
| CHO-012 | Video message | `tests/binary.rs::a_whole_stream_through_the_program`; `tests/stream.rs::start_frames_input_and_terminate` (three frames, packets dropped, recovered bit for bit); `tests/fec.rs` | done |
| CHO-013 | Audio message | `tests/binary.rs`, `tests/stream.rs` (encrypted, with parity recovery) | done |
| CHO-014 | Rumble message | `tests/binary.rs`, `tests/stream.rs` | done |
| CHO-015 | Log on stderr only with `WITTYCOUCH_HOST_LOG` | `tests/binary.rs::logs_only_when_asked` | done |
| CHO-016 | Linux sandbox | `crates/wittycouch-harden/src/linux.rs`: parent-death signal, no new privileges, no core or file-size limit, Landlock that forbids all file access. `crates/wittycouch-harden/tests/linux.rs::the_program_gives_up_what_it_says_it_does` runs a copy of the test program that hardens itself and reads back `NoNewPrivs`, the two limits, the death signal and an `open` that must fail (checked when the kernel lists Landlock). Run on Linux (WSL) | done |
| CHO-017 | Windows hardening and binary stdio | `crates/wittycouch-harden/src/windows.rs` (the one module of the repo that allows `unsafe`, in a crate of its own so the library keeps forbidding it): `SetErrorMode` (no box for a crash, critical error or unopenable file) and `SetDefaultDllDirectories` (system folder only), both through `windows-sys`. `a_crash_shows_no_box_and_libraries_come_from_the_system_only` runs natively on Windows. Binary stdio is how Rust's standard streams work, and every `tests/binary.rs` test pushes bytes such as 0x0A and 0x1A through the pipes on all three systems in CI. The C runtime is linked statically (`.cargo/config.toml`) | done |
| CHO-018 | 1 MiB input limit | `tests/binary.rs::a_message_over_one_mebibyte_is_refused`, `a_message_of_exactly_one_mebibyte_is_taken` | done |
| CHO-019 | Build targets | `scripts/build.sh`; the `targets` job of `rust.yml` builds windows-x64, linux-x64 and linux-arm64 (static musl), macos-x64 and macos-arm64 on a runner of each kind, runs `--version` and checks it against `Cargo.toml`. **The macOS targets are kept, as the Go version built them**: the library runs on macOS servers, and dropping them would have left the first macOS user the one to find a break. `release.yml` builds the same five on a version tag | done (the CI run is the proof) |
| CHO-020 | Crypto library choice | Gone by design: AES-GCM and AES-CBC come from the RustCrypto crates, with no build-time choice and no C library | done (removed) |
| CHO-021 | Pinned dependencies | `Cargo.lock`, and `--locked` in every build | done |
| CHO-022 | Source archive | `scripts/source-archive.sh` vendors every crate with `cargo vendor` (now picks `gtar` when `tar` is not GNU, and says so when neither is). The `source` job of `rust.yml` makes the archive, checks it holds the vendored crates, the build script and the licence and no `.git`, unpacks it and builds from it offline. Run by hand on Linux too: 23 vendored crates found | done (the CI run is the proof) |
| CHO-023 | Windows threads for the crypto library | Gone: nothing is left to wrap | done (removed) |
| CHO-024 | CI, release, tag and withdraw workflows | `rust.yml` (fmt, clippy, test on ubuntu, macos, windows; the five targets; the source archive) and `release.yml` (on a version tag: the five programs, the source and `SHA256SUMS` as a GitHub release). The module store's `ci.yml`, `tag.yml`, `withdraw.yml` and `nightly.yml` have no use for a library that is not a module (CHO-025) and are gone | done (rust.yml has run; release.yml has not and will not until a tag is pushed) |
| CHO-025 | Module manifest | Dropped on purpose: WittyCouchHost is no longer a module. WittyCouch and WittyRigs link `wittycouch_host` as a library (pinned by revision), so there is no separate program to install, theme or release. `module.json`, `integration.json`, `sdui.json` and the module-store workflows (ci, tag, nightly, withdraw, release) are removed; `rust.yml` checks it on three systems | done (removed) |

Other proofs behind the rows:

- **Reed-Solomon (video and audio recovery).** `tests/fec.rs` checks encoding and reconstruction against
  vectors made by running the reference C code (`tests/fixtures/fec_vectors_gen.c` made
  `fec_vectors.bin`; the file's header names the commit), for many shard shapes and loss patterns.
- **ENet.** `tests/enet.rs` has loopback tests (including lossy links) and two tests that talk to the
  reference C implementation, in both directions. They are `#[ignore]`d because they need helper programs
  built from the C source; both were run by hand on this Mac and passed.
- **The whole stream.** `tests/common/mod.rs` is a fake host PC on 127.0.0.1: an RTSP server, UDP video and
  audio, an ENet control stream, with sealed control messages and encrypted, FEC-protected video and audio.
  `tests/stream.rs` drives the library through start, frames with lost packets, audio with lost packets,
  rumble, every kind of input, a key frame request and the host ending the stream. `tests/binary.rs` does
  it through the real program's stdin and stdout.

## What is not proven

- **It has never talked to a real host PC.** Everything above is against the fake host, which was written
  from the same reading of the reference code as the client, so a shared misreading would pass.
  The first test that matters is a real stream. That also covers: AV1 and HEVC frames (only H.264 is in the
  tests), 5.1 and 7.1 audio, 4:4:4, HDR, hosts older than 7.1.431 (the legacy input cipher and the old
  control types are unit-tested, not run against a host), and `rtspenc://` (encrypted RTSP).
- **The input packet bytes** in `tests/input_bytes.rs` were written by hand from the reference's packet
  structures, not produced by running the C. A C helper that printed them would close that.
- **Poor-connection status** (`Event::PoorStatus`) is a translation of the reference's loss tracking with
  no test.
- **Linux hardening was never run on Linux.** Landlock refuses every file access, so anything that opens a
  file would fail after start; address resolution of a name (as opposed to an address) reads
  `/etc/hosts` and would hit it. The C program had the same limit; the server passes an address.
- **Performance.** There are no measured budgets yet (CPU, memory, idle). The release binary on macOS arm64
  is about 0.6 MB. Idle cost is one 500 ms ping per socket plus the control stream's pings.
- **Nothing was run on Windows or Linux**, and no workflow has run.
- Slow consumers: video, audio and events go through a bounded queue; when the consumer stops reading,
  the stream's tasks wait, and the UDP socket drops what arrives meanwhile (a lost frame becomes a key
  frame request). Not tested under load.

## Decisions

- **A library first.** WittyCouch and WittyRigs link this library rather than starting the program (agreed
  with the module SDK session). That is also why the program is thin: `src/main.rs` only moves messages. The
  program stays, for servers that still start it and for the protocol in PROTOCOL.md.
- **GPL-3 into AGPL-3 is allowed** by both licences' section 13, so a GPL-3.0 client library can be linked
  into AGPL-3.0 programs, and the combined work is distributed under both. The crate is `GPL-3.0-only`
  because it is a translation of GPL-3.0 code; the program's own thin parts and the scripts keep
  AGPL-3.0-or-later. [NOTICE](../NOTICE) credits moonlight-common-c and ENet by name, and nanors for the
  Reed-Solomon code.
- **tokio and `bytes::Bytes`, and nothing else running.** Tasks exist only while a stream does. Frames
  and packets are `Bytes`, so a consumer can hold or forward them without a copy.
- **Pure state machines for video and audio.** `VideoReceiver` and `AudioReceiver` do no I/O; the stream
  task feeds datagrams in and acts on what comes out. That is what makes them testable with dropped packets
  and a clock.
- **No reference-frame invalidation.** Every loss ends in a key frame request, as the reference does with
  that capability off.
- **`unsafe_code = "forbid"` everywhere, with no exceptions.** The Linux hardening uses `rustix` (safe
  wrappers for `prctl` and `setrlimit`) and the `landlock` crate, so no `unsafe` was needed and the one
  allowed module was not required.
- **Landlock through a crate, best effort.** As in the C: where the kernel has none, the other limits still
  apply.
- **A video packet is accepted only from the host's address**, which the C did not check.
- **The control stream and RTSP use `std` resolution only for addresses** (no name lookups through files
  after the sandbox starts).
- **`Event::Audio` of zero length means a lost packet** (the decoder should conceal it). The program
  leaves those out of the protocol, as the C did.
- **An oversized message ends the program** with exit code 0, as the C did.
- **Release profile** LTO, one codegen unit, `strip`, `panic = "abort"`.
- **ci.yml stays as module-kit made it** (it checks the manifest and `needs-bump`), and Rust checks are in
  a new `rust.yml`, so regenerating `ci.yml` cannot remove them. Note that `needs-bump` will ask for a new
  `module.json` version for this change.

## Windows

- The program is the same Rust code. Only `x86_64-pc-windows-msvc` is built (windows-x64), natively on a
  Windows runner, with the C runtime linked statically (`.cargo/config.toml`).
- `cargo check --all-targets --target x86_64-pc-windows-msvc` passes on this Mac. Nothing has been **run**
  on Windows: not the tests, not the binary. `rust.yml` runs fmt, clippy and the tests there, and
  `release.yml` runs `--version` on the built file.
- stdin and stdout are binary there (Rust's own streams do no translation).
- At the start of the program `SetErrorMode` (no crash dialogs) and `SetDefaultDllDirectories` are
  called through `windows-sys` (`crates/wittycouch-harden`). The server still runs the program at low
  integrity.
- `scripts/build.sh` and `scripts/source-archive.sh` are POSIX shell: on Windows run them from Git Bash.
