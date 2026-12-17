# WittyCouch Host

The separate program that carries WittyCouch's game streams, and the library behind it: the client side of the game-stream protocol, in Rust. You need it to play through WittyCouch, and it's added for you.

It's a program module of [WittyMediaServer](https://github.com/wittywilla/WittyMediaServer) ([wittymediaserver.com](https://wittymediaserver.com)): it has no screens or settings of its own, and is there for [WittyCouch](https://github.com/wittywilla/WittyCouch). WittyCouch and WittyRigs link the library directly; the program speaks [PROTOCOL.md](PROTOCOL.md) for anything that starts it instead.

It isn't made by the projects whose code it is built on, who did the hard part: [NOTICE](NOTICE) names them.

<!-- pictures -->

![The Game PCs page in Settings, where a PC running this host is added](docs/images/settings-couch.webp)

<sub>This host has no screens of its own: this is where a server adds a PC running it. Settings, Game PCs, on a server with none added yet.</sub>

<!-- /pictures -->

## What it does

It connects to a host PC that serves game streams, and passes on whole video frames and audio packets without decoding them. Input goes the other way. As a program, WittyMediaServer starts it for each stream and talks to it over stdin and stdout, using the messages in [PROTOCOL.md](PROTOCOL.md). As a library (`crates/wittycouch-host`):

```rust
let (stream, mut events) = wittycouch_host::Stream::start(config);
// events: Started, Failed, Terminated, PoorStatus, VideoSetup, AudioSetup, Video, Audio, Rumble
stream.send(wittycouch_host::Input::RequestKeyFrame)?;
stream.stop().await;
```

A stream comes from someone else's computer, so the program is treated as if it might be taken over:

- It's started with an empty environment, with no addresses or keys on its command line.
- What it sends is treated as untrusted by the program that started it, with limits on every message.
- It is written in safe Rust: `unsafe` is forbidden in the crate.
- On Linux it can't gain privileges, it's limited to no files (Landlock where the kernel has it), and it dies with its parent.
- On Windows the server runs it at low integrity, and it needs only DLLs that are part of Windows.

No games come with it. How to use it is in **Help** inside WittyMediaServer: see Game PCs.

## How to get it

Adding [WittyCouch](https://github.com/wittywilla/WittyCouch) from the module store brings it: **Settings → Module store**, then **Browse**. The **Installed** tab then lists it. The range of servers it fits is in `module.json`.

Every release carries `wittycouch-host-<version>-source.tar.gz` beside its programs, with this program and the source of every crate it uses. It builds with no network.

## What it needs

A host PC to connect to. The programs need nothing installed: Linux releases are static with musl, Windows needs only DLLs that are part of Windows, and macOS builds link only what's part of macOS.

## Platforms

The Rust version has been tested against a fake host on this repository's own tests only: see [docs/RUST-PORT.md](docs/RUST-PORT.md) for what is and isn't proven. It has not yet taken a real stream.

| System | Build |
|---|---|
| Windows x64 | `x86_64-pc-windows-msvc` |
| Linux x64, arm64 | static musl |
| macOS (Intel, Apple silicon) | native |
| FreeBSD, 32-bit Linux, Windows on arm64 | No build |

## Building and testing

```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
sh scripts/build.sh linux-x64      # one file in dist/
```

The target is `windows-x64`, `linux-x64`, `linux-arm64`, `macos-x64` or `macos-arm64`; with none it builds for this computer, and `rustup target add` must have its standard library. `dist/wittycouch-host-<target> --version` says it runs. It needs only Rust (1.95 or newer); the Linux targets need `musl-tools` where the host isn't musl.

[`.github/workflows/rust.yml`](.github/workflows/rust.yml) checks and tests on Linux, macOS and Windows. [`.github/workflows/release.yml`](.github/workflows/release.yml) builds all five on every push, and publishes a release for a `v*` tag.

## Licence

The crate `crates/wittycouch-host` is **GPL-3.0-only**: it is a translation into Rust of GPL-3.0 code (see [LICENSE.GPL-3.0](LICENSE.GPL-3.0)). The rest of this project's own code (the scripts, PROTOCOL.md) is **AGPL-3.0-or-later**: see [LICENSE](LICENSE). Linking a GPL-3.0 library into an AGPL-3.0 program is allowed by section 13 of both licences, and the combined work is distributed under terms satisfying both. [NOTICE](NOTICE) credits the authors of the code it is built on, and carries the licence texts they ask to have kept with a binary.

It's a program of its own for anything that starts it. WittyMediaServer's other parts exchange only the messages in [PROTOCOL.md](PROTOCOL.md), which anyone can implement.
