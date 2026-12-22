# Changelog

What changed in WittyCouchHost, newest first. What changed before it had a repository of its own is in the
[WittyMediaServer changelog](https://github.com/wittywilla/WittyMediaServer/blob/master/CHANGELOG.md).

## Unreleased

- On Windows the program turns off the system's error boxes and looks for libraries in the system folder only, through the `windows-sys` crate.
- **Rewritten in Rust.** The C program is gone: the client side of the game-stream protocol is now a Rust library (`crates/wittycouch-host`) with `Stream::start`, `Stream::send` and `Stream::stop`, and the `wittycouch-host` program is a thin layer over it, speaking the same protocol 1. WittyCouch and WittyRigs can link the library instead of starting the program. Builds are `cargo`, the source archive carries every crate, and CI runs format, lints and tests on Linux, macOS and Windows. Not yet tried against a real host PC: see `docs/RUST-PORT.md`.

## 0.5.0

### What's new

- **Made for WittyMediaServer 0.9.** Module API 6, built with WittyModule 0.6.0, for servers 0.9.0-alpha to 0.9.x. Servers 0.8.x keep the 0.4.x line.

## 0.4.1

- The README's pictures are retaken from WittyMediaServer 0.8.0-alpha.

## 0.4.0

- **Module API 5** (0.4.0): carries `integration.json`, which says it adds nothing to a server of its own: WittyCouch and WittyRigs run it (the host API's `/programs/wittycouchhost`). A server takes module API 5 only, so this is the version WittyMediaServer runs. Built on WittyModule 0.5.4 and module API 5: its workflows use WittyModule 0.5.4.
- **Module API 4:** carries `sdui.json`, its theme scope (the games accent), and needs WittyMediaServer 0.8.0-alpha or later. It adds no pages of its own: its screens are the server's.
- Fits servers up to 0.8.x, so WittyMediaServer 0.8.0-alpha accepts it; it was limited to 0.6.x.
- A release is a module again: each system's native build is packed and signed as any module's is, with the source beside it.
- Module API 3 and WittyMediaServer 0.6.0-alpha: this is how a server gets it now, with no copy compiled in.
- WittyCouchHost is now a project of its own, developed and released from this repository.
