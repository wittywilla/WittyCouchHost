#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 WittyWilla and contributors
# Builds this program for one platform, into dist/:
#
#   sh scripts/build.sh [windows-x64 | linux-x64 | linux-arm64 | macos-x64 | macos-arm64]
#
# With no target it builds for this computer. Cargo builds only for the platform it runs on unless
# the target's standard library is installed (`rustup target add`), which the release workflow does.
# Linux targets are the static musl ones, so the file runs on any Linux.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native=linux-x64 ;;
  Linux-aarch64) native=linux-arm64 ;;
  Darwin-x86_64) native=macos-x64 ;;
  Darwin-arm64) native=macos-arm64 ;;
  MINGW*-x86_64 | MSYS*-x86_64 | CYGWIN*-x86_64) native=windows-x64 ;;
  *) native= ;;
esac
target="${1:-$native}"
[ -n "$target" ] || { echo "Name a target: this computer isn't one this script knows." >&2; exit 1; }
ext=
case "$target" in
  windows-x64) triple=x86_64-pc-windows-msvc ext=.exe ;;
  linux-x64) triple=x86_64-unknown-linux-musl ;;
  linux-arm64) triple=aarch64-unknown-linux-musl ;;
  macos-x64) triple=x86_64-apple-darwin ;;
  macos-arm64) triple=aarch64-apple-darwin ;;
  *)
    echo "usage: sh scripts/build.sh [windows-x64 | linux-x64 | linux-arm64 | macos-x64 | macos-arm64]" >&2
    exit 1
    ;;
esac

cd "$ROOT"
# --locked: the build is exactly what Cargo.lock says. --offline in a source archive, where the
# dependencies are vendored (vendor/, and the configuration that uses it appended to
# .cargo/config.toml), so nothing is fetched.
offline=
[ -d "$ROOT/vendor" ] && offline=--offline
cargo build --release --locked $offline --package wittycouch-host --bin wittycouch-host --target "$triple"
mkdir -p "$ROOT/dist"
out="${CARGO_TARGET_DIR:-$ROOT/target}/$triple/release/wittycouch-host$ext"
cp "$out" "$ROOT/dist/wittycouch-host-$target$ext"
echo "$ROOT/dist/wittycouch-host-$target$ext"
