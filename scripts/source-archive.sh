#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 WittyWilla and contributors
# Makes the source archive each release carries, with everything a binary was built from, as
# GPL-3.0 section 6 asks: this program and the source of every crate it uses, vendored by cargo,
# ready to build with no network (sh scripts/build.sh).
#
#   sh scripts/source-archive.sh <version> <output.tar.gz>
#
# It needs git (for the list of files), cargo and GNU tar.
set -e
[ $# -eq 2 ] || { echo "usage: sh scripts/source-archive.sh <version> <output.tar.gz>" >&2; exit 1; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
name="wittycouch-host-$1-source"
out="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
stage="$tmp/$name"
mkdir -p "$stage"
git -C "$ROOT" ls-files -z | tar -C "$ROOT" --null -T - -cf - | tar -C "$stage" -xf -
(
  cd "$stage"
  mkdir -p .cargo
  # The vendored sources, and the configuration that makes cargo use them.
  cargo vendor --locked vendor >> .cargo/config.toml
)
tar -C "$tmp" --sort=name --owner=0 --group=0 --numeric-owner -czf "$out" "$name"
echo "$out"
