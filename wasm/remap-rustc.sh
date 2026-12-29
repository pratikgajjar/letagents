#!/usr/bin/env bash
# Keep absolute source paths out of panic locations in the bundled module.
set -euo pipefail
rustc=$1
shift
exec "$rustc" "$@" "--remap-path-prefix=$LA_WASM_SOURCE_ROOT=/letagents" \
  "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
