#!/usr/bin/env bash
# Refresh the committed module and its JS adapter. The docs build is independent.
set -euo pipefail
cd "$(dirname "$0")"
if (( $# > 1 )) || [[ ${1:---check} != --check ]]; then
  echo "usage: wasm/build.sh [--check]" >&2
  exit 2
fi
target_dir=${CARGO_TARGET_DIR:-target/bundle}
[[ $target_dir = /* ]] || target_dir="$PWD/$target_dir"

# Cargo hashes paths outside the workspace into crate identifiers. Build in a
# common workspace so identical checkouts produce the same function ordering.
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
mkdir "$stage/core" "$stage/wasm"
cp -R ../core/{Cargo.toml,src} "$stage/core/"
cp -R src "$stage/wasm/"
cp Cargo.lock "$stage/"
sed '/^\[profile.release\]/,$d' Cargo.toml >"$stage/wasm/Cargo.toml"
{
  printf '[workspace]\nresolver = "2"\nmembers = ["wasm"]\nexclude = ["core"]\n\n'
  sed -n '/^\[profile.release\]/,$p' Cargo.toml
} >"$stage/Cargo.toml"

LA_WASM_SOURCE_ROOT="$stage" RUSTC_WRAPPER="$PWD/remap-rustc.sh" CARGO_TARGET_DIR="$target_dir" \
  cargo build --locked --release --target wasm32-unknown-unknown --manifest-path "$stage/wasm/Cargo.toml"
python3 - "$target_dir/wasm32-unknown-unknown/release/letagents_wasm.wasm" "${1:-}" <<'PY'
import gzip
import io
import sys
from pathlib import Path

script = Path("../web/la.mjs")
old = script.read_text()
start = "// BEGIN BUNDLED CORE\n"
end = "// END BUNDLED CORE\n"
before, bundle = old.split(start)
_, after = bundle.split(end)
adapter = Path("bridge.mjs").read_text().replace("export async function", "async function", 1)
compressed = io.BytesIO()
with gzip.GzipFile(fileobj=compressed, mode="wb", mtime=0) as stream:
    stream.write(Path(sys.argv[1]).read_bytes())
wasm = compressed.getvalue().hex()
new = f'{before}{start}const CORE_WASM = "{wasm}";\n\n{adapter}{end}{after}'
if sys.argv[2] == "--check":
    if new != old:
        sys.exit("stale bundled core: run wasm/build.sh")
else:
    script.write_text(new)
PY
