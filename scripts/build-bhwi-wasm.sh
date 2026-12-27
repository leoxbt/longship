#!/usr/bin/env bash
# Rebuild the browser hardware-wallet module served at /hw/ (crates/server/assets/hw/).
#
# The module is wizardsardine/bhwi's `bhwi-wasm` crate (sans-IO Rust HW-wallet core,
# BSD/Apache) at a pinned upstream commit, plus scripts/bhwi/*.patch — Trezor over WebUSB
# (0001), the Safe 7's THP (0002), a Ledger under any product name (0003) and a Trezor's master
# fingerprint read from an account key, not the root key (0004) and a Trezor's account key
# requests labelled by the path's purpose (0005), kept as patches until they are merged upstream. The built artifacts are
# checked in so the ordinary `cargo build` / Docker image need no wasm toolchain; run this
# script only to bump the pin or the patch, then commit the regenerated assets.
#
# Requirements (macOS: `brew install llvm`; the Xcode clang cannot target wasm32):
#   rustup target add wasm32-unknown-unknown
#   cargo install wasm-bindgen-cli --version 0.2.121 --locked   # must match bhwi-wasm's pin
set -euo pipefail

BHWI_REPO="${BHWI_REPO:-https://github.com/wizardsardine/bhwi}"
BHWI_REV="${BHWI_REV:-197ec97807b6cbc68504297eafc17eba0a2d46cf}"   # 2026-08 main (PR #99 merged)
WASM_BINDGEN_VERSION="0.2.121"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/crates/server/assets/hw"
PATCHES="$ROOT/scripts/bhwi"
WORK="${BHWI_WORK:-$(mktemp -d "${TMPDIR:-/tmp}/bhwi-build.XXXXXX")}"

if ! wasm-bindgen --version 2>/dev/null | grep -q " $WASM_BINDGEN_VERSION\$"; then
  echo "need wasm-bindgen $WASM_BINDGEN_VERSION: cargo install wasm-bindgen-cli --version $WASM_BINDGEN_VERSION --locked" >&2
  exit 1
fi
if [ -x /opt/homebrew/opt/llvm/bin/clang ]; then
  export PATH="/opt/homebrew/opt/llvm/bin:$PATH"   # bhwi-wasm's .cargo/config.toml compiles secp256k1 with `clang -target wasm32`
fi

echo "==> bhwi $BHWI_REV in $WORK"
if [ ! -d "$WORK/.git" ]; then
  git clone -q "$BHWI_REPO" "$WORK"
fi
git -C "$WORK" fetch -q origin "$BHWI_REV" 2>/dev/null || true
git -C "$WORK" checkout -q --detach "$BHWI_REV"
for p in "$PATCHES"/*.patch; do
  echo "==> applying $(basename "$p")"
  git -C "$WORK" am -q "$p"
done

echo "==> cargo build (wasm32)"
# Remap local build paths so no host username or checkout path is embedded in the .wasm.
# Setting RUSTFLAGS overrides bhwi-wasm/.cargo/config.toml's [build].rustflags, so keep
# --cfg=web_sys_unstable_apis here.
CARGO_DIR="${CARGO_HOME:-$HOME/.cargo}"
REMAP_FLAGS="--cfg=web_sys_unstable_apis --remap-path-prefix=$CARGO_DIR=/cargo --remap-path-prefix=$HOME=/home --remap-path-prefix=$WORK=/src"
(cd "$WORK/bhwi-wasm" && RUSTFLAGS="$REMAP_FLAGS${RUSTFLAGS:+ $RUSTFLAGS}" cargo build --release --target wasm32-unknown-unknown)
echo "==> wasm-bindgen --target web"
rm -rf "$WORK/pkg-web"
wasm-bindgen --target web --out-dir "$WORK/pkg-web" --out-name bhwi_wasm \
  "$WORK/target/wasm32-unknown-unknown/release/bhwi_wasm.wasm"

mkdir -p "$OUT"
cp "$WORK/pkg-web/bhwi_wasm.js" "$WORK/pkg-web/bhwi_wasm_bg.wasm" "$OUT/"
{
  echo "bhwi $BHWI_REV + $(ls "$PATCHES"/*.patch | xargs -n1 basename | paste -sd ' ' -)"
  echo "built $(date -u +%Y-%m-%dT%H:%M:%SZ) with $(rustc --version) / wasm-bindgen $WASM_BINDGEN_VERSION"
  (cd "$OUT" && shasum -a 256 bhwi_wasm.js bhwi_wasm_bg.wasm)
} > "$OUT/BUILD.txt"
cat "$OUT/BUILD.txt"
