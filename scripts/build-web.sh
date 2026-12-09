#!/usr/bin/env bash
# Builds the browser demo into web/pkg. Serve web/ with any static server:
#   ./scripts/build-web.sh && python3 -m http.server -d web 8000
# Needs: rustup target add wasm32-unknown-unknown
#        cargo install wasm-bindgen-cli --version <the wasm-bindgen version in Cargo.lock>
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release -p mlkem-wasm --target wasm32-unknown-unknown
wasm-bindgen --target web --no-typescript --out-dir web/pkg \
  target/wasm32-unknown-unknown/release/mlkem_wasm.wasm
echo "Built web/pkg ($(du -h web/pkg/mlkem_wasm_bg.wasm | cut -f1) of WebAssembly)"
