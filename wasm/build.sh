#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

output=${1:?Usage: wasm/build.sh OUTPUT_DIRECTORY [CARGO_TARGET_DIRECTORY]}
repo=$(cd "$(dirname "$0")/.." && pwd)
target=${2:-${CARGO_TARGET_DIR:-"$repo/target"}}
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

build_variant() {
  local variant=$1
  shift
  cargo build --locked --manifest-path "$repo/Cargo.toml" -p sorane-pdf \
    --target-dir "$target" --target wasm32-unknown-unknown --profile wasm-release --lib "$@"
  wasm-bindgen --target web --out-dir "$scratch/$variant" \
    "$target/wasm32-unknown-unknown/wasm-release/sorane_pdf.wasm"
  if command -v wasm-opt >/dev/null 2>&1; then
    wasm-opt -Oz --enable-bulk-memory --enable-sign-ext --enable-mutable-globals --enable-nontrapping-float-to-int \
      "$scratch/$variant/sorane_pdf_bg.wasm" -o "$scratch/$variant/sorane_pdf_bg.wasm"
  fi
}

build_variant full --features wasm-full
build_variant compact --no-default-features --features wasm

cp "$repo/wasm/loader.mjs" \
  "$repo/wasm/loader.d.mts" \
  "$repo/wasm/README.md" \
  "$repo/LICENSE-APACHE" "$repo/LICENSE-MIT" "$scratch/"

node "$repo/wasm/emit-manifest.mjs" "$scratch"

version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$repo/Cargo.toml" | head -n 1)
: "${version:?Failed to extract crate version from Cargo.toml}"
cat > "$scratch/package.json" <<EOF
{
  "name": "@sorane/pdf",
  "version": "${version}",
  "description": "Clean-room pure-Rust PDF 1.4-2.0 stack (inspect, Tagged PDF, AES-256, Strict-CSP SVG renderer with CFF/CFF2/TTF/Type1/Type3/JPX/JBIG2/CCITT/Shading/Patterns/AcroForm, audit, CDR, PDF/A-3, PAdES) compiled to WebAssembly",
  "homepage": "https://sorane.dev",
  "repository": {
    "type": "git",
    "url": "https://github.com/sorane-dev/pdf.git"
  },
  "keywords": [
    "pdf",
    "svg",
    "pades",
    "pdfa3",
    "cdr",
    "security",
    "webcrypto",
    "wasm"
  ],
  "license": "MIT OR Apache-2.0",
  "type": "module",
  "sideEffects": false,
  "main": "./loader.mjs",
  "types": "./loader.d.mts",
  "files": [
    "loader.mjs",
    "loader.d.mts",
    "manifest.json",
    "SHA256SUMS.txt",
    "README.md",
    "LICENSE-APACHE",
    "LICENSE-MIT",
    "full/",
    "compact/"
  ],
  "exports": {
    ".": {
      "types": "./loader.d.mts",
      "import": "./loader.mjs"
    },
    "./loader": {
      "types": "./loader.d.mts",
      "import": "./loader.mjs"
    },
    "./manifest.json": "./manifest.json",
    "./full/*": "./full/*",
    "./compact/*": "./compact/*"
  }
}
EOF

mkdir -p "$output"
cp -R "$scratch/." "$output/"
