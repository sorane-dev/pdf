# AGENTS.md — `sorane-dev/pdf`

This repository provides `sorane-pdf` (pure-Rust PDF inspection, Strict-CSP SVG rendering, audit/CDR, PDF/A-3, PAdES) and `@sorane/pdf` (WebAssembly loader with SHA-384 integrity verification).

- **Conformance Tier**: Tier 2 (Crypto / CBOM)
- **License**: `MIT OR Apache-2.0` (clean-room only; never copy code from `AGPL-3.0-only` or CLA-restricted repositories such as `sorane-dev/docs`)

## Normative Hierarchy

Follow the `sorane-dev` English-canonical normative hierarchy hosted in [`sorane-dev/sorane`](https://github.com/sorane-dev/sorane):

1. **`SORANE-SEC-GL`**: https://sorane.dev/security/toc.html
2. **`SORANE-ARCH`**: https://sorane.dev/architecture/toc.html
3. **`SORANE-CODE`**: https://sorane.dev/coding-practice/toc.html

## Repository Invariants

- **Acyclic dependency rule (`ARCH-LIC-02`)**: `sorane-pdf` MAY depend on `sorane-trust`, and MUST NOT depend on `sorane-xml`.
- **Memory safety & bounded parsing (`CODE-RUST-01`, `CODE-RUST-03`)**: Preserve `#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`, Sans-IO, `wasm32-unknown-unknown` compatibility, and explicit limits on stream inflation, object counts, Form XObject recursion, and image dimensions.
- **Shadow Attack defense**: Classify post-signature incremental updates strictly into `LtvOnly` vs. `ContentModified`.
- **Wasm & Strict-CSP (`CODE-WEB-01`, `CODE-WEB-02`)**: Keep SVG output free of executable scripts/event handlers and preserve SHA-384 `wasmIntegrity` checks in `wasm/loader.mjs` / `loader.d.mts`.
- **Synthetic fixtures only**: Never commit real personal or confidential PDF samples.

## Local Verification

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo check --locked --target wasm32-unknown-unknown --lib
cargo test --locked
```
