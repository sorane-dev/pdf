# sorane-pdf

Clean-room, `#![forbid(unsafe_code)]`, permissive-licensed (`MIT OR Apache-2.0`) pure-Rust PDF stack:

- **Inspect**: Bounded PDF metadata, XMP, text, and embedded file extraction (including Factur-X / ZUGFeRD / JP PINT hybrid PDF/A-3 XML)
- **Render**: Strict-CSP-safe pure-Rust PDF-to-SVG & HTML rendering (CFF 1.0 glyph outlines, CCITT Group 4 fax decoding, Adobe-Japan1 Identity-H/V CMap, vertical writing, Axial/Radial `/Shading` SVG gradients, `/Indexed` palette raster images, and annotation `/AP /N` appearance streams — zero inline `style="..."` attributes)
- **Audit & CDR**: Static PDF security auditing (JavaScript, active actions, XFA, external URIs, embedded files, encryption, and post-signature Shadow Attack detection) and pure-Rust PDF Content Disarm & Reconstruction (`disarm_pdf`)
- **PDF/A-3 Hybrid Embedding**: Incremental `/AF` Associated Files (`/AF` + `/Names /EmbeddedFiles`) and uncompressed `/Catalog /Metadata` XMP embedding (`embed_pdf_attachments`, `embed_pdf_xmp`, `embed_pdf_a3_hybrid`)
- **PAdES Signing & Verification (`pades` feature, powered by [`sorane-trust`](https://github.com/sorane-dev/trust))**:
  - Offline PAdES signature, ByteRange, CMS/CAdES, RFC 3161 Document TimeStamp, and certificate-path verification
  - Sans-IO incremental PAdES-B-B / B-T signing with optional visible `/AP /N` signature stamps (`sign_pdf_pades`, `prepare_pades_signature`, `PdfVisibleSignature`)
  - Incremental `/DSS` PAdES-B-LT embedding (`append_pdf_dss`) and `ETSI.RFC3161` Document TimeStamp PAdES-B-LTA upgrades (`prepare_pdf_doc_timestamp`)
- **WebAssembly (`@sorane/pdf`)**: `full` and `compact` variants (`wasm/build.sh`) with browser/Node.js ESM loader and two-phase WebCrypto PAdES signing (`signPdfPadesWebCrypto`, `preparePadesSignature`, `ecdsaP1363ToDer`)
- **Standalone CLI (`sorane-pdf`)**: Enabled via `--features cli`

Zero dependency on XML parsers or browser PDF plugins.

## CLI Quick Start

```sh
cargo run --locked --features cli -- inspect document.pdf --json
cargo run --locked --features cli -- render document.pdf --format html --out preview.html
cargo run --locked --features cli -- audit untrusted.pdf --json
cargo run --locked --features cli -- disarm untrusted.pdf --strict --out clean.pdf
cargo run --locked --features cli -- verify signed.pdf --jp-public-preset --json
cargo run --locked --features cli -- embed invoice.pdf --attach jp-pint.xml --relationship alternative --out hybrid.pdf
```

## WebAssembly (`@sorane/pdf`)

```sh
wasm/build.sh ./dist/sorane-pdf-wasm
node scripts/test-pdf-wasm.mjs ./dist/sorane-pdf-wasm
node scripts/test-pdf-wasm.mjs ./dist/sorane-pdf-wasm --compact
```

See [wasm/README.md](wasm/README.md) for browser and Node.js usage examples, including WebCrypto PAdES signing.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting and security boundaries.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
