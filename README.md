# sorane-pdf

Clean-room, `#![forbid(unsafe_code)]`, permissive-licensed (`MIT OR Apache-2.0`) pure-Rust PDF 1.4–2.0 stack:

- **Inspect**: Bounded PDF metadata, PDF/A-1/2/3/4 XMP conformance, Tagged PDF `/StructTreeRoot` & MCID logical reading-order text extraction, `/PageLabels`, `/Outlines`, document & PDF 2.0 per-page `/OutputIntents`, embedded file extraction (Factur-X / ZUGFeRD / JP PINT hybrid PDF/A-3 XML), and RC4 / AES-128 / AES-256 (`V=1..5`, R=6) automatic empty-password & explicit password decryption (`inspect_pdf`, `inspect_pdf_with_password`)
- **Render**: Strict-CSP-safe pure-Rust PDF-to-SVG & HTML rendering (zero inline `style="..."` attributes):
  - **Fonts**: CFF 1.0 (`CIDFontType0C`/`Type1C`), OpenType `CFF2` / Variable Fonts (`ItemVariationStore` default instance), TrueType (`glyf`/`loca`), legacy Adobe Type 1 (PFB/PFA), Type 3 (`/CharProcs`), Adobe-Japan1 Identity-H/V CMaps, and vertical writing (`WMode=1`, `/DW2`, `/W2`, `writing-mode="tb"`)
  - **Images & Color**: `DCTDecode` (JPEG), `JPXDecode` (JPEG2000), `JBIG2Decode`, `CCITTFaxDecode` (Group 4), `FlateDecode` / `LZWDecode`, `ICCBased`, `CalGray`/`CalRGB`/`Lab`, `Separation`/`DeviceN`, `/Indexed`, and `/SMask` + `/Matte` un-preblending
  - **Graphics & Annotations**: PDF 1.4 Transparency Groups (`/Group /S /Transparency /I`), `/SMask` (`/S /Alpha`, `/BC`, `/TR`), Shading Types 1–7 (native SVG gradients for Axial/Radial; Strict-CSP inline PNG rasterizer for Function/Gouraud/Coons/Tensor meshes), Tiling & Shading Patterns, Optional Content Groups (`/OCProperties`), `/Link` SVG hyperlinks, `/AP /N` streams, and synthesized AcroForm widgets (`/Tx` multiline/password, `/Btn` radio/checkbox/pushbutton, `/Ch` combo/listbox, `/MK`, `/DA`, `/Q`)
- **Audit & CDR**: Static PDF security auditing (JavaScript, active actions, XFA, `/Metadata` XMP XXE/XInclude/encoding threats, external streams, external URIs, embedded files, encryption, and post-signature Shadow Attack detection) and pure-Rust PDF Content Disarm & Reconstruction (`disarm_pdf`)
- **PDF/A-3 Hybrid Embedding**: Incremental `/AF` Associated Files (`/AF` + `/Names /EmbeddedFiles`) and uncompressed `/Catalog /Metadata` XMP embedding (`embed_pdf_attachments`, `embed_pdf_xmp`, `embed_pdf_a3_hybrid`)
- **PAdES Signing & Verification (`pades` feature, powered by [`sorane-trust`](https://github.com/sorane-dev/trust))**:
  - Offline PAdES signature, ByteRange, CMS/CAdES, RFC 3161 Document TimeStamp, and certificate-path verification
  - Sans-IO incremental PAdES-B-B / B-T signing with optional visible `/AP /N` signature stamps (`sign_pdf_pades`, `prepare_pades_signature`, `PdfVisibleSignature`)
  - Incremental `/DSS` PAdES-B-LT embedding (`append_pdf_dss`) and `ETSI.RFC3161` Document TimeStamp PAdES-B-LTA upgrades (`prepare_pdf_doc_timestamp`)
- **WebAssembly (`@sorane/pdf`)**: `full` and `compact` variants (`wasm/build.sh`) with browser/Node.js ESM loader, SHA-384 / signed-manifest fail-closed integrity checks, strongly-typed TypeScript definitions (`loader.d.mts`), password-protected inspect/render options, and two-phase WebCrypto PAdES signing (`signPdfPadesWebCrypto`, `preparePadesSignature`, `ecdsaP1363ToDer`)
- **Standalone CLI (`sorane-pdf`)**: Enabled via `--features cli`

Zero dependency on XML parsers or browser PDF plugins.

## CLI Quick Start

```sh
cargo run --locked --features cli -- inspect document.pdf --json
cargo run --locked --features cli -- inspect encrypted.pdf --password secret --json
cargo run --locked --features cli -- render document.pdf --format html --out preview.html
cargo run --locked --features cli -- render encrypted.pdf --password secret --page 1 --format svg --out page1.svg
cargo run --locked --features cli -- audit untrusted.pdf --json
cargo run --locked --features cli -- disarm untrusted.pdf --strict --out clean.pdf
cargo run --locked --features cli -- verify signed.pdf --jp-public-preset --json
cargo run --locked --features cli -- embed invoice.pdf --attach jp-pint.xml --relationship alternative --out hybrid.pdf
```

## WebAssembly (`@sorane/pdf`)

```sh
node scripts/test-wasm-loader-security.mjs
wasm/build.sh ./dist/sorane-pdf-wasm
node scripts/test-pdf-wasm.mjs ./dist/sorane-pdf-wasm
node scripts/test-pdf-wasm.mjs ./dist/sorane-pdf-wasm --compact
```

See [wasm/README.md](wasm/README.md) for browser and Node.js usage examples, including encrypted PDF rendering and WebCrypto PAdES signing.

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release notes.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting and security boundaries.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
