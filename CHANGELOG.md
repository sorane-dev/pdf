# Changelog

All notable changes to `sorane-pdf` (and `@sorane/pdf`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.3] - 2027-01-02

### Security
- **XMP `/Metadata` XXE / XInclude / Encoding Hardening (#15)**: Added `PdfFindingCode::PdfUnsafeXmpMetadata` and `PdfXmlPayloadKind::XmpMetadata` to detect `<!DOCTYPE`, `<!ENTITY`, `xi:include`, unsafe attribute URIs, and UTF-7/UTF-32 encodings in PDF `/Metadata` streams, with CDR stripping (`CDR-PDF-XMP`) for referenced, inline, and orphaned `/Type /Metadata` streams.
- **SORANE-SEC-GL Supply-Chain & Wasm Hardening (#11, #12, #13)**: Added Security CI Triad (Gitleaks, zizmor, OSV-Scanner), CBOM policy validation (`docs/security/cbom.cdx.json`), fail-closed SHA-384 / Ed25519 + ML-DSA-87 manifest verification in `wasm/loader.mjs`, wired `scripts/test-wasm-loader-security.mjs` and `fuzz/` compile verification into CI, and bumped `wasm-bindgen` / `js-sys`.

### Added
- **Typed `@sorane/pdf` Wasm API**: Added `disarmPdf()` parsed helper in `wasm/loader.mjs` and strongly-typed TypeScript interfaces (`PdfSecurityAuditReport`, `PdfDisarmReport`, `PdfDisarmResult`, `TrustPresetInfo`, `PdfSignatureVerification`, and supporting types) in `wasm/loader.d.mts`, replacing `unknown` return types.
- **Executable Rustdoc Examples**: Added runnable doctests covering `inspect_pdf`, `render_pdf_page_svg`, `audit_pdf_security`, and `disarm_pdf`.

### Changed & Fixed
- **Architecture & Performance (#14, #16, #17)**:
  - Split `render.rs`, `audit.rs`, and `color.rs` into cohesive submodules (`render/{annotations,fonts,images,paint,png,state,stream,text}`, `audit/shadow`, `color/function`).
  - Fixed cached embedded glyph advance widths (`CachedGlyph` / `(seq, width)` caching), duplicate `/DSS /VRI` merging on repeated `append_pdf_dss`, and `PdfFunction::eval_into` zero-allocation evaluation.
  - Replaced bit-by-bit PNG CRC-32 with a 256-entry LUT, deduplicated shared PDF helpers into `src/util.rs` and `tests/common/mod.rs`, and removed unused direct dependencies (`base64`, `hex`, `time`).

## [0.2.2] - 2026-12-31

### Fixed
- **PAdES-LT Interoperability in Shadow Attack Detector**: Allowed standard ETSI EN 319 142-1 `/Catalog /Extensions` (`BaseVersion` / `ExtensionLevel` developer extension declarations) and `/ModDate`-only updates on the existing trailer `/Info` dictionary in `classify_post_signature_update`, fixing false positives on real-world FreePDF / Adobe / iText PAdES-LT incremental updates while keeping all non-LTV modifications fail-closed (`ContentModified`).

## [0.2.1] - 2026-12-31

### Security & Fixed
- **Decompression, Font & Image Bomb Hardening (PR #6, #8)**:
  - Replaced unbounded `stream.decompressed_content()` in PAdES `/DSS` extraction with `decompressed_content_with_limit(max_len)` and pre-clone uncompressed bounds checks.
  - Bounded Type 1 `callothersubr` argument allocation and `seac` recursion/step/path budgets.
  - Enforced `MAX_RASTER_PIXELS = 16_000_000` and `<= 8192` CCITT dimensions, hoisted blank row allocations, and downsampled large 1-bit masks/rasters prior to RGBA/PNG expansion.
  - Bounded `PageRenderer` `self.defs`, embedded font decompression, and per-page stream decompression with caching.
- **PDF Shadow Attack & Audit/CDR Hardening (PR #6, #8)**:
  - Replaced substring heuristics with structural `lopdf` object diffing (`classify_post_signature_update`) covering `/ObjStm` objects and failing closed to `ContentModified`.
  - Fixed inverted `options.max_bytes` clamp, fail-closed object/depth limits, indirect `/S` & UTF-16BE `/URI` handling, `data:`/`vbscript:`/`//` URI blocking, strict `/AF`/`/FileAttachment` stripping, and external stream `/F` detection (`PdfFindingCode::PdfExternalStream`) & CDR stripping.
  - Fixed release-mode panics (`i64::MIN / -1`, inverted `/Lab` `/Range`, non-ASCII `format_pdf_date`), XMP `O(N^2)` entity scanning, MCID text amplification, unchecked font/xref arithmetic, attachment filename validation, and unbounded CLI file reads.
- **Dependency Update**: Upgraded `sorane-trust` to `0.2.2`.

### Added
- Added `sanitize_attachment_filename` and `PdfEmbeddedFile::safe_filename()`.
- Added `deny.toml`, CI `security-gates` (`actionlint`, `cargo-deny`, `cargo-audit`), CodeQL, Dependabot, and standalone `fuzz/` targets.

## [0.2.0] - 2026-12-29

### Added

#### ISO PDF/A & PDF 1.4–2.0 Inspection & Decryption
- Automatic empty-password decryption for owner-restricted PDFs and explicit password APIs (`inspect_pdf_with_password`, `render_pdf_page_svg_with_password`, `render_pdf_pages_svg_with_password`) supporting RC4 (`V=1`/`V=2`), AES-128 (`V=4` / `AESV2`), legacy `R=5`, and PDF 2.0 AES-256 (`V=5` / `R=6` / `AESV3`), with `PdfInspection.decrypted`.
- Pure-Rust XMP metadata & ISO 19005 PDF/A-1/2/3/4 conformance extraction (`PdfAConformance`) and PDF/A-4 XMP-only document metadata fallback.
- Tagged PDF `/StructTreeRoot` parsing (`PdfStructureNode`, `/RoleMap`, `/Alt`, `/ActualText`, `/Lang`, `/Pg`, PDF 2.0 `/NS` namespaces) and MCID-based logical reading-order text reconstruction with `Artifact` exclusion and `Figure /Alt` inclusion (`PdfInspection.is_tagged`, `structure_tree`).
- `/Catalog /PageLabels` number-tree parsing (`PdfInspection.page_labels`), `/Catalog /Outlines` bookmarks (`PdfOutlineItem`), and document + PDF 2.0 per-page `/OutputIntents` (`PdfInspection.output_intents`).
- PDF 2.0 UTF-8 BOM (`0xEF 0xBB 0xBF`) text string decoding alongside UTF-16BE/LE and PDFDocEncoding.

#### Strict-CSP-Safe PDF-to-SVG & HTML Renderer
- **Fonts**: TrueType (`glyf`/`loca` simple & composite outlines), OpenType `CFF` & `CFF2` / Variable Fonts (`ItemVariationStore` default instance with `vsindex`/`blend` + `hmtx` advance widths), legacy Adobe Type 1 (`/FontFile` PFB/PFA `eexec` + CharString VM + Flex + `seac`), Type 3 (`/CharProcs`, `d0`/`d1`), and vertical writing fallback (`writing-mode="tb"`, vertical `TJ` run splitting).
- **Images & Color Spaces**: Pure-Rust JPEG2000 (`JPXDecode` via `hayro-jpeg2000`), `JBIG2Decode` (via `hayro-jbig2`), `ICCBased`, `CalGray`, `CalRGB`, `Lab`, `Separation`, `DeviceN`, `/SMask` + `/Matte` un-preblending, chained image filters, and inline images (`BI`/`ID`/`EI`).
- **Transparency, Shadings, Patterns & OCG**: PDF 1.4 Transparency Groups (`/Group /S /Transparency /I`), ExtGState `/SMask` (`/S /Alpha`, `/BC`, `/TR` `<feComponentTransfer>`), PDF 2.0 ExtGState keys (`/OP`, `/op`, `/OPM`, `/UseBlackPtComp`), Function & Mesh Shadings (Types 1, 4, 5, 6, 7 rasterized into Strict-CSP inline PNGs), enhanced Tiling Patterns (`/PatternType 1` with `BBox` clipping) & Shading Patterns (`/PatternType 2` with mesh/function shadings and `/ExtGState`), and Optional Content Groups (`/OCProperties`).
- **Annotations & AcroForm**: Interactive `/Link` SVG `<a>` overlays (internal `#pdf-page-N` and strict `https:`/`http:`/`mailto:` allowlist), `/AP /N` `/AcroForm /DR` & page `/Resources` fallback, `/F` `Hidden`/`NoView` flag filtering, and synthesized rendering for `/AP`-less annotations (`/Highlight`, `/Underline`, `/StrikeOut`, `/Square`, `/Circle`, `/FreeText`) and AcroForm `/Widget` fields (`/Tx` multiline/password, `/Btn` radio/checkbox/pushbutton, `/Ch` combo/listbox, `/MK`, `/DA`, `/Q`).

#### CLI & `@sorane/pdf` WebAssembly
- Added `--password <pw>` option and enriched metadata summary output to `sorane-pdf inspect` and `sorane-pdf render`.
- Added password-aware Wasm exports (`inspect_pdf_with_password_json`, `render_pdf_page_svg_with_password`, `render_pdf_pages_svg_with_password_json`, `render_pdf_pages_html_with_password`), `options.password` support in `wasm/loader.mjs`, and strongly-typed `PdfInspection` / `PdfStructureNode` / `PdfRenderedPage` TypeScript declarations in `wasm/loader.d.mts`.

## [0.1.0] - 2026-12-28

### Added
- Initial standalone `sorane-pdf` crate, `sorane-pdf` CLI, and `@sorane/pdf` WebAssembly package (`full` and `compact` variants): bounded PDF inspection, Strict-CSP SVG/HTML rendering (CFF 1.0, CCITT Group 4, Adobe-Japan1 CMap, Axial/Radial shadings, Indexed images), static security auditing, CDR disarming, PDF/A-3 hybrid `/AF` + XMP embedding, and PAdES-B-B/T/LT/LTA signing & verification.
