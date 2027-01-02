# `@sorane/pdf`

Clean-room, `#![forbid(unsafe_code)]`, pure-Rust PDF 1.4–2.0 stack compiled to WebAssembly (`wasm32-unknown-unknown`):

- **Inspect**: PDF metadata, PDF/A-1/2/3/4 XMP conformance, Tagged PDF `/StructTreeRoot` & MCID reading-order text, `/PageLabels`, `/Outlines`, `/OutputIntents`, embedded file discovery, and automatic/explicit RC4 & AES-128/256 decryption (`inspectPdf`).
- **Render**: Strict-CSP-safe PDF-to-SVG & HTML rendering — CFF 1.0, OpenType CFF2 / Variable Fonts, TrueType, Type 1, Type 3, JPEG2000 (`JPXDecode`), `JBIG2Decode`, CCITT Group 4 fax, Adobe-Japan1 CMap, vertical writing, PDF 1.4 transparency groups, Shading Types 1–7, Tiling/Shading Patterns, `/Link` overlays, `/AP` annotations, and AcroForm widgets (`renderPdfPageSvg`, `renderPdfPagesSvg`, `renderPdfPagesHtml`).
- **Audit & CDR**: Static security audit for `/JavaScript`, active actions, `/XFA`, unsafe `/Metadata` XMP streams, external streams/URIs, embedded files, and PDF Shadow Attacks (`auditPdfSecurity`), plus Content Disarm & Reconstruction (`disarmPdf`, `disarmPdfJson`, `disarmPdfBytes`).
- **PDF/A-3 Hybrid**: Incremental `/AF` Associated Files and uncompressed `/Metadata` XMP embedding (`embedPdfAttachment`, `embedPdfXmp`, `embedPdfA3Hybrid`).
- **PAdES B-B / B-T / B-LT / B-LTA (`full` variant)**:
  - Offline signature, ByteRange, CMS/CAdES, RFC 3161 DocTimeStamp, and certificate path verification (`verifyPdfSignatures`, `trustPresets`).
  - Two-phase Sans-IO signing for browser **WebCrypto**, HSM, or Cloud KMS (`preparePadesSignature`, `signPdfPadesWebCrypto`, `ecdsaP1363ToDer`).
  - Incremental `/DSS` embedding (`appendPdfDss`) and `ETSI.RFC3161` Document TimeStamp preparation (`preparePdfDocTimestamp`).

## Variants

- **`full` (default)**: Includes PAdES verification & signing (`pades`) and bundled Japanese public-document CA trust presets (`jp-trust-anchors`).
- **`compact`**: Inspect, Strict-CSP SVG/HTML rendering, security audit, CDR, and PDF/A-3 embedding without crypto/X.509 dependencies.

## Quick Example (Inspecting & Rendering Encrypted / Tagged PDFs)

```js
import { inspectPdf, renderPdfPageSvg } from "@sorane/pdf";

const info = await inspectPdf(pdfBytes, { password: "optional-user-password" });
console.log(info.pdfa_conformance?.label, info.is_tagged, info.page_labels);

// Render page 1 as Strict-CSP-safe SVG (zero inline style= attributes)
const svg = await renderPdfPageSvg(pdfBytes, 1, { password: "optional-user-password" });
```

## Quick Example (Browser WebCrypto PAdES Signing)

```js
import {
  renderPdfPageSvg,
  signPdfPadesWebCrypto,
  verifyPdfSignatures,
} from "@sorane/pdf";

// Sign a PDF using a non-extractable WebCrypto ECDSA P-256 key
const signedPdf = await signPdfPadesWebCrypto(pdfBytes, {
  privateKey,
  signerCertDer,
  signOptions: {
    signer_name: "Alice Example",
    reason: "Contract Approval",
    location: "Tokyo, JP",
    visible_signature: {
      page_number: 1,
      rect: [36, 36, 250, 108],
      title: "Digitally Signed",
    },
  },
});

const [verification] = await verifyPdfSignatures(signedPdf);
console.log(verification.check.status, verification.pades_ltv?.profile);

// Render page 1 (including the visible signature stamp) as Strict-CSP-safe SVG
const svg = await renderPdfPageSvg(signedPdf, 1);
```
