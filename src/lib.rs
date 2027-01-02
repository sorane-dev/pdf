// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room, `#![forbid(unsafe_code)]`, pure-Rust PDF 1.4–2.0 stack:
//! bounded metadata, XMP / PDF/A conformance, Tagged PDF structure tree & reading-order text,
//! AES-128/AES-256 / RC4 decryption, embedded file inspection, Strict-CSP-safe PDF-to-SVG rendering
//! (CFF 1.0, OpenType CFF2 / Variable Fonts, TrueType, Type 1, Type 3, JPEG2000 `JPXDecode`,
//! `JBIG2Decode`, CCITT Group 4, Adobe-Japan1 CMap, vertical writing, PDF 1.4 transparency groups,
//! Shading Types 1–7, Tiling/Shading Patterns, `/Link` overlays, and AcroForm widgets),
//! static PDF security auditing, PDF Content Disarm & Reconstruction (CDR),
//! and optional PAdES signature & RFC 3161 document timestamp signing/verification (`pades` feature).
//!
//! # Quick Start
//!
//! ```
//! use sorane_pdf::{
//!     PdfDisarmOptions, audit_pdf_security, disarm_pdf, inspect_pdf, render_pdf_page_svg,
//! };
//!
//! // Minimal valid single-page PDF 1.4 document.
//! let pdf: &[u8] = concat!(
//!     "%PDF-1.4\n",
//!     "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
//!     "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
//!     "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] >>\nendobj\n",
//!     "xref\n0 4\n",
//!     "0000000000 65535 f \n",
//!     "0000000009 00000 n \n",
//!     "0000000058 00000 n \n",
//!     "0000000115 00000 n \n",
//!     "trailer\n<< /Size 4 /Root 1 0 R >>\n",
//!     "startxref\n183\n%%EOF\n",
//! )
//! .as_bytes();
//!
//! let info = inspect_pdf(pdf)?;
//! assert_eq!(info.page_count, 1);
//!
//! let page = render_pdf_page_svg(pdf, 1)?;
//! assert!(page.svg.starts_with("<svg"));
//! assert!(!page.svg.contains("style="));
//!
//! let report = audit_pdf_security(pdf);
//! assert!(report.safe);
//!
//! let disarmed = disarm_pdf(pdf, &PdfDisarmOptions::strict())?;
//! assert!(disarmed.report.output_safe);
//! # Ok::<(), sorane_pdf::PdfError>(())
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod audit;
mod ccitt;
mod cff;
mod cmap;
mod color;
pub mod disarm;
pub mod embed;
pub mod error;
mod incremental;
pub mod inspect;
#[cfg(feature = "pades")]
pub mod pades;
#[cfg(feature = "pades")]
pub mod pades_sign;
pub mod render;
mod shading;
mod text;
mod ttf;
mod type1;
mod util;
#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
pub mod wasm;
#[doc(hidden)]
pub mod wasm_bridge;
mod xmp;

pub use audit::{
    PdfAuditOptions, PdfAuditSeverity, PdfFindingCode, PdfSecurityAuditReport, PdfSecurityFinding,
    PdfXmlPayload, PdfXmlPayloadKind, PostUpdateKind, audit_pdf_security,
    audit_pdf_security_with_options, classify_post_signature_bytes, is_pdf_bytes,
};
pub use disarm::{
    DisarmedPdf, PdfDisarmAction, PdfDisarmActionKind, PdfDisarmOptions, PdfDisarmReport,
    disarm_pdf,
};
pub use embed::{
    PdfAfRelationship, PdfAttachmentSpec, embed_pdf_a3_hybrid, embed_pdf_attachments, embed_pdf_xmp,
};
pub use error::PdfError;
pub use inspect::{
    PdfEmbeddedFile, PdfInspection, PdfOutlineItem, PdfStructureNode,
    inspect_and_render_first_page, inspect_pdf, inspect_pdf_with_password, render_pdf_page_svg,
    render_pdf_page_svg_with_password, render_pdf_pages_html, render_pdf_pages_svg,
    render_pdf_pages_svg_with_password, sanitize_attachment_filename,
};
#[cfg(feature = "pades")]
pub use pades::{
    MAX_PDF_SIGNATURE_INPUT_BYTES, PdfCoverage, PdfLtvInfo, PdfRevisionPostUpdate,
    PdfSignatureVerification, verify_pdf_signatures,
};
#[cfg(feature = "pades")]
pub use pades_sign::{
    PadesSignOptions, PdfDocTimestampOptions, PdfDssData, PdfVisibleSignature, PdfVriEntry,
    PreparedPadesSignature, PreparedPdfDocTimestamp, append_pdf_dss, prepare_pades_signature,
    prepare_pdf_doc_timestamp, sign_pdf_pades,
};
pub use render::PdfRenderedPage;
pub use xmp::PdfAConformance;
