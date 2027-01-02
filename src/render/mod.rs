// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust, zero-dependency PDF-to-SVG page renderer built directly on `lopdf`.
//!
//! Interprets PDF page content streams (graphics state stack, affine CTM transforms,
//! RGB/Gray/CMYK colors, lines/rectangles/cubic Bézier paths, clipping paths, text state
//! with font encoding / ToUnicode CMap decoding, Form XObjects, and JPEG / FlateDecode
//! Image XObjects) and emits Strict-CSP-safe standalone SVG pages with zero scripts and
//! zero external network or plugin dependencies.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    sync::Arc,
};

use lopdf::{Dictionary, Document, Object, ObjectId, Stream, content::Content};
use serde::{Deserialize, Serialize};

use super::{
    ccitt::{CcittParams, decode_ccitt_to_1bit},
    cff::CffFont,
    cmap::FontTextDecoder,
    color::{
        PdfColorSpace, PdfFunction, cmyk_to_srgb, color_space_from_icc_bytes, resolve_color_space,
        resolve_default_device_cs, unit_to_u8,
    },
    shading::{rasterize_mesh_or_function_shading, sample_shading_stops},
    ttf::{TtfFont, extract_opentype_cff, extract_opentype_cff2},
    type1::Type1Font,
};
use crate::util::{Mat, decode_pdf_text_string, escape_xml, obj_f64};

const MAX_PAGE_CONTENT_BYTES: usize = 8 * 1024 * 1024;
const MAX_PAGE_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
const MAX_IMAGE_BYTES: usize = 24 * 1024 * 1024;
const MAX_RASTER_PIXELS: usize = 16_000_000;
const MAX_EMBEDDED_FONT_BYTES: usize = 8 * 1024 * 1024;
const MAX_TOTAL_EMBEDDED_FONT_BYTES: usize = 32 * 1024 * 1024;
const MAX_CID_TO_GID_BYTES: usize = 131_072;
const MAX_OPS_PER_PAGE: usize = 150_000;
const MAX_FORM_DEPTH: usize = 8;
const MAX_RENDER_PAGES: usize = 64;
const MAX_SVG_BYTES: usize = 4 * 1024 * 1024;
const MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE: u32 = 1600;
const MAX_ANNOTS_PER_PAGE: usize = 512;

mod annotations;
mod fonts;
mod images;
mod paint;
mod png;
mod state;
mod stream;
mod text;

pub(crate) use annotations::page_geometry;
use annotations::*;
use fonts::*;
use images::*;
use png::*;
use state::*;
use stream::*;

/// A single PDF page rendered to Strict-CSP-safe vector SVG.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdfRenderedPage {
    /// 1-based page number.
    pub page_number: u32,
    /// Page width in PDF points (1/72 inch).
    pub width_pt: f64,
    /// Page height in PDF points (1/72 inch).
    pub height_pt: f64,
    /// Standalone Strict-CSP-safe `<svg>...</svg>` document.
    pub svg: String,
    /// Non-fatal rendering diagnostics (e.g. unsupported shading or exotic image filter).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

/// Render up to `max_pages` (capped at 64) of a loaded `lopdf::Document` to standalone SVGs.
pub(crate) fn render_document_pages_svg(doc: &Document, max_pages: usize) -> Vec<PdfRenderedPage> {
    let cap = max_pages.clamp(1, MAX_RENDER_PAGES);
    let all_pages = doc.get_pages();
    let page_id_to_num: BTreeMap<ObjectId, u32> =
        all_pages.iter().map(|(&num, &id)| (id, num)).collect();
    let pages: Vec<(u32, ObjectId)> = all_pages.into_iter().take(cap).collect();
    let page_fonts: Vec<BTreeMap<Vec<u8>, FontInfo<'_>>> = pages
        .iter()
        .map(|&(_, page_id)| build_font_map_for_page(doc, page_id))
        .collect();
    let font_buffers = load_embedded_font_buffers_for_pages(doc, &pages, &page_fonts);
    let embedded_fonts = parse_embedded_fonts(&font_buffers);
    let ocg = OcgState::from_document(doc);

    let mut out = Vec::with_capacity(pages.len());
    for ((page_num, page_id), fonts) in pages.into_iter().zip(page_fonts.iter()) {
        if let Some(rendered) = render_page_with_cache(
            doc,
            page_num,
            page_id,
            fonts,
            &embedded_fonts,
            &ocg,
            &page_id_to_num,
        ) {
            out.push(rendered);
        }
    }
    out
}

/// Render a single 1-based page from a loaded `lopdf::Document` to a standalone SVG.
pub(crate) fn render_single_page(
    doc: &Document,
    page_num: u32,
    page_id: ObjectId,
) -> Option<PdfRenderedPage> {
    let page_id_to_num: BTreeMap<ObjectId, u32> = doc
        .get_pages()
        .into_iter()
        .map(|(num, id)| (id, num))
        .collect();
    let fonts = build_font_map_for_page(doc, page_id);
    let font_list = [fonts];
    let pages = [(page_num, page_id)];
    let font_buffers = load_embedded_font_buffers_for_pages(doc, &pages, &font_list);
    let embedded_fonts = parse_embedded_fonts(&font_buffers);
    let ocg = OcgState::from_document(doc);
    render_page_with_cache(
        doc,
        page_num,
        page_id,
        &font_list[0],
        &embedded_fonts,
        &ocg,
        &page_id_to_num,
    )
}

fn render_page_with_cache<'a, 'c>(
    doc: &'a Document,
    page_num: u32,
    page_id: ObjectId,
    fonts: &BTreeMap<Vec<u8>, FontInfo<'a>>,
    embedded_fonts: &'c BTreeMap<ObjectId, EmbeddedFont<'c>>,
    ocg: &'c OcgState,
    page_id_to_num: &BTreeMap<ObjectId, u32>,
) -> Option<PdfRenderedPage> {
    let geom = page_geometry(doc, page_id);
    let content_bytes = doc
        .get_page_content_with_limit(page_id, MAX_PAGE_CONTENT_BYTES)
        .unwrap_or_default();
    let (res_dict, res_ids) = doc
        .get_page_resources(page_id)
        .unwrap_or((None, Vec::new()));
    let res_dict = res_dict.or_else(|| {
        res_ids
            .into_iter()
            .find_map(|id| doc.get_dictionary(id).ok())
    });

    let root_fonts = FontScope::root(fonts);
    let mut renderer = PageRenderer::new(doc, embedded_fonts, ocg, geom, res_dict);
    renderer.run_stream(&content_bytes, res_dict, root_fonts, 0);
    renderer.render_page_annotations(page_id, res_dict, root_fonts, page_id_to_num);
    Some(renderer.finish(page_num))
}
