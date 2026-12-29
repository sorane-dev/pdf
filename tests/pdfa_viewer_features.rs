// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests covering ISO PDF/A & ISO 32000-1/2 viewer capabilities:
//! - Stage 1: Page `/Rotate` (including inheritance), `/CropBox` ∩ `/MediaBox`, `/UserUnit`,
//!   nested clipping intersection, Form XObject `/BBox` clipping, Annotation `/AP /N`
//!   Matrix-before-Rect transform + `/Rect` clip, and recursive embedded font collection.
//! - Stage 2: Color spaces (`cs`/`CS`, `/DefaultRGB`, `/CalRGB`, `/Lab`, `/Separation` with
//!   Type 4 PostScript `/TintTransform`), Tiling & Shading Patterns, `ExtGState /BM`
//!   Strict-CSP blend-mode classes, affine-transformed images, `/SMask` & `/Mask`, chained
//!   filters, and Inline Images (`BI`/`ID`/`EI`).
//! - Stage 3: Pure-Rust TrueType (`/FontFile2`, `CIDFontType2` + `/CIDToGIDMap` stream)
//!   vector outlines + searchable invisible `<text>` overlay, simple font `/FirstChar`/`/Widths`,
//!   and Text Rendering Modes (`Tr` 0..7).
//! - Stage 4: OCG / Layers (`/OCProperties`, `BDC /OC`, XObject `/OC`, Annotation `/OC`),
//!   Tagged PDF `/ActualText` extraction, XMP `PdfAConformance` & PDF/A-4 metadata fallback,
//!   `/Lang`, `/OutputIntents`, `/Outlines`, `/AFRelationship`, and HTML viewer chrome.

use lopdf::{
    Dictionary, Document, Object, Stream, StringFormat,
    content::{Content, Operation},
};
use sorane_pdf::{inspect_pdf, render_pdf_page_svg, render_pdf_pages_html};

/// Build a minimal valid TrueType font binary with 2 glyphs:
/// GID 0 (`.notdef` empty) and GID 1 (triangle for `'A'`, width 650/1000).
fn build_minimal_test_ttf() -> Vec<u8> {
    let mut head = vec![0u8; 54];
    head[18..20].copy_from_slice(&1000u16.to_be_bytes());
    head[50..52].copy_from_slice(&1i16.to_be_bytes());

    let mut maxp = vec![0u8; 6];
    maxp[0..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x00]);
    maxp[4..6].copy_from_slice(&2u16.to_be_bytes());

    let mut hhea = vec![0u8; 36];
    hhea[34..36].copy_from_slice(&2u16.to_be_bytes());

    let mut hmtx = Vec::new();
    hmtx.extend_from_slice(&500u16.to_be_bytes());
    hmtx.extend_from_slice(&0i16.to_be_bytes());
    hmtx.extend_from_slice(&650u16.to_be_bytes());
    hmtx.extend_from_slice(&0i16.to_be_bytes());

    let mut glyf = Vec::new();
    glyf.extend_from_slice(&1i16.to_be_bytes());
    glyf.extend_from_slice(&0i16.to_be_bytes());
    glyf.extend_from_slice(&0i16.to_be_bytes());
    glyf.extend_from_slice(&600i16.to_be_bytes());
    glyf.extend_from_slice(&700i16.to_be_bytes());
    glyf.extend_from_slice(&2u16.to_be_bytes());
    glyf.extend_from_slice(&0u16.to_be_bytes());
    glyf.extend_from_slice(&[0x01, 0x01, 0x01]);
    glyf.extend_from_slice(&0i16.to_be_bytes());
    glyf.extend_from_slice(&300i16.to_be_bytes());
    glyf.extend_from_slice(&300i16.to_be_bytes());
    glyf.extend_from_slice(&0i16.to_be_bytes());
    glyf.extend_from_slice(&700i16.to_be_bytes());
    glyf.extend_from_slice(&(-700i16).to_be_bytes());
    while !glyf.len().is_multiple_of(4) {
        glyf.push(0);
    }

    let mut loca = Vec::new();
    loca.extend_from_slice(&0u32.to_be_bytes());
    loca.extend_from_slice(&0u32.to_be_bytes());
    loca.extend_from_slice(&(glyf.len() as u32).to_be_bytes());

    let mut cmap = Vec::new();
    cmap.extend_from_slice(&0u16.to_be_bytes());
    cmap.extend_from_slice(&1u16.to_be_bytes());
    cmap.extend_from_slice(&3u16.to_be_bytes());
    cmap.extend_from_slice(&1u16.to_be_bytes());
    cmap.extend_from_slice(&12u32.to_be_bytes());
    cmap.extend_from_slice(&4u16.to_be_bytes());
    cmap.extend_from_slice(&32u16.to_be_bytes());
    cmap.extend_from_slice(&0u16.to_be_bytes());
    cmap.extend_from_slice(&4u16.to_be_bytes());
    cmap.extend_from_slice(&4u16.to_be_bytes());
    cmap.extend_from_slice(&1u16.to_be_bytes());
    cmap.extend_from_slice(&0u16.to_be_bytes());
    cmap.extend_from_slice(&0x0041u16.to_be_bytes());
    cmap.extend_from_slice(&0xFFFFu16.to_be_bytes());
    cmap.extend_from_slice(&0u16.to_be_bytes());
    cmap.extend_from_slice(&0x0041u16.to_be_bytes());
    cmap.extend_from_slice(&0xFFFFu16.to_be_bytes());
    cmap.extend_from_slice(&(-0x0040i16).to_be_bytes());
    cmap.extend_from_slice(&1i16.to_be_bytes());
    cmap.extend_from_slice(&0u16.to_be_bytes());
    cmap.extend_from_slice(&0u16.to_be_bytes());

    let tables: [(&[u8; 4], &[u8]); 7] = [
        (b"cmap", &cmap),
        (b"glyf", &glyf),
        (b"head", &head),
        (b"hhea", &hhea),
        (b"hmtx", &hmtx),
        (b"loca", &loca),
        (b"maxp", &maxp),
    ];
    let mut out = Vec::new();
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
    out.extend_from_slice(&(tables.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());

    let mut offset = 12 + tables.len() * 16;
    for (tag, payload) in &tables {
        out.extend_from_slice(*tag);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&(offset as u32).to_be_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        offset += (payload.len() + 3) & !3;
    }
    for (_, payload) in &tables {
        out.extend_from_slice(payload);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }
    out
}

fn save_doc(doc: &mut Document) -> Vec<u8> {
    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save PDF");
    out
}

fn build_single_page_pdf(resources: Dictionary, ops: Vec<Operation>) -> Vec<u8> {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let resources_id = doc.add_object(resources);
    let content = Content { operations: ops };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
        ),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    save_doc(&mut doc)
}

#[test]
fn stage1_page_geometry_rotate_cropbox_and_user_unit() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let content = Content {
        operations: vec![
            Operation::new("rg", vec![1.0.into(), 0.0.into(), 0.0.into()]),
            Operation::new("re", vec![10.into(), 20.into(), 30.into(), 10.into()]),
            Operation::new("f", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    // MediaBox is 200x100, CropBox clips to [10, 10, 110, 60] (100x50),
    // inherited Rotate=90 swaps to 50x100, and UserUnit=2.0 scales to 100x200 pt.
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
        ),
        (
            "CropBox",
            Object::Array(vec![10.into(), 10.into(), 110.into(), 60.into()]),
        ),
        ("UserUnit", Object::Real(2.0)),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
            ("Rotate", Object::Integer(90)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let pdf = save_doc(&mut doc);

    let page = render_pdf_page_svg(&pdf, 1).expect("render rotated page");
    assert!((page.width_pt - 100.0).abs() < 0.01, "w={}", page.width_pt);
    assert!(
        (page.height_pt - 200.0).abs() < 0.01,
        "h={}",
        page.height_pt
    );
    assert!(page.svg.contains(r#"viewBox="0 0 50.00 100.00""#));
    assert!(page.svg.contains(r#"width="100.00" height="200.00""#));
    assert!(!page.svg.contains("style="));

    let inspection = inspect_pdf(&pdf).expect("inspect rotated page");
    assert_eq!(inspection.page_sizes_mm.len(), 1);
    let (w_mm, h_mm) = inspection.page_sizes_mm[0];
    assert!((w_mm - 100.0 * 25.4 / 72.0).abs() < 0.2, "w_mm={w_mm}");
    assert!((h_mm - 200.0 * 25.4 / 72.0).abs() < 0.2, "h_mm={h_mm}");
}

#[test]
fn stage1_nested_clipping_and_form_xobject_bbox_clipping() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    let form_content = Content {
        operations: vec![
            Operation::new("rg", vec![0.0.into(), 0.5.into(), 1.0.into()]),
            Operation::new("re", vec![0.into(), 0.into(), 80.into(), 80.into()]),
            Operation::new("f", vec![]),
        ],
    };
    let form_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Form".to_vec())),
            (
                "BBox",
                Object::Array(vec![0.into(), 0.into(), 40.into(), 40.into()]),
            ),
        ]),
        form_content.encode().unwrap(),
    ));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "XObject",
        Object::Dictionary(Dictionary::from_iter([("Fm1", Object::Reference(form_id))])),
    )]));
    let content = Content {
        operations: vec![
            Operation::new("q", vec![]),
            Operation::new("re", vec![0.into(), 0.into(), 150.into(), 90.into()]),
            Operation::new("W", vec![]),
            Operation::new("n", vec![]),
            Operation::new("re", vec![20.into(), 10.into(), 100.into(), 60.into()]),
            Operation::new("W*", vec![]),
            Operation::new("n", vec![]),
            Operation::new("Do", vec![Object::Name(b"Fm1".to_vec())]),
            Operation::new("Q", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
        ),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let pdf = save_doc(&mut doc);

    let page = render_pdf_page_svg(&pdf, 1).expect("render nested clips");
    // Second clip must intersect first via clip-path="url(#cp1)".
    assert!(
        page.svg
            .contains(r#"<clipPath id="cp2" clip-path="url(#cp1)">"#),
        "svg={}",
        page.svg
    );
    // Form XObject BBox must add a third nested clipPath.
    assert!(
        page.svg
            .contains(r#"<clipPath id="cp3" clip-path="url(#cp2)">"#),
        "svg={}",
        page.svg
    );
    assert!(page.svg.contains(r#"clip-path="url(#cp3)""#));
    assert!(!page.svg.contains("style="));
}

#[test]
fn stage1_annotation_ap_matrix_before_rect_and_recursive_font_collection() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    let ttf_stream_id = doc.add_object(Stream::new(Dictionary::new(), build_minimal_test_ttf()));
    let font_desc_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"FontDescriptor".to_vec())),
        ("FontName", Object::Name(b"TestStampTTF".to_vec())),
        ("FontFile2", Object::Reference(ttf_stream_id)),
    ]));
    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"TrueType".to_vec())),
        ("BaseFont", Object::Name(b"TestStampTTF".to_vec())),
        ("FontDescriptor", Object::Reference(font_desc_id)),
        ("FirstChar", Object::Integer(65)),
        ("LastChar", Object::Integer(65)),
        ("Widths", Object::Array(vec![Object::Integer(650)])),
    ]));

    let ap_content = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec![Object::Name(b"F1".to_vec()), 12.into()]),
            Operation::new("Td", vec![2.into(), 5.into()]),
            Operation::new(
                "Tj",
                vec![Object::String(b"A".to_vec(), StringFormat::Literal)],
            ),
            Operation::new("ET", vec![]),
        ],
    };
    let ap_resources = Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
    )]);
    // 90-degree rotated appearance stream (BBox 0..20 x 0..40, Matrix [0 1 -1 0 40 0])
    // transformed BBox is [0, 0, 40, 20], mapped into Rect [20, 30, 100, 70] (80x40).
    let ap_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Form".to_vec())),
            (
                "BBox",
                Object::Array(vec![0.into(), 0.into(), 20.into(), 40.into()]),
            ),
            (
                "Matrix",
                Object::Array(vec![
                    0.into(),
                    1.into(),
                    (-1).into(),
                    0.into(),
                    40.into(),
                    0.into(),
                ]),
            ),
            ("Resources", Object::Dictionary(ap_resources)),
        ]),
        ap_content.encode().unwrap(),
    ));
    let annot_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Stamp".to_vec())),
        (
            "Rect",
            Object::Array(vec![20.into(), 30.into(), 100.into(), 70.into()]),
        ),
        (
            "AP",
            Object::Dictionary(Dictionary::from_iter([("N", Object::Reference(ap_id))])),
        ),
    ]));

    let content_id = doc.add_object(Stream::new(Dictionary::new(), Vec::new()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
        ),
        ("Contents", Object::Reference(content_id)),
        ("Annots", Object::Array(vec![Object::Reference(annot_id)])),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let pdf = save_doc(&mut doc);

    let page = render_pdf_page_svg(&pdf, 1).expect("render annotation AP");
    // Embedded TTF inside Annotation /AP /N must be recursively collected & rendered as vector glyph.
    assert!(
        page.svg.contains(r#"<path id="g0""#),
        "expected vector glyph from annotation AP: {}",
        page.svg
    );
    assert!(page.svg.contains(r##"<use href="#g0""##));
    // Annotation /Rect clipping path must be emitted.
    assert!(page.svg.contains(r#"<clipPath id="cp1">"#));
    assert!(!page.svg.contains("style="));
}

#[test]
fn stage2_separation_type4_ps_and_lab_calrgb_default_colorspaces() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    // PostScript Type 4 function: tint -> (0, tint*0.9, tint*0.8, 0) in DeviceCMYK
    let ps_func_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("FunctionType", Object::Integer(4)),
            ("Domain", Object::Array(vec![0.0.into(), 1.0.into()])),
            (
                "Range",
                Object::Array(vec![
                    0.0.into(),
                    1.0.into(),
                    0.0.into(),
                    1.0.into(),
                    0.0.into(),
                    1.0.into(),
                    0.0.into(),
                    1.0.into(),
                ]),
            ),
        ]),
        b"{ dup 0.9 mul exch 0.8 mul 0 exch 3 1 roll 0 4 1 roll }".to_vec(),
    ));
    let sep_cs = Object::Array(vec![
        Object::Name(b"Separation".to_vec()),
        Object::Name(b"SpotRed".to_vec()),
        Object::Name(b"DeviceCMYK".to_vec()),
        Object::Reference(ps_func_id),
    ]);
    let lab_cs = Object::Array(vec![
        Object::Name(b"Lab".to_vec()),
        Object::Dictionary(Dictionary::from_iter([(
            "WhitePoint",
            Object::Array(vec![0.9505.into(), 1.0.into(), 1.089.into()]),
        )])),
    ]);
    let default_rgb = Object::Array(vec![
        Object::Name(b"CalRGB".to_vec()),
        Object::Dictionary(Dictionary::from_iter([
            (
                "WhitePoint",
                Object::Array(vec![0.9505.into(), 1.0.into(), 1.089.into()]),
            ),
            (
                "Gamma",
                Object::Array(vec![2.2.into(), 2.2.into(), 2.2.into()]),
            ),
        ])),
    ]);
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "ColorSpace",
        Object::Dictionary(Dictionary::from_iter([
            ("CS_Spot", sep_cs),
            ("CS_Lab", lab_cs),
            ("DefaultRGB", default_rgb),
        ])),
    )]));

    let content = Content {
        operations: vec![
            // Spot red via Separation + Type 4 PostScript tint transform (tint=1.0 -> rgb(255,25,51))
            Operation::new("cs", vec![Object::Name(b"CS_Spot".to_vec())]),
            Operation::new("scn", vec![1.0.into()]),
            Operation::new("re", vec![0.into(), 0.into(), 50.into(), 50.into()]),
            Operation::new("f", vec![]),
            // Lab white (L=100, a=0, b=0 -> rgb(255,255,255))
            Operation::new("cs", vec![Object::Name(b"CS_Lab".to_vec())]),
            Operation::new("scn", vec![100.0.into(), 0.0.into(), 0.0.into()]),
            Operation::new("re", vec![60.into(), 0.into(), 50.into(), 50.into()]),
            Operation::new("f", vec![]),
            // DeviceRGB routed through /DefaultRGB (CalRGB)
            Operation::new("rg", vec![0.0.into(), 1.0.into(), 0.0.into()]),
            Operation::new("re", vec![120.into(), 0.into(), 50.into(), 50.into()]),
            Operation::new("f", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
        ),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let pdf = save_doc(&mut doc);

    let page = render_pdf_page_svg(&pdf, 1).expect("render color spaces");
    assert!(
        page.svg.contains(r#"fill="rgb(255,51,25)""#),
        "expected Separation spot color, got: {}",
        page.svg
    );
    assert!(
        page.svg.contains(r#"fill="rgb(255,255,255)""#),
        "expected Lab white, got: {}",
        page.svg
    );
    assert!(!page.svg.contains("style="));
}

#[test]
fn stage2_tiling_pattern_and_blend_mode_strict_csp_html() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    let pat_content = Content {
        operations: vec![
            Operation::new("rg", vec![0.0.into(), 0.4.into(), 0.8.into()]),
            Operation::new("re", vec![0.into(), 0.into(), 5.into(), 5.into()]),
            Operation::new("f", vec![]),
        ],
    };
    let pat_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"Pattern".to_vec())),
            ("PatternType", Object::Integer(1)),
            ("PaintType", Object::Integer(1)),
            ("TilingType", Object::Integer(1)),
            (
                "BBox",
                Object::Array(vec![0.into(), 0.into(), 10.into(), 10.into()]),
            ),
            ("XStep", Object::Real(10.0)),
            ("YStep", Object::Real(10.0)),
        ]),
        pat_content.encode().unwrap(),
    ));

    let gs_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"ExtGState".to_vec())),
        ("BM", Object::Name(b"Multiply".to_vec())),
        ("ca", Object::Real(0.75)),
    ]));

    let resources_id = doc.add_object(Dictionary::from_iter([
        (
            "Pattern",
            Object::Dictionary(Dictionary::from_iter([("P1", Object::Reference(pat_id))])),
        ),
        (
            "ExtGState",
            Object::Dictionary(Dictionary::from_iter([("GS1", Object::Reference(gs_id))])),
        ),
    ]));
    let content = Content {
        operations: vec![
            Operation::new("gs", vec![Object::Name(b"GS1".to_vec())]),
            Operation::new("cs", vec![Object::Name(b"Pattern".to_vec())]),
            Operation::new("scn", vec![Object::Name(b"P1".to_vec())]),
            Operation::new("re", vec![10.into(), 10.into(), 80.into(), 60.into()]),
            Operation::new("f", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
        ),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let pdf = save_doc(&mut doc);

    let page = render_pdf_page_svg(&pdf, 1).expect("render pattern + blend mode");
    assert!(
        page.svg.contains(r#"<pattern id="pat1""#),
        "svg={}",
        page.svg
    );
    assert!(page.svg.contains(r#"fill="url(#pat1)""#));
    assert!(page.svg.contains(r#"class="bm-multiply""#));
    assert!(
        !page.svg.contains("style="),
        "SVG must remain Strict-CSP safe"
    );

    let inspection = inspect_pdf(&pdf).expect("inspect pattern + blend mode");
    let html = render_pdf_pages_html(&inspection, std::slice::from_ref(&page));
    assert!(html.contains(".bm-multiply{mix-blend-mode:multiply;}"));
}

#[test]
fn stage2_rotated_image_smask_chained_filters_and_inline_image() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    // 2x1 RGB image encoded via ASCIIHexDecode -> FlateDecode (chained filters) + 2x1 /SMask
    let raw_rgb = vec![255, 0, 0, 0, 255, 0];
    let zlib_rgb = miniz_oxide::deflate::compress_to_vec_zlib(&raw_rgb, 6);
    let hex_encoded: String = zlib_rgb.iter().map(|b| format!("{b:02X}")).collect();
    let smask_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Image".to_vec())),
            ("Width", Object::Integer(2)),
            ("Height", Object::Integer(1)),
            ("ColorSpace", Object::Name(b"DeviceGray".to_vec())),
            ("BitsPerComponent", Object::Integer(8)),
        ]),
        vec![255, 128],
    ));
    let img_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Image".to_vec())),
            ("Width", Object::Integer(2)),
            ("Height", Object::Integer(1)),
            ("ColorSpace", Object::Name(b"DeviceRGB".to_vec())),
            ("BitsPerComponent", Object::Integer(8)),
            (
                "Filter",
                Object::Array(vec![
                    Object::Name(b"ASCIIHexDecode".to_vec()),
                    Object::Name(b"FlateDecode".to_vec()),
                ]),
            ),
            ("SMask", Object::Reference(smask_id)),
        ]),
        format!("{hex_encoded}>").into_bytes(),
    ));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "XObject",
        Object::Dictionary(Dictionary::from_iter([("Im1", Object::Reference(img_id))])),
    )]));

    // Draw Im1 under a rotated CTM (45 deg scaled), plus a 2x1 Inline Image (BI ... ID ... EI).
    let inline_img = Stream::new(
        Dictionary::from_iter([
            ("W", Object::Integer(2)),
            ("H", Object::Integer(1)),
            ("CS", Object::Name(b"RGB".to_vec())),
            ("BPC", Object::Integer(8)),
        ]),
        vec![0, 0, 255, 255, 255, 0],
    );
    let content = Content {
        operations: vec![
            Operation::new("q", vec![]),
            Operation::new(
                "cm",
                vec![
                    20.0.into(),
                    10.0.into(),
                    (-10.0).into(),
                    20.0.into(),
                    40.0.into(),
                    30.0.into(),
                ],
            ),
            Operation::new("Do", vec![Object::Name(b"Im1".to_vec())]),
            Operation::new("Q", vec![]),
            Operation::new("q", vec![]),
            Operation::new(
                "cm",
                vec![
                    10.0.into(),
                    0.0.into(),
                    0.0.into(),
                    10.0.into(),
                    120.0.into(),
                    20.0.into(),
                ],
            ),
            Operation::new("BI", vec![Object::Stream(inline_img)]),
            Operation::new("Q", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
        ),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let pdf = save_doc(&mut doc);

    let page = render_pdf_page_svg(&pdf, 1).expect("render images");
    assert_eq!(
        page.svg.matches("data:image/png;base64,").count(),
        2,
        "expected both XObject RGBA PNG and Inline Image PNG: {}",
        page.svg
    );
    assert!(
        page.svg.contains(r#"transform="matrix("#),
        "rotated image must emit SVG matrix transform: {}",
        page.svg
    );
    assert!(page.diagnostics.is_empty(), "diags={:?}", page.diagnostics);
    assert!(!page.svg.contains("style="));
}

#[test]
fn stage3_truetype_simple_and_cidfonttype2_outlines_widths_and_text_modes() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    let ttf_id = doc.add_object(Stream::new(Dictionary::new(), build_minimal_test_ttf()));
    let desc_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"FontDescriptor".to_vec())),
        ("FontName", Object::Name(b"TestTT".to_vec())),
        ("FontFile2", Object::Reference(ttf_id)),
    ]));
    // CIDToGIDMap stream mapping CID 0 -> GID 0, CID 1 -> GID 1 (2 bytes big-endian each).
    let cid_to_gid_id =
        doc.add_object(Stream::new(Dictionary::new(), vec![0x00, 0x00, 0x00, 0x01]));
    let cid_font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"CIDFontType2".to_vec())),
        ("BaseFont", Object::Name(b"TestTT".to_vec())),
        ("FontDescriptor", Object::Reference(desc_id)),
        ("CIDToGIDMap", Object::Reference(cid_to_gid_id)),
        ("DW", Object::Integer(650)),
    ]));
    let type0_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type0".to_vec())),
        ("BaseFont", Object::Name(b"TestTT".to_vec())),
        ("Encoding", Object::Name(b"Identity-H".to_vec())),
        (
            "DescendantFonts",
            Object::Array(vec![Object::Reference(cid_font_id)]),
        ),
    ]));
    let simple_tt_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"TrueType".to_vec())),
        ("BaseFont", Object::Name(b"TestTT".to_vec())),
        ("FontDescriptor", Object::Reference(desc_id)),
        ("FirstChar", Object::Integer(65)),
        ("LastChar", Object::Integer(65)),
        ("Widths", Object::Array(vec![Object::Integer(650)])),
    ]));

    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([
            ("F_CID", Object::Reference(type0_id)),
            ("F_SIM", Object::Reference(simple_tt_id)),
        ])),
    )]));

    let content = Content {
        operations: vec![
            // Normal fill + searchable invisible text overlay via simple TrueType font
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec![Object::Name(b"F_SIM".to_vec()), 20.into()]),
            Operation::new("Td", vec![10.into(), 60.into()]),
            Operation::new(
                "Tj",
                vec![Object::String(b"A".to_vec(), StringFormat::Literal)],
            ),
            // Stroke-only (Tr 1) via CIDFontType2 + CIDToGIDMap (CID 1 = 0x0001)
            Operation::new("Tr", vec![1.into()]),
            Operation::new("Tf", vec![Object::Name(b"F_CID".to_vec()), 20.into()]),
            Operation::new("Td", vec![30.into(), 0.into()]),
            Operation::new(
                "Tj",
                vec![Object::String(vec![0x00, 0x01], StringFormat::Hexadecimal)],
            ),
            // Fill+Stroke (Tr 2)
            Operation::new("Tr", vec![2.into()]),
            Operation::new("Td", vec![30.into(), 0.into()]),
            Operation::new(
                "Tj",
                vec![Object::String(vec![0x00, 0x01], StringFormat::Hexadecimal)],
            ),
            Operation::new("ET", vec![]),
            // Clipping text mode (Tr 7) flushed at ET
            Operation::new("q", vec![]),
            Operation::new("BT", vec![]),
            Operation::new("Tr", vec![7.into()]),
            Operation::new("Tf", vec![Object::Name(b"F_SIM".to_vec()), 20.into()]),
            Operation::new("Td", vec![10.into(), 20.into()]),
            Operation::new(
                "Tj",
                vec![Object::String(b"A".to_vec(), StringFormat::Literal)],
            ),
            Operation::new("ET", vec![]),
            Operation::new("rg", vec![1.0.into(), 0.0.into(), 0.0.into()]),
            Operation::new("re", vec![0.into(), 0.into(), 200.into(), 100.into()]),
            Operation::new("f", vec![]),
            Operation::new("Q", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
        ),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let pdf = save_doc(&mut doc);

    let page = render_pdf_page_svg(&pdf, 1).expect("render TTF outlines & Tr modes");
    assert!(page.svg.contains(r#"<path id="g0""#), "svg={}", page.svg);
    // Invisible selectable text overlay for simple font 'A'
    assert!(
        page.svg
            .contains(r#"fill="none" fill-opacity="0" xml:space="preserve">A</text>"#),
        "expected searchable invisible text overlay: {}",
        page.svg
    );
    // Stroke-only (Tr 1): fill="none" stroke="..."
    assert!(
        page.svg.contains(r#"fill="none" stroke="rgb(0,0,0)""#),
        "expected Tr 1 stroked glyph: {}",
        page.svg
    );
    // Text clipping path (Tr 7) flushed at ET -> clipPath + applied to subsequent rect
    assert!(
        page.svg.contains(r#"<clipPath id="cp1">"#),
        "expected text clipPath from Tr 7: {}",
        page.svg
    );
    assert!(page.svg.contains(r#"clip-path="url(#cp1)""#));
    assert!(!page.svg.contains("style="));
}

#[test]
fn stage4_ocg_layers_hide_bdc_xobjects_and_annotations() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    let oc_visible = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"OCG".to_vec())),
        (
            "Name",
            Object::String(b"VisibleLayer".to_vec(), StringFormat::Literal),
        ),
    ]));
    let oc_hidden = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"OCG".to_vec())),
        (
            "Name",
            Object::String(b"HiddenLayer".to_vec(), StringFormat::Literal),
        ),
    ]));

    // Hidden Form XObject tagged with /OC
    let hidden_form = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Form".to_vec())),
            (
                "BBox",
                Object::Array(vec![0.into(), 0.into(), 20.into(), 20.into()]),
            ),
            ("OC", Object::Reference(oc_hidden)),
        ]),
        Content {
            operations: vec![
                Operation::new("rg", vec![0.0.into(), 0.0.into(), 1.0.into()]),
                Operation::new("re", vec![0.into(), 0.into(), 20.into(), 20.into()]),
                Operation::new("f", vec![]),
            ],
        }
        .encode()
        .unwrap(),
    ));

    // Hidden Annotation tagged with /OC
    let hidden_ap = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Form".to_vec())),
            (
                "BBox",
                Object::Array(vec![0.into(), 0.into(), 20.into(), 20.into()]),
            ),
        ]),
        Content {
            operations: vec![
                Operation::new("rg", vec![1.0.into(), 1.0.into(), 0.0.into()]),
                Operation::new("re", vec![0.into(), 0.into(), 20.into(), 20.into()]),
                Operation::new("f", vec![]),
            ],
        }
        .encode()
        .unwrap(),
    ));
    let hidden_annot = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Stamp".to_vec())),
        (
            "Rect",
            Object::Array(vec![100.into(), 10.into(), 140.into(), 50.into()]),
        ),
        ("OC", Object::Reference(oc_hidden)),
        (
            "AP",
            Object::Dictionary(Dictionary::from_iter([("N", Object::Reference(hidden_ap))])),
        ),
    ]));

    let resources_id = doc.add_object(Dictionary::from_iter([
        (
            "Properties",
            Object::Dictionary(Dictionary::from_iter([
                ("OC_VIS", Object::Reference(oc_visible)),
                ("OC_HID", Object::Reference(oc_hidden)),
            ])),
        ),
        (
            "XObject",
            Object::Dictionary(Dictionary::from_iter([(
                "FmHid",
                Object::Reference(hidden_form),
            )])),
        ),
    ]));

    let content = Content {
        operations: vec![
            // Visible layer: green rect rgb(0,255,0)
            Operation::new(
                "BDC",
                vec![
                    Object::Name(b"OC".to_vec()),
                    Object::Name(b"OC_VIS".to_vec()),
                ],
            ),
            Operation::new("rg", vec![0.0.into(), 1.0.into(), 0.0.into()]),
            Operation::new("re", vec![0.into(), 0.into(), 30.into(), 30.into()]),
            Operation::new("f", vec![]),
            Operation::new("EMC", vec![]),
            // Hidden layer: red rect rgb(255,0,0) must NOT appear
            Operation::new(
                "BDC",
                vec![
                    Object::Name(b"OC".to_vec()),
                    Object::Name(b"OC_HID".to_vec()),
                ],
            ),
            Operation::new("rg", vec![1.0.into(), 0.0.into(), 0.0.into()]),
            Operation::new("re", vec![40.into(), 0.into(), 30.into(), 30.into()]),
            Operation::new("f", vec![]),
            Operation::new("EMC", vec![]),
            // Hidden XObject (blue) must NOT appear
            Operation::new("Do", vec![Object::Name(b"FmHid".to_vec())]),
        ],
    };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
        ),
        ("Contents", Object::Reference(content_id)),
        (
            "Annots",
            Object::Array(vec![Object::Reference(hidden_annot)]),
        ),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
        (
            "OCProperties",
            Object::Dictionary(Dictionary::from_iter([
                (
                    "OCGs",
                    Object::Array(vec![
                        Object::Reference(oc_visible),
                        Object::Reference(oc_hidden),
                    ]),
                ),
                (
                    "D",
                    Object::Dictionary(Dictionary::from_iter([
                        ("BaseState", Object::Name(b"ON".to_vec())),
                        ("OFF", Object::Array(vec![Object::Reference(oc_hidden)])),
                    ])),
                ),
            ])),
        ),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let pdf = save_doc(&mut doc);

    let page = render_pdf_page_svg(&pdf, 1).expect("render OCG layers");
    assert!(
        page.svg.contains(r#"fill="rgb(0,255,0)""#),
        "visible OCG rect must render: {}",
        page.svg
    );
    assert!(
        !page.svg.contains(r#"fill="rgb(255,0,0)""#),
        "hidden BDC /OC rect must be omitted: {}",
        page.svg
    );
    assert!(
        !page.svg.contains(r#"fill="rgb(0,0,255)""#),
        "hidden XObject /OC must be omitted: {}",
        page.svg
    );
    assert!(
        !page.svg.contains(r#"fill="rgb(255,255,0)""#),
        "hidden Annotation /OC must be omitted: {}",
        page.svg
    );
}

#[test]
fn stage4_tagged_pdf_actual_text_replaces_glyph_run_without_duplication() {
    let font_dict = Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
    ]);
    let resources = Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([(
            "F1",
            Object::Dictionary(font_dict),
        )])),
    )]);
    let ops = vec![
        Operation::new("BT", vec![]),
        Operation::new("Tf", vec![Object::Name(b"F1".to_vec()), 12.into()]),
        Operation::new("Td", vec![10.into(), 50.into()]),
        Operation::new(
            "BDC",
            vec![
                Object::Name(b"Span".to_vec()),
                Object::Dictionary(Dictionary::from_iter([(
                    "ActualText",
                    Object::String(b"fi-ligature".to_vec(), StringFormat::Literal),
                )])),
            ],
        ),
        Operation::new(
            "Tj",
            vec![Object::String(b"RAW".to_vec(), StringFormat::Literal)],
        ),
        Operation::new("EMC", vec![]),
        Operation::new(
            "Tj",
            vec![Object::String(b" OK".to_vec(), StringFormat::Literal)],
        ),
        Operation::new("ET", vec![]),
    ];
    let pdf = build_single_page_pdf(resources, ops);
    let inspection = inspect_pdf(&pdf).expect("inspect ActualText");
    assert_eq!(inspection.page_texts.len(), 1);
    let text = &inspection.page_texts[0];
    assert!(
        text.contains("fi-ligature"),
        "expected ActualText replacement, got: {text:?}"
    );
    assert!(
        !text.contains("RAW"),
        "underlying glyphs inside ActualText span must not duplicate: {text:?}"
    );
    assert!(text.contains("OK"));
}

#[test]
fn stage4_pdfa4_xmp_metadata_outlines_output_intents_af_and_html_viewer() {
    let mut doc = Document::with_version("2.0");
    let pages_id = doc.new_object_id();

    let content_id = doc.add_object(Stream::new(Dictionary::new(), Vec::new()));
    let page1_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
        ),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page1_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );

    // XMP-only PDF/A-4F metadata (no /Info dictionary in trailer!)
    let xmp_xml = r#"<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about=""
    xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/"
    xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmlns:pdf="http://ns.adobe.com/pdf/1.3/"
    xmlns:xmp="http://ns.adobe.com/xap/1.0/"
    pdfaid:part="4"
    pdfaid:conformance="F"
    pdfaid:rev="2020"
    pdf:Producer="Sorane Archive Engine"
    xmp:CreatorTool="Sorane CLI">
   <dc:title><rdf:Alt><rdf:li xml:lang="x-default">Invoice 2026</rdf:li></rdf:Alt></dc:title>
   <dc:creator><rdf:Seq><rdf:li>Taro Yamada</rdf:li></rdf:Seq></dc:creator>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>"#;
    let metadata_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"Metadata".to_vec())),
            ("Subtype", Object::Name(b"XML".to_vec())),
        ]),
        xmp_xml.as_bytes().to_vec(),
    ));

    // Associated File (/AF) with /AFRelationship /Data
    let ef_stream_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"EmbeddedFile".to_vec())),
            ("Subtype", Object::Name(b"application#2Fjson".to_vec())),
        ]),
        br#"{"total":1000}"#.to_vec(),
    ));
    let filespec_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Filespec".to_vec())),
        (
            "F",
            Object::String(b"invoice.json".to_vec(), StringFormat::Literal),
        ),
        (
            "UF",
            Object::String(b"invoice.json".to_vec(), StringFormat::Literal),
        ),
        ("AFRelationship", Object::Name(b"Data".to_vec())),
        (
            "EF",
            Object::Dictionary(Dictionary::from_iter([(
                "F",
                Object::Reference(ef_stream_id),
            )])),
        ),
    ]));

    // Outline tree with 1 top-level item + 1 child pointing to page 1
    let outline_root_id = doc.new_object_id();
    let outline_parent_id = doc.new_object_id();
    let outline_child_id = doc.add_object(Dictionary::from_iter([
        (
            "Title",
            Object::String(b"Line Items".to_vec(), StringFormat::Literal),
        ),
        ("Parent", Object::Reference(outline_parent_id)),
        (
            "Dest",
            Object::Array(vec![
                Object::Reference(page1_id),
                Object::Name(b"Fit".to_vec()),
            ]),
        ),
    ]));
    doc.objects.insert(
        outline_parent_id,
        Object::Dictionary(Dictionary::from_iter([
            (
                "Title",
                Object::String(b"Summary".to_vec(), StringFormat::Literal),
            ),
            ("Parent", Object::Reference(outline_root_id)),
            ("First", Object::Reference(outline_child_id)),
            ("Last", Object::Reference(outline_child_id)),
            (
                "Dest",
                Object::Array(vec![
                    Object::Reference(page1_id),
                    Object::Name(b"Fit".to_vec()),
                ]),
            ),
        ])),
    );
    doc.objects.insert(
        outline_root_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Outlines".to_vec())),
            ("First", Object::Reference(outline_parent_id)),
            ("Last", Object::Reference(outline_parent_id)),
        ])),
    );

    let output_intent = Dictionary::from_iter([
        ("Type", Object::Name(b"OutputIntent".to_vec())),
        ("S", Object::Name(b"GTS_PDFA1".to_vec())),
        (
            "OutputConditionIdentifier",
            Object::String(b"sRGB IEC61966-2.1".to_vec(), StringFormat::Literal),
        ),
    ]);

    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
        (
            "Lang",
            Object::String(b"ja-JP".to_vec(), StringFormat::Literal),
        ),
        ("Metadata", Object::Reference(metadata_id)),
        ("AF", Object::Array(vec![Object::Reference(filespec_id)])),
        ("Outlines", Object::Reference(outline_root_id)),
        (
            "OutputIntents",
            Object::Array(vec![Object::Dictionary(output_intent)]),
        ),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let pdf = save_doc(&mut doc);

    let inspection = inspect_pdf(&pdf).expect("inspect PDF/A-4F");
    let pdfa = inspection
        .pdfa_conformance
        .as_ref()
        .expect("pdfa_conformance");
    assert_eq!(pdfa.part, 4);
    assert_eq!(pdfa.conformance.as_deref(), Some("F"));
    assert_eq!(pdfa.rev.as_deref(), Some("2020"));
    assert_eq!(pdfa.label, "PDF/A-4F");

    // Metadata populated from XMP fallback without /Info dict
    assert_eq!(inspection.title.as_deref(), Some("Invoice 2026"));
    assert_eq!(inspection.author.as_deref(), Some("Taro Yamada"));
    assert_eq!(
        inspection.producer.as_deref(),
        Some("Sorane Archive Engine")
    );
    assert_eq!(inspection.creator.as_deref(), Some("Sorane CLI"));
    assert_eq!(inspection.language.as_deref(), Some("ja-JP"));
    assert_eq!(
        inspection.output_intents,
        vec!["GTS_PDFA1 (sRGB IEC61966-2.1)"]
    );

    assert_eq!(inspection.outlines.len(), 1);
    assert_eq!(inspection.outlines[0].title, "Summary");
    assert_eq!(inspection.outlines[0].page_number, Some(1));
    assert_eq!(inspection.outlines[0].children.len(), 1);
    assert_eq!(inspection.outlines[0].children[0].title, "Line Items");
    assert_eq!(inspection.outlines[0].children[0].page_number, Some(1));

    assert_eq!(inspection.embedded_files.len(), 1);
    assert_eq!(
        inspection.embedded_files[0].af_relationship.as_deref(),
        Some("Data")
    );

    let page = render_pdf_page_svg(&pdf, 1).expect("render PDF/A-4F page");
    let html = render_pdf_pages_html(&inspection, std::slice::from_ref(&page));
    assert!(html.contains(r#"<html lang="ja-JP">"#));
    assert!(html.contains("PDF/A-4F"));
    assert!(html.contains(r##"href="#pdf-page-1""##));
    assert!(html.contains("Line Items"));
    assert!(html.contains("invoice.json"));
    assert!(html.contains("[Data]"));
}

/// Build a minimal valid ISO/IEC 15444-1 JPEG 2000 codestream (`.j2k`) with `comps` 8-bit
/// unsigned components (all zero-coded -> DC level-shifted to 128).
fn build_minimal_j2k(width: u32, height: u32, comps: u16) -> Vec<u8> {
    let mut out = Vec::new();
    // SOC
    out.extend_from_slice(&[0xFF, 0x4F]);
    // SIZ
    let lsiz: u16 = 38 + 3 * comps;
    out.extend_from_slice(&[0xFF, 0x51]);
    out.extend_from_slice(&lsiz.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // Rsiz
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // XOsiz
    out.extend_from_slice(&0u32.to_be_bytes()); // YOsiz
    out.extend_from_slice(&width.to_be_bytes()); // XTsiz
    out.extend_from_slice(&height.to_be_bytes()); // YTsiz
    out.extend_from_slice(&0u32.to_be_bytes()); // XTOsiz
    out.extend_from_slice(&0u32.to_be_bytes()); // YTOsiz
    out.extend_from_slice(&comps.to_be_bytes());
    for _ in 0..comps {
        out.extend_from_slice(&[7, 1, 1]); // 8-bit unsigned, XRsiz=1, YRsiz=1
    }
    // COD: LRCP, 1 layer, MCT=0, 0 decomp levels, 16x16 codeblocks, 5-3 reversible
    out.extend_from_slice(&[
        0xFF, 0x52, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x00, 0x01,
    ]);
    // QCD: no quantization, 2 guard bits, LL0 exponent = 8
    out.extend_from_slice(&[0xFF, 0x5C, 0x00, 0x04, 0x40, 0x40]);
    // SOT + SOD + `comps` empty packets (1 per component)
    let psot: u32 = 12 + 2 + u32::from(comps);
    out.extend_from_slice(&[0xFF, 0x90, 0x00, 0x0A, 0x00, 0x00]);
    out.extend_from_slice(&psot.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x01]);
    out.extend_from_slice(&[0xFF, 0x93]);
    out.resize(out.len() + usize::from(comps), 0x00);
    // EOC
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

/// Wrap a J2K codestream in a minimal JP2 container with `ihdr` + enumerated `colr` (sRGB=16).
fn wrap_j2k_as_jp2(j2k: &[u8], width: u32, height: u32, comps: u16, enum_cs: u32) -> Vec<u8> {
    let mut jp2 = Vec::new();
    // Signature box (`jP  `)
    jp2.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x0C, b'j', b'P', b' ', b' ', 0x0D, 0x0A, 0x87, 0x0A,
    ]);
    // File Type box (`ftyp`)
    jp2.extend_from_slice(&20u32.to_be_bytes());
    jp2.extend_from_slice(b"ftypjp2 ");
    jp2.extend_from_slice(&0u32.to_be_bytes());
    jp2.extend_from_slice(b"jp2 ");
    // Image Header (`ihdr`)
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&22u32.to_be_bytes());
    ihdr.extend_from_slice(b"ihdr");
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&comps.to_be_bytes());
    ihdr.extend_from_slice(&[7, 7, 0, 0]); // bpc=8 unsigned, C=7, UnkC=0, IPR=0
    // Colour Specification (`colr`, enumerated)
    let mut colr = Vec::new();
    colr.extend_from_slice(&15u32.to_be_bytes());
    colr.extend_from_slice(b"colr");
    colr.extend_from_slice(&[1, 0, 0]); // METH=1 (enumerated), PREC=0, APPROX=0
    colr.extend_from_slice(&enum_cs.to_be_bytes());
    // JP2 Header superbox (`jp2h`)
    let jp2h_len = (8 + ihdr.len() + colr.len()) as u32;
    jp2.extend_from_slice(&jp2h_len.to_be_bytes());
    jp2.extend_from_slice(b"jp2h");
    jp2.extend_from_slice(&ihdr);
    jp2.extend_from_slice(&colr);
    // Contiguous Codestream box (`jp2c`)
    let jp2c_len = (8 + j2k.len()) as u32;
    jp2.extend_from_slice(&jp2c_len.to_be_bytes());
    jp2.extend_from_slice(b"jp2c");
    jp2.extend_from_slice(j2k);
    jp2
}

#[test]
fn jpxdecode_jp2_container_chained_smask_and_cmyk_codestream() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    // 1. JP2 container (sRGB, /ColorSpace omitted per ISO 32000-1 §7.4.9)
    let rgb_j2k = build_minimal_j2k(2, 1, 3);
    let rgb_jp2 = wrap_j2k_as_jp2(&rgb_j2k, 2, 1, 3, 16);
    let img_jp2_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Image".to_vec())),
            ("Width", Object::Integer(2)),
            ("Height", Object::Integer(1)),
            ("Filter", Object::Name(b"JPXDecode".to_vec())),
        ]),
        rgb_jp2.clone(),
    ));

    // 2. Chained [/ASCIIHexDecode /JPXDecode] with /SMask -> RGBA PNG data URI
    let smask_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Image".to_vec())),
            ("Width", Object::Integer(2)),
            ("Height", Object::Integer(1)),
            ("ColorSpace", Object::Name(b"DeviceGray".to_vec())),
            ("BitsPerComponent", Object::Integer(8)),
        ]),
        vec![255, 64],
    ));
    let hex_jp2: String = rgb_jp2.iter().map(|b| format!("{b:02X}")).collect();
    let img_masked_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Image".to_vec())),
            ("Width", Object::Integer(2)),
            ("Height", Object::Integer(1)),
            (
                "Filter",
                Object::Array(vec![
                    Object::Name(b"ASCIIHexDecode".to_vec()),
                    Object::Name(b"JPXDecode".to_vec()),
                ]),
            ),
            ("SMask", Object::Reference(smask_id)),
        ]),
        format!("{hex_jp2}>").into_bytes(),
    ));

    // 3. Raw J2K codestream with explicit PDF /ColorSpace /DeviceCMYK (4 channels -> 128/255 each)
    let cmyk_j2k = build_minimal_j2k(2, 1, 4);
    let img_cmyk_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Image".to_vec())),
            ("Width", Object::Integer(2)),
            ("Height", Object::Integer(1)),
            ("ColorSpace", Object::Name(b"DeviceCMYK".to_vec())),
            ("Filter", Object::Name(b"JPXDecode".to_vec())),
        ]),
        cmyk_j2k,
    ));

    let resources_id = doc.add_object(Dictionary::from_iter([(
        "XObject",
        Object::Dictionary(Dictionary::from_iter([
            ("ImJp2", Object::Reference(img_jp2_id)),
            ("ImMask", Object::Reference(img_masked_id)),
            ("ImCmyk", Object::Reference(img_cmyk_id)),
        ])),
    )]));

    let content = Content {
        operations: vec![
            Operation::new("q", vec![]),
            Operation::new(
                "cm",
                vec![
                    40.into(),
                    0.into(),
                    0.into(),
                    20.into(),
                    10.into(),
                    60.into(),
                ],
            ),
            Operation::new("Do", vec![Object::Name(b"ImJp2".to_vec())]),
            Operation::new("Q", vec![]),
            Operation::new("q", vec![]),
            Operation::new(
                "cm",
                vec![
                    40.into(),
                    0.into(),
                    0.into(),
                    20.into(),
                    70.into(),
                    60.into(),
                ],
            ),
            Operation::new("Do", vec![Object::Name(b"ImMask".to_vec())]),
            Operation::new("Q", vec![]),
            Operation::new("q", vec![]),
            Operation::new(
                "cm",
                vec![
                    40.into(),
                    0.into(),
                    0.into(),
                    20.into(),
                    130.into(),
                    60.into(),
                ],
            ),
            Operation::new("Do", vec![Object::Name(b"ImCmyk".to_vec())]),
            Operation::new("Q", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
        ),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let pdf = save_doc(&mut doc);

    let page = render_pdf_page_svg(&pdf, 1).expect("render JPXDecode images");
    assert!(
        page.diagnostics.is_empty(),
        "JPXDecode must not fall back to placeholder: {:?}",
        page.diagnostics
    );
    // ImJp2 (solid sRGB 128,128,128)
    assert!(
        page.svg.contains(r#"fill="rgb(128,128,128)""#),
        "expected JP2 sRGB render: {}",
        page.svg
    );
    // ImMask (chained ASCIIHexDecode+JPXDecode + /SMask -> RGBA PNG data URI)
    assert!(
        page.svg.contains("data:image/png;base64,"),
        "expected RGBA PNG from masked JPXDecode: {}",
        page.svg
    );
    // ImCmyk (CMYK 0.502 each -> dark gray rgb(63,63,63) or rgb(64,64,64))
    assert!(
        page.svg.contains(r#"fill="rgb(63,63,63)""#)
            || page.svg.contains(r#"fill="rgb(64,64,64)""#),
        "expected CMYK J2K conversion: {}",
        page.svg
    );
    assert!(!page.svg.contains("style="));
}
