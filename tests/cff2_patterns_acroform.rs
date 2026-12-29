// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end tests for OpenType CFF2 / Variable Fonts, advanced Tiling & Shading Patterns,
//! and enhanced AcroForm Widget rendering.

use lopdf::{Dictionary, Document, Object, Stream, StringFormat};
use sorane_pdf::render_pdf_page_svg;

fn cff_encode_int(v: i32, out: &mut Vec<u8>) {
    if (-107..=107).contains(&v) {
        out.push((v + 139) as u8);
    } else if (-32768..=32767).contains(&v) {
        out.push(28);
        out.extend_from_slice(&(v as i16).to_be_bytes());
    } else {
        out.push(29);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn cff2_index(items: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(items.len() as u32).to_be_bytes());
    if items.is_empty() {
        return out;
    }
    let total: usize = items.iter().map(|s| s.len()).sum();
    let off_size: u8 = if total < 255 { 1 } else { 2 };
    out.push(off_size);
    let mut off = 1usize;
    for item in items {
        if off_size == 1 {
            out.push(off as u8);
        } else {
            out.extend_from_slice(&(off as u16).to_be_bytes());
        }
        off += item.len();
    }
    if off_size == 1 {
        out.push(off as u8);
    } else {
        out.extend_from_slice(&(off as u16).to_be_bytes());
    }
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

/// Build a valid minimal OpenType (`OTTO`) binary containing `head`, `hhea`, `hmtx`, and `CFF2`
/// with a 2-region `ItemVariationStore` (`vstore`), `FdSelect` Format 4, and a glyph CharString
/// using CFF2 `vsindex` (15) + `blend` (16) opcodes.
fn build_minimal_opentype_cff2() -> Vec<u8> {
    // 1. Construct CFF2 table
    // Glyph 0 (.notdef): empty
    // Glyph 1 ('A'):
    //   0 vsindex
    //   100 100 20 -10 15 -5 2 blend rmoveto  -> moves to (100, 100) at default instance
    //   400 50 -25 1 blend hlineto            -> line (+400, 0)
    //   600 vlineto                           -> line (0, +600)
    //   -400 hlineto                          -> line (-400, 0)
    let mut g1_cs = Vec::new();
    cff_encode_int(0, &mut g1_cs);
    g1_cs.push(15); // vsindex = 0
    cff_encode_int(100, &mut g1_cs);
    cff_encode_int(100, &mut g1_cs);
    // 2 base values * 2 regions = 4 deltas
    cff_encode_int(20, &mut g1_cs);
    cff_encode_int(-10, &mut g1_cs);
    cff_encode_int(15, &mut g1_cs);
    cff_encode_int(-5, &mut g1_cs);
    cff_encode_int(2, &mut g1_cs);
    g1_cs.push(16); // blend
    g1_cs.push(21); // rmoveto
    cff_encode_int(400, &mut g1_cs);
    cff_encode_int(50, &mut g1_cs);
    cff_encode_int(-25, &mut g1_cs);
    cff_encode_int(1, &mut g1_cs);
    g1_cs.push(16); // blend
    g1_cs.push(6); // hlineto
    cff_encode_int(600, &mut g1_cs);
    g1_cs.push(7); // vlineto
    cff_encode_int(-400, &mut g1_cs);
    g1_cs.push(6); // hlineto

    let charstrings_idx = cff2_index(&[&[], &g1_cs]);
    let global_subrs_idx = cff2_index(&[]);

    // Minimal CFF2 VariationStore (2-byte length + ItemVariationStore format 1, 1 ItemVariationData with K=2 regions)
    let mut ivs = Vec::new();
    ivs.extend_from_slice(&1u16.to_be_bytes()); // format = 1
    ivs.extend_from_slice(&0u32.to_be_bytes()); // variationRegionListOffset (unused by count parser)
    ivs.extend_from_slice(&1u16.to_be_bytes()); // itemVariationDataCount = 1
    ivs.extend_from_slice(&12u32.to_be_bytes()); // offset to ItemVariationData[0] = 12
    // ItemVariationData[0] at offset 12: itemCount=0, wordDeltaCount=0, regionIndexCount=2
    ivs.extend_from_slice(&0u16.to_be_bytes());
    ivs.extend_from_slice(&0u16.to_be_bytes());
    ivs.extend_from_slice(&2u16.to_be_bytes());
    let mut vstore = Vec::new();
    vstore.extend_from_slice(&(ivs.len() as u16).to_be_bytes());
    vstore.extend_from_slice(&ivs);

    // FdSelect Format 4: 1 range (first=0, fd=0), sentinel=2
    let mut fd_select = vec![4u8];
    fd_select.extend_from_slice(&1u32.to_be_bytes());
    fd_select.extend_from_slice(&0u32.to_be_bytes());
    fd_select.extend_from_slice(&0u16.to_be_bytes());
    fd_select.extend_from_slice(&2u32.to_be_bytes());

    // Private DICT: vsindex = 0
    let mut priv_dict = Vec::new();
    cff_encode_int(0, &mut priv_dict);
    priv_dict.push(22); // vsindex

    // Two-pass offset layout for CFF2 table
    // Header (5) + TopDICT + GlobalSubrs + CharStrings + VStore + FdSelect + FDArray + Private
    let build_top_dict = |cs_off: usize, vs_off: usize, fds_off: usize, fda_off: usize| {
        let mut d = Vec::new();
        cff_encode_int(cs_off as i32, &mut d);
        d.push(17); // CharStrings
        cff_encode_int(vs_off as i32, &mut d);
        d.push(24); // vstore
        cff_encode_int(fds_off as i32, &mut d);
        d.push(12);
        d.push(37); // FDSelect
        cff_encode_int(fda_off as i32, &mut d);
        d.push(12);
        d.push(36); // FDArray
        d
    };
    let build_fd_dict = |priv_size: usize, priv_off: usize| {
        let mut d = Vec::new();
        cff_encode_int(priv_size as i32, &mut d);
        cff_encode_int(priv_off as i32, &mut d);
        d.push(18); // Private
        d
    };

    // Stabilize variable-length integer offsets in 3 iterations
    let mut top_dict = build_top_dict(100, 200, 300, 400);
    let mut fda_idx = cff2_index(&[&build_fd_dict(priv_dict.len(), 500)]);
    for _ in 0..4 {
        let cs_off = 5 + top_dict.len() + global_subrs_idx.len();
        let vs_off = cs_off + charstrings_idx.len();
        let fds_off = vs_off + vstore.len();
        let fda_off = fds_off + fd_select.len();
        let priv_off = fda_off + fda_idx.len();
        top_dict = build_top_dict(cs_off, vs_off, fds_off, fda_off);
        fda_idx = cff2_index(&[&build_fd_dict(priv_dict.len(), priv_off)]);
    }

    let mut cff2 = Vec::new();
    cff2.extend_from_slice(&[2, 0, 5]); // major=2, minor=0, hdrSize=5
    cff2.extend_from_slice(&(top_dict.len() as u16).to_be_bytes());
    cff2.extend_from_slice(&top_dict);
    cff2.extend_from_slice(&global_subrs_idx);
    cff2.extend_from_slice(&charstrings_idx);
    cff2.extend_from_slice(&vstore);
    cff2.extend_from_slice(&fd_select);
    cff2.extend_from_slice(&fda_idx);
    cff2.extend_from_slice(&priv_dict);

    // 2. Wrap in minimal OpenType SFNT (`OTTO`) with `CFF2`, `head`, `hhea`, `hmtx`
    let mut head = vec![0u8; 54];
    head[18..20].copy_from_slice(&1000u16.to_be_bytes()); // unitsPerEm = 1000
    let mut hhea = vec![0u8; 36];
    hhea[34..36].copy_from_slice(&2u16.to_be_bytes()); // numOfLongHorMetrics = 2
    let mut hmtx = Vec::new();
    hmtx.extend_from_slice(&500u16.to_be_bytes()); // gid 0 advance = 500
    hmtx.extend_from_slice(&0i16.to_be_bytes());
    hmtx.extend_from_slice(&650u16.to_be_bytes()); // gid 1 advance = 650
    hmtx.extend_from_slice(&0i16.to_be_bytes());

    let tables: [(&[u8; 4], &[u8]); 4] = [
        (b"CFF2", &cff2),
        (b"head", &head),
        (b"hhea", &hhea),
        (b"hmtx", &hmtx),
    ];
    let num_tables = tables.len() as u16;
    let mut sfnt = Vec::new();
    sfnt.extend_from_slice(b"OTTO");
    sfnt.extend_from_slice(&num_tables.to_be_bytes());
    sfnt.extend_from_slice(&64u16.to_be_bytes()); // searchRange
    sfnt.extend_from_slice(&2u16.to_be_bytes()); // entrySelector
    sfnt.extend_from_slice(&0u16.to_be_bytes()); // rangeShift

    let mut data_off = 12 + tables.len() * 16;
    for &(tag, data) in &tables {
        sfnt.extend_from_slice(tag);
        sfnt.extend_from_slice(&0u32.to_be_bytes()); // checksum
        sfnt.extend_from_slice(&(data_off as u32).to_be_bytes());
        sfnt.extend_from_slice(&(data.len() as u32).to_be_bytes());
        data_off += (data.len() + 3) & !3;
    }
    for &(_, data) in &tables {
        sfnt.extend_from_slice(data);
        while sfnt.len() % 4 != 0 {
            sfnt.push(0);
        }
    }
    sfnt
}

#[test]
fn opentype_cff2_variable_font_default_instance_renders_glyph_outlines() {
    let otf_cff2 = build_minimal_opentype_cff2();

    let mut doc = Document::with_version("2.0");
    let pages_id = doc.new_object_id();

    let ff3_id = doc.add_object(Stream::new(
        Dictionary::from_iter([("Subtype", Object::Name(b"OpenType".to_vec()))]),
        otf_cff2,
    ));
    let fd_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"FontDescriptor".to_vec())),
        ("FontName", Object::Name(b"TestVarCFF2".to_vec())),
        ("FontFile3", Object::Reference(ff3_id)),
    ]));
    let cid_font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"CIDFontType0".to_vec())),
        ("BaseFont", Object::Name(b"TestVarCFF2".to_vec())),
        ("FontDescriptor", Object::Reference(fd_id)),
        ("DW", Object::Integer(650)),
    ]));
    let type0_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type0".to_vec())),
        ("BaseFont", Object::Name(b"TestVarCFF2".to_vec())),
        ("Encoding", Object::Name(b"Identity-H".to_vec())),
        (
            "DescendantFonts",
            Object::Array(vec![Object::Reference(cid_font_id)]),
        ),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(type0_id))])),
    )]));
    let content_id = doc.add_object(Stream::new(
        Dictionary::new(),
        b"BT /F1 24 Tf 50 100 Td <0001> Tj ET".to_vec(),
    ));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 300.into(), 300.into()]),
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
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).expect("save CFF2 PDF");

    let page = render_pdf_page_svg(&bytes, 1).expect("render CFF2 PDF");
    assert!(
        page.svg.contains(r#"<path id="g0""#),
        "expected CFF2 glyph outline in SVG defs: {}",
        page.svg
    );
    assert!(
        page.svg.contains("M100.0 100.0") && page.svg.contains("L500.0 100.0"),
        "expected blended CFF2 default coordinates (100,100)->(500,100): {}",
        page.svg
    );
    assert!(!page.svg.contains("style="));
}

#[test]
fn advanced_shading_pattern_type1_function_and_clipped_tiling_pattern() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    // 1. PatternType 2 backed by ShadingType 1 (Function-based) + /ExtGState /ca 0.75
    let fn_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("FunctionType", Object::Integer(4)),
            (
                "Domain",
                Object::Array(vec![0.into(), 1.into(), 0.into(), 1.into()]),
            ),
            (
                "Range",
                Object::Array(vec![
                    0.into(),
                    1.into(),
                    0.into(),
                    1.into(),
                    0.into(),
                    1.into(),
                ]),
            ),
        ]),
        b"{ 0.2 }".to_vec(),
    ));
    let sh1_id = doc.add_object(Dictionary::from_iter([
        ("ShadingType", Object::Integer(1)),
        ("ColorSpace", Object::Name(b"DeviceRGB".to_vec())),
        (
            "Domain",
            Object::Array(vec![0.into(), 1.into(), 0.into(), 1.into()]),
        ),
        (
            "Matrix",
            Object::Array(vec![
                100.into(),
                0.into(),
                0.into(),
                100.into(),
                0.into(),
                0.into(),
            ]),
        ),
        ("Function", Object::Reference(fn_id)),
    ]));
    let pat_sh_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Pattern".to_vec())),
        ("PatternType", Object::Integer(2)),
        ("Shading", Object::Reference(sh1_id)),
        (
            "ExtGState",
            Object::Dictionary(Dictionary::from_iter([("ca", Object::Real(0.75))])),
        ),
    ]));

    // 2. PatternType 1 (Uncolored Tiling Pattern, PaintType 2) with BBox (10x10) < XStep/YStep (20x20)
    let pat_tile_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"Pattern".to_vec())),
            ("PatternType", Object::Integer(1)),
            ("PaintType", Object::Integer(2)),
            ("TilingType", Object::Integer(1)),
            (
                "BBox",
                Object::Array(vec![0.into(), 0.into(), 10.into(), 10.into()]),
            ),
            ("XStep", Object::Integer(20)),
            ("YStep", Object::Integer(20)),
        ]),
        b"0 0 12 12 re f".to_vec(),
    ));

    let resources_id = doc.add_object(Dictionary::from_iter([
        (
            "Pattern",
            Object::Dictionary(Dictionary::from_iter([
                ("PSh", Object::Reference(pat_sh_id)),
                ("PTile", Object::Reference(pat_tile_id)),
            ])),
        ),
        (
            "ColorSpace",
            Object::Dictionary(Dictionary::from_iter([(
                "CSPat",
                Object::Array(vec![
                    Object::Name(b"Pattern".to_vec()),
                    Object::Name(b"DeviceRGB".to_vec()),
                ]),
            )])),
        ),
    ]));

    let content_id = doc.add_object(Stream::new(
        Dictionary::new(),
        b"/Pattern cs /PSh scn 10 10 80 80 re f /CSPat cs 0.8 0.1 0.2 /PTile scn 120 10 80 80 re f"
            .to_vec(),
    ));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 240.into(), 120.into()]),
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
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).expect("save pattern PDF");

    let page = render_pdf_page_svg(&bytes, 1).expect("render pattern PDF");
    assert!(page.svg.contains(r#"<pattern id="pat1""#));
    assert!(page.svg.contains("data:image/png;base64,"));
    assert!(page.svg.contains(r#"opacity="0.750""#));
    assert!(page.svg.contains(r#"<pattern id="pat2""#));
    assert!(
        page.svg.contains("<clipPath id="),
        "expected BBox clipPath for spaced tiling pattern: {}",
        page.svg
    );
    assert!(!page.svg.contains("style="));
}

#[test]
fn enhanced_acroform_widgets_multiline_password_radio_pushbutton_combo_and_listbox() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    // 1. Multiline /Tx with /DA color + /Q=1 (center) + /MK /BG & /BC
    let w_multi = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Widget".to_vec())),
        ("FT", Object::Name(b"Tx".to_vec())),
        ("Ff", Object::Integer(1 << 12)), // Multiline
        ("Q", Object::Integer(1)),        // Centered
        ("DA", Object::string_literal("/Helv 10 Tf 0 0 1 rg")),
        ("V", Object::string_literal("Line One\nLine Two")),
        (
            "MK",
            Object::Dictionary(Dictionary::from_iter([
                (
                    "BG",
                    Object::Array(vec![0.95.into(), 0.95.into(), 1.0.into()]),
                ),
                (
                    "BC",
                    Object::Array(vec![0.0.into(), 0.0.into(), 0.5.into()]),
                ),
            ])),
        ),
        (
            "Rect",
            Object::Array(vec![10.into(), 220.into(), 160.into(), 280.into()]),
        ),
    ]));

    // 2. Password /Tx (must mask secret characters with bullet \u{2022})
    let w_pass = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Widget".to_vec())),
        ("FT", Object::Name(b"Tx".to_vec())),
        ("Ff", Object::Integer(1 << 13)), // Password
        ("V", Object::string_literal("TopSecret")),
        (
            "Rect",
            Object::Array(vec![10.into(), 180.into(), 160.into(), 205.into()]),
        ),
    ]));

    // 3. Radio /Btn (selected -> ellipse + filled circle)
    let w_radio = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Widget".to_vec())),
        ("FT", Object::Name(b"Btn".to_vec())),
        ("Ff", Object::Integer(1 << 15)), // Radio
        ("AS", Object::Name(b"ChoiceA".to_vec())),
        (
            "Rect",
            Object::Array(vec![10.into(), 140.into(), 26.into(), 156.into()]),
        ),
    ]));

    // 4. Pushbutton /Btn with /MK /CA caption
    let w_push = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Widget".to_vec())),
        ("FT", Object::Name(b"Btn".to_vec())),
        ("Ff", Object::Integer(1 << 16)), // Pushbutton
        (
            "MK",
            Object::Dictionary(Dictionary::from_iter([(
                "CA",
                Object::string_literal("Submit Form"),
            )])),
        ),
        (
            "Rect",
            Object::Array(vec![40.into(), 135.into(), 140.into(), 160.into()]),
        ),
    ]));

    // 5. ComboBox /Ch with dropdown chevron
    let w_combo = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Widget".to_vec())),
        ("FT", Object::Name(b"Ch".to_vec())),
        ("Ff", Object::Integer(1 << 17)), // Combo
        ("V", Object::string_literal("Tokyo")),
        (
            "Rect",
            Object::Array(vec![10.into(), 95.into(), 150.into(), 120.into()]),
        ),
    ]));

    // 6. ListBox /Ch with /Opt options and selected item highlight
    let w_list = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Widget".to_vec())),
        ("FT", Object::Name(b"Ch".to_vec())),
        ("Ff", Object::Integer(0)),
        (
            "Opt",
            Object::Array(vec![
                Object::String(b"Alpha".to_vec(), StringFormat::Literal),
                Object::String(b"Beta".to_vec(), StringFormat::Literal),
            ]),
        ),
        ("V", Object::string_literal("Beta")),
        (
            "Rect",
            Object::Array(vec![10.into(), 20.into(), 150.into(), 80.into()]),
        ),
    ]));

    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 200.into(), 300.into()]),
        ),
        (
            "Annots",
            Object::Array(vec![
                Object::Reference(w_multi),
                Object::Reference(w_pass),
                Object::Reference(w_radio),
                Object::Reference(w_push),
                Object::Reference(w_combo),
                Object::Reference(w_list),
            ]),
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
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).expect("save AcroForm PDF");

    let page = render_pdf_page_svg(&bytes, 1).expect("render AcroForm PDF");
    // Multiline centered blue text
    assert!(page.svg.contains("Line One"));
    assert!(page.svg.contains("Line Two"));
    assert!(page.svg.contains(r#"text-anchor="middle""#));
    assert!(page.svg.contains(r#"fill="rgb(0,0,255)""#));
    // Password masked (plaintext must NOT leak)
    assert!(!page.svg.contains("TopSecret"));
    assert!(page.svg.contains("•••••••••"));
    // Radio button circle
    assert!(page.svg.contains("<ellipse "));
    assert!(page.svg.contains("<circle "));
    // Pushbutton caption
    assert!(page.svg.contains("Submit Form"));
    // ComboBox + ListBox options with selection highlight
    assert!(page.svg.contains("Tokyo"));
    assert!(page.svg.contains("Alpha"));
    assert!(page.svg.contains("Beta"));
    assert!(page.svg.contains("rgb(191,219,254)"));
    assert!(!page.svg.contains("style="));
}
