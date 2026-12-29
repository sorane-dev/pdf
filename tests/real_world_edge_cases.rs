// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real-world PDF edge-case regression tests:
//! - AES-128 (V=4 / AESV2) and AES-256 (V=5 / R=6 / AESV3, plus legacy R=5) encryption
//! - Japanese vertical writing (`Identity-V`, `/DW2`, `/W2`, vertical `TJ` splits, `writing-mode="tb"`)
//! - Nested Transparency Groups + `/SMask` + `q`/`Q` isolation + `/AP /N` `/AcroForm /DR` fallback
//!   + `/F` Hidden/NoView annotation flags
//! - Adversarial/malformed PDF resilience (inverted/zero MediaBox, cyclic Form XObjects/Outlines/
//!   StructTreeRoot, extreme coordinates, odd-length UTF-16 strings)

use std::{collections::BTreeMap, sync::Arc};

use lopdf::{
    Dictionary, Document, EncryptionState, EncryptionVersion, Object, Permissions, Stream,
    StringFormat,
    content::{Content, Operation},
    encryption::crypt_filters::{Aes128CryptFilter, Aes256CryptFilter, CryptFilter},
};
use sorane_pdf::{
    inspect_pdf, inspect_pdf_with_password, render_pdf_page_svg, render_pdf_page_svg_with_password,
};

fn build_plain_doc(text: &str) -> Document {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
    )]));
    let content = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec![Object::Name(b"F1".to_vec()), 12.into()]),
            Operation::new("Td", vec![40.into(), 700.into()]),
            Operation::new("Tj", vec![Object::string_literal(text)]),
            Operation::new("ET", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 595.into(), 842.into()]),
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
    doc.trailer.set(
        "ID",
        Object::Array(vec![
            Object::string_literal("0123456789abcdef"),
            Object::string_literal("0123456789abcdef"),
        ]),
    );
    doc
}

#[test]
fn aes128_v4_and_aes256_v5_and_r5_encryption_unlock_and_render() {
    // 1. V=4 (AES-128 / AESV2) with empty user password (owner-restricted) -> auto-unlock
    {
        let mut doc = build_plain_doc("AES-128 Auto Unlock");
        let mut filters: BTreeMap<Vec<u8>, Arc<dyn CryptFilter>> = BTreeMap::new();
        filters.insert(b"StdCF".to_vec(), Arc::new(Aes128CryptFilter));
        let enc = EncryptionState::try_from(EncryptionVersion::V4 {
            document: &doc,
            encrypt_metadata: true,
            crypt_filters: filters,
            stream_filter: b"StdCF".to_vec(),
            string_filter: b"StdCF".to_vec(),
            owner_password: "aes128-owner",
            user_password: "",
            permissions: Permissions::PRINTABLE,
        })
        .expect("create V4 AES-128 encryption");
        doc.encrypt(&enc).expect("encrypt V4");
        let mut bytes = Vec::new();
        doc.save_to(&mut bytes).expect("save V4 PDF");

        let info = inspect_pdf(&bytes).expect("auto-unlock AES-128");
        assert!(info.encrypted);
        assert!(info.decrypted);
        assert!(info.page_texts[0].contains("AES-128 Auto Unlock"));
        let page = render_pdf_page_svg(&bytes, 1).expect("render AES-128");
        assert!(page.svg.contains("AES-128 Auto Unlock"));
        assert!(!page.svg.contains("style="));
    }

    // 2. V=5 (PDF 2.0 AES-256 / R=6 / AESV3) with user + owner passwords
    {
        let mut doc = build_plain_doc("AES-256 PDF 2.0 Payload");
        doc.version = "2.0".to_owned();
        let mut filters: BTreeMap<Vec<u8>, Arc<dyn CryptFilter>> = BTreeMap::new();
        filters.insert(b"StdCF".to_vec(), Arc::new(Aes256CryptFilter));
        let fek = [0x5Au8; 32];
        let enc = EncryptionState::try_from(EncryptionVersion::V5 {
            encrypt_metadata: true,
            crypt_filters: filters,
            file_encryption_key: &fek,
            stream_filter: b"StdCF".to_vec(),
            string_filter: b"StdCF".to_vec(),
            owner_password: "aes256-owner-pw",
            user_password: "aes256-user-pw",
            permissions: Permissions::PRINTABLE,
        })
        .expect("create V5 AES-256 encryption");
        doc.encrypt(&enc).expect("encrypt V5");
        let mut bytes = Vec::new();
        doc.save_to(&mut bytes).expect("save V5 PDF");

        // Wrong password rejected
        assert!(inspect_pdf_with_password(&bytes, "wrong-pw").is_err());

        // User password unlocks
        let info = inspect_pdf_with_password(&bytes, "aes256-user-pw")
            .expect("unlock AES-256 with user password");
        assert!(info.encrypted);
        assert!(info.decrypted);
        assert!(info.page_texts[0].contains("AES-256 PDF 2.0 Payload"));

        // Owner password also unlocks
        let page = render_pdf_page_svg_with_password(&bytes, 1, "aes256-owner-pw")
            .expect("render AES-256 with owner password");
        assert!(page.svg.contains("AES-256 PDF 2.0 Payload"));
        assert!(!page.svg.contains("style="));
    }

    // 3. Legacy R=5 (AES-256 Adobe ExtensionLevel 3) with empty user password
    #[allow(deprecated)]
    {
        let mut doc = build_plain_doc("Legacy R5 AES-256");
        let mut filters: BTreeMap<Vec<u8>, Arc<dyn CryptFilter>> = BTreeMap::new();
        filters.insert(b"StdCF".to_vec(), Arc::new(Aes256CryptFilter));
        let fek = [0xA5u8; 32];
        let enc = EncryptionState::try_from(EncryptionVersion::R5 {
            encrypt_metadata: true,
            crypt_filters: filters,
            file_encryption_key: &fek,
            stream_filter: b"StdCF".to_vec(),
            string_filter: b"StdCF".to_vec(),
            owner_password: "r5-owner",
            user_password: "",
            permissions: Permissions::PRINTABLE,
        })
        .expect("create R5 AES-256 encryption");
        doc.encrypt(&enc).expect("encrypt R5");
        let mut bytes = Vec::new();
        doc.save_to(&mut bytes).expect("save R5 PDF");

        let info = inspect_pdf(&bytes).expect("auto-unlock legacy R5");
        assert!(info.encrypted);
        assert!(info.decrypted);
        assert!(info.page_texts[0].contains("Legacy R5 AES-256"));
    }
}

#[test]
fn japanese_vertical_cidfont_identity_v_dw2_w2_and_tj_splits() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    let to_unicode_cmap = b"\
/CIDInit /ProcSet findresource begin
12 dict begin
begincmap
/CMapType 2 def
1 begincodespacerange
<0000> <FFFF>
endcodespacerange
3 beginbfchar
<0001> <7E26>
<0002> <66F8>
<0003> <304D>
endbfchar
endcmap
CMapName currentdict /CMap defineresource pop
end
end
";
    let to_unicode_id = doc.add_object(Stream::new(Dictionary::new(), to_unicode_cmap.to_vec()));

    let cid_font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"CIDFontType0".to_vec())),
        ("BaseFont", Object::Name(b"Ryumin-Light".to_vec())),
        (
            "CIDSystemInfo",
            Object::Dictionary(Dictionary::from_iter([
                ("Registry", Object::string_literal("Adobe")),
                ("Ordering", Object::string_literal("Japan1")),
                ("Supplement", Object::Integer(6)),
            ])),
        ),
        ("DW2", Object::Array(vec![880.into(), (-1000).into()])),
        (
            "W2",
            Object::Array(vec![
                1.into(),
                3.into(),
                (-1000).into(),
                500.into(),
                880.into(),
            ]),
        ),
    ]));

    let type0_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type0".to_vec())),
        (
            "BaseFont",
            Object::Name(b"Ryumin-Light-Identity-V".to_vec()),
        ),
        ("Encoding", Object::Name(b"Identity-V".to_vec())),
        (
            "DescendantFonts",
            Object::Array(vec![Object::Reference(cid_font_id)]),
        ),
        ("ToUnicode", Object::Reference(to_unicode_id)),
    ]));

    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("FV", Object::Reference(type0_id))])),
    )]));

    // Emit two vertical runs separated by a large positive TJ adjustment (+500 = push downward)
    let content = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec![Object::Name(b"FV".to_vec()), 16.into()]),
            Operation::new("Td", vec![200.into(), 700.into()]),
            Operation::new(
                "TJ",
                vec![Object::Array(vec![
                    Object::String(vec![0x00, 0x01, 0x00, 0x02], StringFormat::Hexadecimal),
                    Object::Integer(500),
                    Object::String(vec![0x00, 0x03], StringFormat::Hexadecimal),
                ])],
            ),
            Operation::new("ET", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 400.into(), 800.into()]),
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
    doc.save_to(&mut bytes).expect("save vertical PDF");

    let info = inspect_pdf(&bytes).expect("inspect vertical PDF");
    assert!(info.page_texts[0].contains("縦書"));
    assert!(info.page_texts[0].contains('き'));

    let page = render_pdf_page_svg(&bytes, 1).expect("render vertical PDF");
    assert!(page.svg.contains(r#"writing-mode="tb""#));
    assert!(page.svg.contains("縦書"));
    assert!(page.svg.contains('き'));
    assert!(!page.svg.contains("style="));
    // Verify the positive TJ (+500) split into two distinct <text> elements
    assert!(
        page.svg.matches("<text ").count() >= 2,
        "expected vertical TJ +500 to split into separate <text> runs: {}",
        page.svg
    );
}

#[test]
fn nested_transparency_ap_acroform_dr_fallback_and_hidden_annot_flags() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    let dr_font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica-Bold".to_vec())),
    ]));
    let acroform_dr_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([(
            "DRFont",
            Object::Reference(dr_font_id),
        )])),
    )]));

    // /AP /N stream deliberately omits /Resources and relies on /AcroForm /DR
    let ap_stream_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Form".to_vec())),
            (
                "BBox",
                Object::Array(vec![0.into(), 0.into(), 120.into(), 24.into()]),
            ),
        ]),
        b"BT /DRFont 10 Tf 4 8 Td (DR Inherited Stamp) Tj ET".to_vec(),
    ));

    // Visible annotation using /AcroForm /DR fallback
    let visible_annot_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Stamp".to_vec())),
        (
            "Rect",
            Object::Array(vec![20.into(), 20.into(), 140.into(), 44.into()]),
        ),
        (
            "AP",
            Object::Dictionary(Dictionary::from_iter([(
                "N",
                Object::Reference(ap_stream_id),
            )])),
        ),
    ]));

    // Hidden (F=2) and NoView (F=32) annotations must NOT render
    let hidden_annot_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"FreeText".to_vec())),
        ("F", Object::Integer(2)),
        ("Contents", Object::string_literal("MUST_NOT_APPEAR_HIDDEN")),
        (
            "Rect",
            Object::Array(vec![20.into(), 60.into(), 180.into(), 90.into()]),
        ),
    ]));
    let noview_annot_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"FreeText".to_vec())),
        ("F", Object::Integer(32)),
        ("Contents", Object::string_literal("MUST_NOT_APPEAR_NOVIEW")),
        (
            "Rect",
            Object::Array(vec![20.into(), 100.into(), 180.into(), 130.into()]),
        ),
    ]));

    // Nested isolated transparency Form XObjects with q/Q restoration
    let inner_form_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Form".to_vec())),
            (
                "BBox",
                Object::Array(vec![0.into(), 0.into(), 100.into(), 100.into()]),
            ),
            (
                "Group",
                Object::Dictionary(Dictionary::from_iter([
                    ("S", Object::Name(b"Transparency".to_vec())),
                    ("I", Object::Boolean(true)),
                ])),
            ),
        ]),
        b"0 0 1 rg 10 10 40 40 re f".to_vec(),
    ));
    let outer_form_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Form".to_vec())),
            (
                "BBox",
                Object::Array(vec![0.into(), 0.into(), 120.into(), 120.into()]),
            ),
            (
                "Group",
                Object::Dictionary(Dictionary::from_iter([
                    ("S", Object::Name(b"Transparency".to_vec())),
                    ("I", Object::Boolean(true)),
                ])),
            ),
            (
                "Resources",
                Object::Dictionary(Dictionary::from_iter([(
                    "XObject",
                    Object::Dictionary(Dictionary::from_iter([(
                        "Inner",
                        Object::Reference(inner_form_id),
                    )])),
                )])),
            ),
        ]),
        b"1 0 0 rg 0 0 100 100 re f /Inner Do".to_vec(),
    ));
    let gs_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"ExtGState".to_vec())),
        ("ca", Object::Real(0.5)),
        ("BM", Object::Name(b"Multiply".to_vec())),
    ]));

    let resources_id = doc.add_object(Dictionary::from_iter([
        (
            "XObject",
            Object::Dictionary(Dictionary::from_iter([(
                "Outer",
                Object::Reference(outer_form_id),
            )])),
        ),
        (
            "ExtGState",
            Object::Dictionary(Dictionary::from_iter([("GS1", Object::Reference(gs_id))])),
        ),
    ]));

    // Draw outer transparency group inside q/Q, then draw opaque rect after Q to ensure alpha restored
    let content_id = doc.add_object(Stream::new(
        Dictionary::new(),
        b"q /GS1 gs /Outer Do Q 0 1 0 rg 200 200 30 30 re f".to_vec(),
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
        (
            "Annots",
            Object::Array(vec![
                Object::Reference(visible_annot_id),
                Object::Reference(hidden_annot_id),
                Object::Reference(noview_annot_id),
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
        (
            "AcroForm",
            Object::Dictionary(Dictionary::from_iter([(
                "DR",
                Object::Reference(acroform_dr_id),
            )])),
        ),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).expect("save complex PDF");

    let page = render_pdf_page_svg(&bytes, 1).expect("render complex PDF");
    assert!(page.svg.contains("iso-isolate"));
    assert!(page.svg.contains("DR Inherited Stamp"));
    assert!(!page.svg.contains("MUST_NOT_APPEAR_HIDDEN"));
    assert!(!page.svg.contains("MUST_NOT_APPEAR_NOVIEW"));
    assert!(!page.svg.contains("style="));
}

#[test]
fn adversarial_malformed_pdf_cycles_inverted_mediabox_and_extreme_values_never_panic() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    // Cyclic Form XObjects: FmA -> FmB -> FmA
    let fma_id = doc.new_object_id();
    let fmb_id = doc.new_object_id();
    doc.objects.insert(
        fma_id,
        Object::Stream(Stream::new(
            Dictionary::from_iter([
                ("Type", Object::Name(b"XObject".to_vec())),
                ("Subtype", Object::Name(b"Form".to_vec())),
                (
                    "BBox",
                    Object::Array(vec![0.into(), 0.into(), 50.into(), 50.into()]),
                ),
                (
                    "Resources",
                    Object::Dictionary(Dictionary::from_iter([(
                        "XObject",
                        Object::Dictionary(Dictionary::from_iter([(
                            "FmB",
                            Object::Reference(fmb_id),
                        )])),
                    )])),
                ),
            ]),
            b"/FmB Do".to_vec(),
        )),
    );
    doc.objects.insert(
        fmb_id,
        Object::Stream(Stream::new(
            Dictionary::from_iter([
                ("Type", Object::Name(b"XObject".to_vec())),
                ("Subtype", Object::Name(b"Form".to_vec())),
                (
                    "BBox",
                    Object::Array(vec![0.into(), 0.into(), 50.into(), 50.into()]),
                ),
                (
                    "Resources",
                    Object::Dictionary(Dictionary::from_iter([(
                        "XObject",
                        Object::Dictionary(Dictionary::from_iter([(
                            "FmA",
                            Object::Reference(fma_id),
                        )])),
                    )])),
                ),
            ]),
            b"/FmA Do".to_vec(),
        )),
    );

    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([
        (
            "XObject",
            Object::Dictionary(Dictionary::from_iter([("FmA", Object::Reference(fma_id))])),
        ),
        (
            "Font",
            Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
        ),
    ]));

    // Invoke cyclic Form XObject + zero font size + normal text
    let content_id = doc.add_object(Stream::new(
        Dictionary::new(),
        b"/FmA Do BT /F1 0 Tf 10 10 Td (ZeroFont) Tj /F1 12 Tf 20 100 Td (Survived) Tj ET".to_vec(),
    ));

    // Inverted MediaBox [400 300 0 0] + zero-size page 2 MediaBox [0 0 0 0]
    let page1_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![400.into(), 300.into(), 0.into(), 0.into()]),
        ),
        ("Contents", Object::Reference(content_id)),
    ]));
    let page2_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 0.into(), 0.into()]),
        ),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            (
                "Kids",
                Object::Array(vec![
                    Object::Reference(page1_id),
                    Object::Reference(page2_id),
                ]),
            ),
            ("Count", Object::Integer(2)),
        ])),
    );

    // Cyclic Outlines (item1 -> Next -> item1)
    let outline_item_id = doc.new_object_id();
    doc.objects.insert(
        outline_item_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Title", Object::string_literal("Cyclic Bookmark")),
            ("Next", Object::Reference(outline_item_id)),
            ("First", Object::Reference(outline_item_id)),
        ])),
    );
    let outlines_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Outlines".to_vec())),
        ("First", Object::Reference(outline_item_id)),
    ]));

    // Cyclic StructTreeRoot (elem -> K -> elem)
    let struct_elem_id = doc.new_object_id();
    doc.objects.insert(
        struct_elem_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"StructElem".to_vec())),
            ("S", Object::Name(b"P".to_vec())),
            ("K", Object::Reference(struct_elem_id)),
        ])),
    );
    let struct_root_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"StructTreeRoot".to_vec())),
        ("K", Object::Reference(struct_elem_id)),
    ]));

    // Odd-length UTF-16BE string in /Info /Title
    let info_id = doc.add_object(Dictionary::from_iter([(
        "Title",
        Object::String(vec![0xFE, 0xFF, 0x00, 0x41, 0x00], StringFormat::Literal),
    )]));

    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
        ("Outlines", Object::Reference(outlines_id)),
        ("StructTreeRoot", Object::Reference(struct_root_id)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    doc.trailer.set("Info", Object::Reference(info_id));

    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).expect("save adversarial PDF");

    let info = inspect_pdf(&bytes).expect("inspect adversarial PDF without panic");
    assert_eq!(info.page_count, 2);
    assert!(info.is_tagged);

    let p1 = render_pdf_page_svg(&bytes, 1).expect("render inverted-mediabox cyclic page 1");
    assert_eq!(p1.width_pt, 400.0);
    assert_eq!(p1.height_pt, 300.0);
    assert!(p1.svg.contains("Survived"));
    assert!(!p1.svg.contains("NaN"));
    assert!(!p1.svg.contains("inf"));
    assert!(!p1.svg.contains("style="));

    let p2 = render_pdf_page_svg(&bytes, 2).expect("render zero-mediabox page 2");
    assert!(p2.width_pt >= 36.0 && p2.height_pt >= 36.0);
    assert!(!p2.svg.contains("NaN"));
    assert!(!p2.svg.contains("style="));
}
