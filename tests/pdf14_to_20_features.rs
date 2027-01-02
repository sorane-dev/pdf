// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end integration tests for PDF 1.4–2.0 viewer & inspection capabilities:
//! 1. `JBIG2Decode` embedded streams + `/ImageMask`
//! 2. Encrypted PDFs: empty-password auto-decryption (owner-password-only) & explicit password APIs
//! 3. PDF 1.4 Transparency Groups (`/Group /S /Transparency /I true`), `/SMask` (`/S /Alpha`,
//!    `/BC`, `/TR`), and Image `/Matte` un-preblending
//! 4. Legacy Adobe Type 1 (`/FontFile` PFB) & Type 3 (`/CharProcs`, `d0`) font rendering
//! 5. `/Link` annotations (internal `#pdf-page-N`, allowlisted `https:`, rejected `javascript:`),
//!    synthesized `/AP`-less annotations (`/Highlight`, `/Square`, `/FreeText`, `/Widget`),
//!    and `/Catalog /PageLabels`
//! 6. Tagged PDF `/StructTreeRoot` (MCID logical reading order, `/RoleMap`, `Artifact` exclusion,
//!    `Figure /Alt`, PDF 2.0 `/NS` namespace, PDF 2.0 UTF-8 BOM strings, per-page `/OutputIntents`)
//! 7. Function & Mesh Shadings (`ShadingType` 1, 4, 5, 6) rasterized cleanly to Strict-CSP PNGs

use lopdf::{
    Dictionary, Document, EncryptionState, EncryptionVersion, Object, Permissions, Stream,
    StringFormat,
    content::{Content, Operation},
};
use sorane_pdf::{
    inspect_pdf, inspect_pdf_with_password, render_pdf_page_svg, render_pdf_page_svg_with_password,
    render_pdf_pages_html,
};

fn save_doc(doc: &mut Document) -> Vec<u8> {
    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save PDF");
    out
}

/// Build a valid 41-byte ITU-T T.88 JBIG2 embedded stream (Page Information + End of Page).
/// `default_black = true` sets page flag bit 2 (default pixel = 1 / black).
fn build_minimal_jbig2(width: u32, height: u32, default_black: bool) -> Vec<u8> {
    let mut out = Vec::new();
    // Segment 0: Page Information (type = 48)
    out.extend_from_slice(&0u32.to_be_bytes());
    out.push(48); // flags: type 48
    out.push(0); // 0 referred segments
    out.push(1); // page association = 1
    out.extend_from_slice(&19u32.to_be_bytes()); // data length = 19
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&72u32.to_be_bytes()); // x_res
    out.extend_from_slice(&72u32.to_be_bytes()); // y_res
    out.push(if default_black { 0x04 } else { 0x00 }); // default pixel bit 2
    out.extend_from_slice(&0u16.to_be_bytes()); // striping
    // Segment 1: End of Page (type = 49)
    out.extend_from_slice(&1u32.to_be_bytes());
    out.push(49);
    out.push(0);
    out.push(1);
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

#[test]
fn jbig2_decode_embedded_page_and_image_mask() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    let jbig2_black = build_minimal_jbig2(4, 2, true);
    let img_gray_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Image".to_vec())),
            ("Width", Object::Integer(4)),
            ("Height", Object::Integer(2)),
            ("ColorSpace", Object::Name(b"DeviceGray".to_vec())),
            ("BitsPerComponent", Object::Integer(1)),
            ("Filter", Object::Name(b"JBIG2Decode".to_vec())),
        ]),
        jbig2_black.clone(),
    ));
    let img_mask_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Image".to_vec())),
            ("Width", Object::Integer(4)),
            ("Height", Object::Integer(2)),
            ("ImageMask", Object::Boolean(true)),
            ("BitsPerComponent", Object::Integer(1)),
            ("Filter", Object::Name(b"JBIG2Decode".to_vec())),
        ]),
        jbig2_black,
    ));

    let resources_id = doc.add_object(Dictionary::from_iter([(
        "XObject",
        Object::Dictionary(Dictionary::from_iter([
            ("ImJb", Object::Reference(img_gray_id)),
            ("ImJbMask", Object::Reference(img_mask_id)),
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
            Operation::new("Do", vec![Object::Name(b"ImJb".to_vec())]),
            Operation::new("Q", vec![]),
            Operation::new("q", vec![]),
            Operation::new("rg", vec![0.8.into(), 0.1.into(), 0.1.into()]),
            Operation::new(
                "cm",
                vec![
                    40.into(),
                    0.into(),
                    0.into(),
                    20.into(),
                    80.into(),
                    60.into(),
                ],
            ),
            Operation::new("Do", vec![Object::Name(b"ImJbMask".to_vec())]),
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

    let page = render_pdf_page_svg(&pdf, 1).expect("render JBIG2Decode page");
    assert!(
        page.diagnostics.is_empty(),
        "JBIG2Decode must not emit placeholder diagnostic: {:?}",
        page.diagnostics
    );
    assert!(page.svg.contains(r#"fill="rgb(0,0,0)""#));
    assert!(page.svg.contains("data:image/png;base64,"));
    assert!(!page.svg.contains("style="));
}

fn build_text_pdf_doc(text: &str) -> Document {
    let mut doc = Document::with_version("1.4");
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
            Operation::new("Td", vec![20.into(), 50.into()]),
            Operation::new(
                "Tj",
                vec![Object::String(
                    text.as_bytes().to_vec(),
                    StringFormat::Literal,
                )],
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
    doc.trailer.set(
        "ID",
        Object::Array(vec![
            Object::String(b"0123456789ABCDEF".to_vec(), StringFormat::Hexadecimal),
            Object::String(b"0123456789ABCDEF".to_vec(), StringFormat::Hexadecimal),
        ]),
    );
    doc
}

#[test]
fn encrypted_pdf_auto_unlock_empty_password_and_user_password_api() {
    // 1. Owner-password-only PDF (empty user password "") -> auto-unlocked!
    let mut owner_doc = build_text_pdf_doc("OwnerOnlyHello");
    let state = EncryptionState::try_from(EncryptionVersion::V2 {
        document: &owner_doc,
        owner_password: "owner-secret",
        user_password: "",
        key_length: 128,
        permissions: Permissions::PRINTABLE,
    })
    .expect("build V2 encryption state");
    owner_doc.encrypt(&state).expect("encrypt owner-only doc");
    let owner_pdf = save_doc(&mut owner_doc);

    let info = inspect_pdf(&owner_pdf).expect("auto-decrypt owner-only PDF");
    assert!(info.encrypted);
    assert!(info.decrypted);
    assert!(
        info.page_texts[0].contains("OwnerOnlyHello"),
        "expected decrypted text, got: {:?}",
        info.page_texts
    );
    let svg = render_pdf_page_svg(&owner_pdf, 1).expect("render owner-only PDF");
    assert!(svg.svg.contains("OwnerOnlyHello"));

    // 2. User-password-protected PDF -> requires password via *_with_password APIs
    let mut user_doc = build_text_pdf_doc("TopSecretText");
    let state2 = EncryptionState::try_from(EncryptionVersion::V2 {
        document: &user_doc,
        owner_password: "owner-secret",
        user_password: "user-pass",
        key_length: 128,
        permissions: Permissions::PRINTABLE,
    })
    .expect("build V2 user encryption state");
    user_doc.encrypt(&state2).expect("encrypt user-pass doc");
    let user_pdf = save_doc(&mut user_doc);

    let locked = inspect_pdf(&user_pdf).expect("graceful inspect on locked PDF");
    assert!(locked.encrypted);
    assert!(!locked.decrypted);
    assert!(inspect_pdf_with_password(&user_pdf, "wrong-pass").is_err());

    let unlocked =
        inspect_pdf_with_password(&user_pdf, "user-pass").expect("inspect with correct password");
    assert!(unlocked.encrypted);
    assert!(unlocked.decrypted);
    assert!(unlocked.page_texts[0].contains("TopSecretText"));

    let page = render_pdf_page_svg_with_password(&user_pdf, 1, "user-pass")
        .expect("render with correct password");
    assert!(page.svg.contains("TopSecretText"));
}

#[test]
fn pdf14_transparency_group_alpha_smask_tr_and_matte() {
    let mut doc = Document::with_version("1.4");
    let pages_id = doc.new_object_id();

    // Isolated Transparency Group Form XObject
    let form_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Form".to_vec())),
            (
                "BBox",
                Object::Array(vec![0.into(), 0.into(), 60.into(), 40.into()]),
            ),
            (
                "Group",
                Object::Dictionary(Dictionary::from_iter([
                    ("Type", Object::Name(b"Group".to_vec())),
                    ("S", Object::Name(b"Transparency".to_vec())),
                    ("I", Object::Boolean(true)),
                ])),
            ),
        ]),
        Content {
            operations: vec![
                Operation::new("rg", vec![1.0.into(), 0.0.into(), 0.0.into()]),
                Operation::new("re", vec![0.into(), 0.into(), 40.into(), 40.into()]),
                Operation::new("f", vec![]),
            ],
        }
        .encode()
        .unwrap(),
    ));

    // Soft-Mask /S /Alpha + inverting /TR transfer function
    let mask_g_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Form".to_vec())),
            (
                "BBox",
                Object::Array(vec![0.into(), 0.into(), 100.into(), 100.into()]),
            ),
        ]),
        Content {
            operations: vec![
                Operation::new("re", vec![0.into(), 0.into(), 50.into(), 50.into()]),
                Operation::new("f", vec![]),
            ],
        }
        .encode()
        .unwrap(),
    ));
    let invert_tr = Dictionary::from_iter([
        ("FunctionType", Object::Integer(2)),
        ("Domain", Object::Array(vec![0.0.into(), 1.0.into()])),
        ("C0", Object::Array(vec![1.0.into()])),
        ("C1", Object::Array(vec![0.0.into()])),
        ("N", Object::Real(1.0)),
    ]);
    let gs_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"ExtGState".to_vec())),
        ("ca", Object::Real(0.5)),
        (
            "SMask",
            Object::Dictionary(Dictionary::from_iter([
                ("Type", Object::Name(b"Mask".to_vec())),
                ("S", Object::Name(b"Alpha".to_vec())),
                ("G", Object::Reference(mask_g_id)),
                ("TR", Object::Dictionary(invert_tr)),
            ])),
        ),
    ]));

    // 1x1 RGB image preblended against white Matte [1 1 1] at 50% alpha (128/255):
    // Red (1,0,0) preblended with white at alpha=0.5 -> (1.0, 0.5, 0.5) => [255, 128, 128].
    let smask_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Image".to_vec())),
            ("Width", Object::Integer(1)),
            ("Height", Object::Integer(1)),
            ("ColorSpace", Object::Name(b"DeviceGray".to_vec())),
            ("BitsPerComponent", Object::Integer(8)),
            (
                "Matte",
                Object::Array(vec![1.0.into(), 1.0.into(), 1.0.into()]),
            ),
        ]),
        vec![128],
    ));
    let img_matte_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Image".to_vec())),
            ("Width", Object::Integer(1)),
            ("Height", Object::Integer(1)),
            ("ColorSpace", Object::Name(b"DeviceRGB".to_vec())),
            ("BitsPerComponent", Object::Integer(8)),
            ("SMask", Object::Reference(smask_id)),
        ]),
        vec![255, 128, 128],
    ));

    let resources_id = doc.add_object(Dictionary::from_iter([
        (
            "XObject",
            Object::Dictionary(Dictionary::from_iter([
                ("FmIso", Object::Reference(form_id)),
                ("ImMatte", Object::Reference(img_matte_id)),
            ])),
        ),
        (
            "ExtGState",
            Object::Dictionary(Dictionary::from_iter([("GS1", Object::Reference(gs_id))])),
        ),
    ]));
    let content = Content {
        operations: vec![
            Operation::new("q", vec![]),
            Operation::new("gs", vec![Object::Name(b"GS1".to_vec())]),
            Operation::new("Do", vec![Object::Name(b"FmIso".to_vec())]),
            Operation::new("Q", vec![]),
            Operation::new("q", vec![]),
            Operation::new(
                "cm",
                vec![
                    20.into(),
                    0.into(),
                    0.into(),
                    20.into(),
                    100.into(),
                    20.into(),
                ],
            ),
            Operation::new("Do", vec![Object::Name(b"ImMatte".to_vec())]),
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

    let page = render_pdf_page_svg(&pdf, 1).expect("render PDF 1.4 transparency");
    assert!(page.svg.contains(r#"mask-type="alpha" class="mask-alpha""#));
    assert!(page.svg.contains("<feComponentTransfer><feFuncA"));
    assert!(page.svg.contains(r#"opacity="0.500" class="iso-isolate""#));
    assert!(page.svg.contains("data:image/png;base64,"));
    assert!(!page.svg.contains("style="));

    let info = inspect_pdf(&pdf).expect("inspect transparency PDF");
    let html = render_pdf_pages_html(&info, std::slice::from_ref(&page));
    assert!(html.contains(".iso-isolate{isolation:isolate;}"));
    assert!(html.contains(".mask-alpha{mask-type:alpha;}"));
}

fn encrypt_type1(plain: &[u8], init_r: u16, salt_len: usize) -> Vec<u8> {
    let mut r = init_r;
    let mut out = Vec::with_capacity(salt_len + plain.len());
    for &p in std::iter::repeat_n(&0x55u8, salt_len).chain(plain.iter()) {
        let c = p ^ (r >> 8) as u8;
        r = (u16::from(c).wrapping_add(r))
            .wrapping_mul(52845)
            .wrapping_add(22719);
        out.push(c);
    }
    out
}

fn build_minimal_pfb() -> Vec<u8> {
    let cs_plain: Vec<u8> = vec![
        139, 248, 236, 13, 139, 139, 21, 247, 192, 249, 80, 5, 247, 192, 253, 80, 5, 9, 14,
    ];
    let cs_enc = encrypt_type1(&cs_plain, 4330, 4);
    let mut priv_plain = Vec::new();
    priv_plain.extend_from_slice(
        b"dup /Private 8 dict dup begin\n/lenIV 4 def\n/CharStrings 1 dict dup begin\n/A ",
    );
    priv_plain.extend_from_slice(cs_enc.len().to_string().as_bytes());
    priv_plain.extend_from_slice(b" RD ");
    priv_plain.extend_from_slice(&cs_enc);
    priv_plain.extend_from_slice(b" ND\nend\nend\n");
    let eexec_bin = encrypt_type1(&priv_plain, 55665, 4);

    let ascii = b"%!PS-AdobeFont-1.0: TestT1 001.000\n/FontMatrix [0.001 0 0 0.001 0 0] readonly def\n/Encoding 256 array\ndup 65 /A put\nreadonly def\ncurrentfile eexec\n";
    let mut pfb = Vec::new();
    pfb.extend_from_slice(&[0x80, 0x01]);
    pfb.extend_from_slice(&(ascii.len() as u32).to_le_bytes());
    pfb.extend_from_slice(ascii);
    pfb.extend_from_slice(&[0x80, 0x02]);
    pfb.extend_from_slice(&(eexec_bin.len() as u32).to_le_bytes());
    pfb.extend_from_slice(&eexec_bin);
    pfb.extend_from_slice(&[0x80, 0x03]);
    pfb
}

#[test]
fn type1_pfb_and_type3_charprocs_fonts() {
    let mut doc = Document::with_version("1.4");
    let pages_id = doc.new_object_id();

    // Type 1 embedded /FontFile (PFB)
    let pfb_id = doc.add_object(Stream::new(Dictionary::new(), build_minimal_pfb()));
    let t1_desc_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"FontDescriptor".to_vec())),
        ("FontName", Object::Name(b"TestT1".to_vec())),
        ("FontFile", Object::Reference(pfb_id)),
    ]));
    let t1_font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"TestT1".to_vec())),
        ("FontDescriptor", Object::Reference(t1_desc_id)),
    ]));

    // Type 3 font drawing a solid square glyph for code 66 ('B') via /CharProcs + d0
    let glyph_b_proc = doc.add_object(Stream::new(
        Dictionary::new(),
        Content {
            operations: vec![
                Operation::new("d0", vec![500.into(), 0.into()]),
                Operation::new("re", vec![0.into(), 0.into(), 400.into(), 400.into()]),
                Operation::new("f", vec![]),
            ],
        }
        .encode()
        .unwrap(),
    ));
    let t3_font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type3".to_vec())),
        (
            "FontBBox",
            Object::Array(vec![0.into(), 0.into(), 500.into(), 500.into()]),
        ),
        (
            "FontMatrix",
            Object::Array(vec![
                0.001.into(),
                0.into(),
                0.into(),
                0.001.into(),
                0.into(),
                0.into(),
            ]),
        ),
        (
            "CharProcs",
            Object::Dictionary(Dictionary::from_iter([(
                "sq",
                Object::Reference(glyph_b_proc),
            )])),
        ),
        (
            "Encoding",
            Object::Dictionary(Dictionary::from_iter([(
                "Differences",
                Object::Array(vec![66.into(), Object::Name(b"sq".to_vec())]),
            )])),
        ),
        ("FirstChar", Object::Integer(66)),
        ("LastChar", Object::Integer(66)),
        ("Widths", Object::Array(vec![500.into()])),
    ]));

    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([
            ("F_T1", Object::Reference(t1_font_id)),
            ("F_T3", Object::Reference(t3_font_id)),
        ])),
    )]));
    let content = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec![Object::Name(b"F_T1".to_vec()), 20.into()]),
            Operation::new("Td", vec![10.into(), 50.into()]),
            Operation::new(
                "Tj",
                vec![Object::String(b"A".to_vec(), StringFormat::Literal)],
            ),
            Operation::new("rg", vec![0.0.into(), 0.5.into(), 0.0.into()]),
            Operation::new("Tf", vec![Object::Name(b"F_T3".to_vec()), 20.into()]),
            Operation::new("Td", vec![40.into(), 0.into()]),
            Operation::new(
                "Tj",
                vec![Object::String(b"B".to_vec(), StringFormat::Literal)],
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

    let page = render_pdf_page_svg(&pdf, 1).expect("render Type 1 + Type 3 fonts");
    // Type 1 PFB outline rendered via <path id="g0"> + <use href="#g0">
    assert!(
        page.svg
            .contains(r#"<path id="g0" d="M0.0 0.0 L300.0 700.0"#)
    );
    assert!(page.svg.contains(r##"<use href="#g0""##));
    // Type 3 /CharProcs painted green square path
    assert!(page.svg.contains(r#"fill="rgb(0,128,0)""#));
    assert!(!page.svg.contains("style="));
}

#[test]
fn type1_cached_glyph_preserves_advance_width() {
    let mut doc = Document::with_version("1.4");
    let pages_id = doc.new_object_id();
    let pfb_id = doc.add_object(Stream::new(Dictionary::new(), build_minimal_pfb()));
    let t1_desc_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"FontDescriptor".to_vec())),
        ("FontName", Object::Name(b"TestT1".to_vec())),
        ("FontFile", Object::Reference(pfb_id)),
    ]));
    // Deliberately omit /Widths so advance width comes strictly from the Type 1 charstring hsbw (600).
    let t1_font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"TestT1".to_vec())),
        ("FontDescriptor", Object::Reference(t1_desc_id)),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([(
            "F1",
            Object::Reference(t1_font_id),
        )])),
    )]));
    let content = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec![Object::Name(b"F1".to_vec()), 20.into()]),
            Operation::new("Td", vec![10.into(), 50.into()]),
            Operation::new(
                "Tj",
                vec![Object::String(b"AAA".to_vec(), StringFormat::Literal)],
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

    let page = render_pdf_page_svg(&pdf, 1).expect("render repeated Type 1 glyphs");
    // Single cached <path id="g0"> reused for all 3 occurrences with uniform 12.00pt advance (600 * 0.001 * 20).
    assert_eq!(page.svg.matches(r#"<path id="g0""#).count(), 1);
    assert_eq!(page.svg.matches(r##"<use href="#g0""##).count(), 3);
    assert!(page.svg.contains("10.00 50.00)"), "svg={}", page.svg);
    assert!(page.svg.contains("22.00 50.00)"), "svg={}", page.svg);
    assert!(page.svg.contains("34.00 50.00)"), "svg={}", page.svg);
}

#[test]
fn link_annotations_synthesized_ap_and_page_labels() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let page1_id = doc.new_object_id();
    let page2_id = doc.new_object_id();

    let link_internal = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Link".to_vec())),
        (
            "Rect",
            Object::Array(vec![10.into(), 10.into(), 60.into(), 25.into()]),
        ),
        (
            "Dest",
            Object::Array(vec![
                Object::Reference(page2_id),
                Object::Name(b"Fit".to_vec()),
            ]),
        ),
    ]));
    let link_https = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Link".to_vec())),
        (
            "Rect",
            Object::Array(vec![70.into(), 10.into(), 130.into(), 25.into()]),
        ),
        (
            "A",
            Object::Dictionary(Dictionary::from_iter([
                ("S", Object::Name(b"URI".to_vec())),
                (
                    "URI",
                    Object::String(b"https://sorane.dev".to_vec(), StringFormat::Literal),
                ),
            ])),
        ),
    ]));
    let link_js_evil = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Link".to_vec())),
        (
            "Rect",
            Object::Array(vec![140.into(), 10.into(), 190.into(), 25.into()]),
        ),
        (
            "A",
            Object::Dictionary(Dictionary::from_iter([
                ("S", Object::Name(b"URI".to_vec())),
                (
                    "URI",
                    Object::String(b"javascript:alert(1)".to_vec(), StringFormat::Literal),
                ),
            ])),
        ),
    ]));
    let highlight_annot = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Highlight".to_vec())),
        (
            "Rect",
            Object::Array(vec![10.into(), 40.into(), 80.into(), 55.into()]),
        ),
        ("C", Object::Array(vec![1.0.into(), 1.0.into(), 0.0.into()])),
    ]));
    let widget_tx = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Widget".to_vec())),
        ("FT", Object::Name(b"Tx".to_vec())),
        (
            "V",
            Object::String(b"FormValue42".to_vec(), StringFormat::Literal),
        ),
        (
            "Rect",
            Object::Array(vec![10.into(), 65.into(), 120.into(), 85.into()]),
        ),
    ]));
    let widget_btn = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Widget".to_vec())),
        ("FT", Object::Name(b"Btn".to_vec())),
        ("AS", Object::Name(b"Yes".to_vec())),
        (
            "Rect",
            Object::Array(vec![130.into(), 65.into(), 150.into(), 85.into()]),
        ),
    ]));

    let empty_content = doc.add_object(Stream::new(Dictionary::new(), Vec::new()));
    doc.objects.insert(
        page1_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Page".to_vec())),
            ("Parent", Object::Reference(pages_id)),
            (
                "MediaBox",
                Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
            ),
            ("Contents", Object::Reference(empty_content)),
            (
                "Annots",
                Object::Array(vec![
                    Object::Reference(link_internal),
                    Object::Reference(link_https),
                    Object::Reference(link_js_evil),
                    Object::Reference(highlight_annot),
                    Object::Reference(widget_tx),
                    Object::Reference(widget_btn),
                ]),
            ),
        ])),
    );
    doc.objects.insert(
        page2_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Page".to_vec())),
            ("Parent", Object::Reference(pages_id)),
            (
                "MediaBox",
                Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
            ),
            ("Contents", Object::Reference(empty_content)),
        ])),
    );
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
    // PageLabels: page 0 -> lowercase Roman "i", page 1 -> prefix "A-" + decimal "1"
    let page_labels = Dictionary::from_iter([(
        "Nums",
        Object::Array(vec![
            0.into(),
            Object::Dictionary(Dictionary::from_iter([("S", Object::Name(b"r".to_vec()))])),
            1.into(),
            Object::Dictionary(Dictionary::from_iter([
                ("S", Object::Name(b"D".to_vec())),
                ("P", Object::String(b"A-".to_vec(), StringFormat::Literal)),
                ("St", Object::Integer(1)),
            ])),
        ]),
    )]);
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
        ("PageLabels", Object::Dictionary(page_labels)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let pdf = save_doc(&mut doc);

    let info = inspect_pdf(&pdf).expect("inspect PageLabels");
    assert_eq!(info.page_labels, vec!["i", "A-1"]);

    let page1 = render_pdf_page_svg(&pdf, 1).expect("render Link & synthesized annots");
    assert!(page1.svg.contains(r##"<a href="#pdf-page-2">"##));
    assert!(
        page1
            .svg
            .contains(r#"<a href="https://sorane.dev" target="_blank" rel="noopener noreferrer">"#)
    );
    assert!(
        !page1.svg.contains("javascript:"),
        "dangerous URI scheme must be rejected"
    );
    assert!(
        page1
            .svg
            .contains(r#"fill="rgb(255,255,0)" fill-opacity="0.35" class="bm-multiply""#)
    );
    assert!(page1.svg.contains(">FormValue42</text>"));
    assert!(page1.svg.contains(r#"stroke-linecap="round""#));
    assert!(!page1.svg.contains("style="));

    let html = render_pdf_pages_html(&info, std::slice::from_ref(&page1));
    assert!(html.contains("ページ 1 (i) / 2"));
}

#[test]
fn tagged_pdf_struct_tree_mcid_reading_order_and_pdf20_extensions() {
    let mut doc = Document::with_version("2.0");
    let pages_id = doc.new_object_id();
    let page_id = doc.new_object_id();

    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
    )]));

    // Content stream draws Artifact header, then MCID 1 ("SecondBody"), then MCID 0 ("FirstTitle")!
    let content = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec![Object::Name(b"F1".to_vec()), 12.into()]),
            Operation::new("BMC", vec![Object::Name(b"Artifact".to_vec())]),
            Operation::new("Td", vec![10.into(), 90.into()]),
            Operation::new(
                "Tj",
                vec![Object::String(
                    b"RunningHeader".to_vec(),
                    StringFormat::Literal,
                )],
            ),
            Operation::new("EMC", vec![]),
            Operation::new(
                "BDC",
                vec![
                    Object::Name(b"P".to_vec()),
                    Object::Dictionary(Dictionary::from_iter([("MCID", Object::Integer(1))])),
                ],
            ),
            Operation::new("Td", vec![0.into(), (-30).into()]),
            Operation::new(
                "Tj",
                vec![Object::String(
                    b"SecondBody".to_vec(),
                    StringFormat::Literal,
                )],
            ),
            Operation::new("EMC", vec![]),
            Operation::new(
                "BDC",
                vec![
                    Object::Name(b"Title".to_vec()),
                    Object::Dictionary(Dictionary::from_iter([("MCID", Object::Integer(0))])),
                ],
            ),
            Operation::new("Td", vec![0.into(), 20.into()]),
            Operation::new(
                "Tj",
                vec![Object::String(
                    b"FirstTitle".to_vec(),
                    StringFormat::Literal,
                )],
            ),
            Operation::new("EMC", vec![]),
            Operation::new("ET", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));

    // PDF 2.0 per-page /OutputIntents
    let page_oi = Dictionary::from_iter([
        ("Type", Object::Name(b"OutputIntent".to_vec())),
        ("S", Object::Name(b"GTS_PDFX".to_vec())),
        (
            "OutputConditionIdentifier",
            Object::String(b"JapanColor2001Coated".to_vec(), StringFormat::Literal),
        ),
    ]);
    doc.objects.insert(
        page_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Page".to_vec())),
            ("Parent", Object::Reference(pages_id)),
            ("Resources", Object::Reference(resources_id)),
            (
                "MediaBox",
                Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
            ),
            ("Contents", Object::Reference(content_id)),
            (
                "OutputIntents",
                Object::Array(vec![Object::Dictionary(page_oi)]),
            ),
        ])),
    );
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );

    // PDF 2.0 Namespace + StructTreeRoot ordering MCID 0 -> MCID 1 -> Figure(/Alt)
    let ns_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Namespace".to_vec())),
        (
            "NS",
            Object::String(b"http://iso.org/pdf2/ssn".to_vec(), StringFormat::Literal),
        ),
    ]));
    let elem_title = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"StructElem".to_vec())),
        ("S", Object::Name(b"CustomHeading".to_vec())), // RoleMap -> H1
        ("NS", Object::Reference(ns_id)),
        ("Pg", Object::Reference(page_id)),
        ("K", Object::Integer(0)),
    ]));
    let elem_body = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"StructElem".to_vec())),
        ("S", Object::Name(b"P".to_vec())),
        ("Pg", Object::Reference(page_id)),
        ("K", Object::Integer(1)),
    ]));
    let elem_fig = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"StructElem".to_vec())),
        ("S", Object::Name(b"Figure".to_vec())),
        ("Pg", Object::Reference(page_id)),
        (
            "Alt",
            Object::String(b"Revenue Chart".to_vec(), StringFormat::Literal),
        ),
    ]));
    let doc_elem = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"StructElem".to_vec())),
        ("S", Object::Name(b"Document".to_vec())),
        (
            "K",
            Object::Array(vec![
                Object::Reference(elem_title),
                Object::Reference(elem_body),
                Object::Reference(elem_fig),
            ]),
        ),
    ]));
    let struct_root = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"StructTreeRoot".to_vec())),
        (
            "RoleMap",
            Object::Dictionary(Dictionary::from_iter([(
                "CustomHeading",
                Object::Name(b"H1".to_vec()),
            )])),
        ),
        ("K", Object::Reference(doc_elem)),
    ]));

    // PDF 2.0 UTF-8 BOM (0xEF 0xBB 0xBF) in /Info /Title
    let mut utf8_title = vec![0xEF, 0xBB, 0xBF];
    utf8_title.extend_from_slice("報告書2026".as_bytes());
    let info_id = doc.add_object(Dictionary::from_iter([(
        "Title",
        Object::String(utf8_title, StringFormat::Literal),
    )]));
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
        (
            "MarkInfo",
            Object::Dictionary(Dictionary::from_iter([("Marked", Object::Boolean(true))])),
        ),
        ("StructTreeRoot", Object::Reference(struct_root)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    doc.trailer.set("Info", Object::Reference(info_id));
    let pdf = save_doc(&mut doc);

    let info = inspect_pdf(&pdf).expect("inspect Tagged PDF 2.0");
    assert!(info.is_tagged);
    assert_eq!(info.title.as_deref(), Some("報告書2026"));
    assert!(
        info.output_intents
            .contains(&"Page 1: GTS_PDFX (JapanColor2001Coated)".to_owned()),
        "intents={:?}",
        info.output_intents
    );
    assert_eq!(info.structure_tree.len(), 1);
    let root = &info.structure_tree[0];
    assert_eq!(root.role, "Document");
    assert_eq!(root.children.len(), 3);
    assert_eq!(root.children[0].role, "H1");
    assert_eq!(
        root.children[0].namespace.as_deref(),
        Some("http://iso.org/pdf2/ssn")
    );
    assert_eq!(root.children[2].alt.as_deref(), Some("Revenue Chart"));

    // Logical reading order puts FirstTitle before SecondBody, includes Figure Alt, and drops Artifact!
    let text = &info.page_texts[0];
    let pos_first = text.find("FirstTitle").expect("FirstTitle present");
    let pos_second = text.find("SecondBody").expect("SecondBody present");
    assert!(
        pos_first < pos_second,
        "logical reading order violated: {text:?}"
    );
    assert!(text.contains("Revenue Chart"));
    assert!(
        !text.contains("RunningHeader"),
        "Artifact must be excluded from logical reading order: {text:?}"
    );
}

#[test]
fn mesh_and_function_shadings_types_1_4_5_6() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    // ShadingType 1: Function-based (x, y) -> (x, y, 0.5)
    let fn_t1 = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("FunctionType", Object::Integer(4)),
            (
                "Domain",
                Object::Array(vec![0.0.into(), 1.0.into(), 0.0.into(), 1.0.into()]),
            ),
            (
                "Range",
                Object::Array(vec![
                    0.0.into(),
                    1.0.into(),
                    0.0.into(),
                    1.0.into(),
                    0.0.into(),
                    1.0.into(),
                ]),
            ),
        ]),
        b"{ 0.5 }".to_vec(),
    ));
    let sh1 = Dictionary::from_iter([
        ("ShadingType", Object::Integer(1)),
        ("ColorSpace", Object::Name(b"DeviceRGB".to_vec())),
        (
            "Domain",
            Object::Array(vec![0.0.into(), 1.0.into(), 0.0.into(), 1.0.into()]),
        ),
        (
            "Matrix",
            Object::Array(vec![
                40.0.into(),
                0.0.into(),
                0.0.into(),
                40.0.into(),
                5.0.into(),
                50.0.into(),
            ]),
        ),
        ("Function", Object::Reference(fn_t1)),
    ]);

    // ShadingType 4: Free-form Gouraud triangle mesh (BitsPerFlag=8, BitsPerCoord=8, BitsPerComp=8)
    // 1 triangle (flag=0): (0,0) red, (255,0) green, (128,255) blue over [50..95, 50..90]
    let sh4_bytes: Vec<u8> = vec![
        0, // flag 0
        0, 0, 255, 0, 0, // v0
        255, 0, 0, 255, 0, // v1
        128, 255, 0, 0, 255, // v2
    ];
    let sh4_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("ShadingType", Object::Integer(4)),
            ("ColorSpace", Object::Name(b"DeviceRGB".to_vec())),
            ("BitsPerCoordinate", Object::Integer(8)),
            ("BitsPerComponent", Object::Integer(8)),
            ("BitsPerFlag", Object::Integer(8)),
            (
                "Decode",
                Object::Array(vec![
                    50.0.into(),
                    95.0.into(),
                    50.0.into(),
                    90.0.into(),
                    0.0.into(),
                    1.0.into(),
                    0.0.into(),
                    1.0.into(),
                    0.0.into(),
                    1.0.into(),
                ]),
            ),
        ]),
        sh4_bytes,
    ));

    // ShadingType 5: 2x2 Lattice mesh over [100..145, 50..90]
    let sh5_bytes: Vec<u8> = vec![
        0, 0, 255, 0, 0, // (0,0)
        255, 0, 0, 255, 0, // (1,0)
        0, 255, 0, 0, 255, // (0,1)
        255, 255, 255, 255, 0, // (1,1)
    ];
    let sh5_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("ShadingType", Object::Integer(5)),
            ("ColorSpace", Object::Name(b"DeviceRGB".to_vec())),
            ("BitsPerCoordinate", Object::Integer(8)),
            ("BitsPerComponent", Object::Integer(8)),
            ("VerticesPerRow", Object::Integer(2)),
            (
                "Decode",
                Object::Array(vec![
                    100.0.into(),
                    145.0.into(),
                    50.0.into(),
                    90.0.into(),
                    0.0.into(),
                    1.0.into(),
                    0.0.into(),
                    1.0.into(),
                    0.0.into(),
                    1.0.into(),
                ]),
            ),
        ]),
        sh5_bytes,
    ));

    // ShadingType 6: Coons patch mesh (flag=0, 12 boundary points + 4 RGB colors) over [150..195, 50..90]
    let sh6_bytes: Vec<u8> = vec![
        0, // flag 0
        0, 0, 0, 85, 0, 170, 0, 255, // left edge
        85, 255, 170, 255, 255, 255, // top edge
        255, 170, 255, 85, 255, 0, // right edge
        170, 0, 85, 0, // bottom edge
        255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 0, // 4 corner colors
    ];
    let sh6_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("ShadingType", Object::Integer(6)),
            ("ColorSpace", Object::Name(b"DeviceRGB".to_vec())),
            ("BitsPerCoordinate", Object::Integer(8)),
            ("BitsPerComponent", Object::Integer(8)),
            ("BitsPerFlag", Object::Integer(8)),
            (
                "Decode",
                Object::Array(vec![
                    150.0.into(),
                    195.0.into(),
                    50.0.into(),
                    90.0.into(),
                    0.0.into(),
                    1.0.into(),
                    0.0.into(),
                    1.0.into(),
                    0.0.into(),
                    1.0.into(),
                ]),
            ),
        ]),
        sh6_bytes,
    ));

    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Shading",
        Object::Dictionary(Dictionary::from_iter([
            ("Sh1", Object::Dictionary(sh1)),
            ("Sh4", Object::Reference(sh4_id)),
            ("Sh5", Object::Reference(sh5_id)),
            ("Sh6", Object::Reference(sh6_id)),
        ])),
    )]));
    let content = Content {
        operations: vec![
            Operation::new("sh", vec![Object::Name(b"Sh1".to_vec())]),
            Operation::new("sh", vec![Object::Name(b"Sh4".to_vec())]),
            Operation::new("sh", vec![Object::Name(b"Sh5".to_vec())]),
            Operation::new("sh", vec![Object::Name(b"Sh6".to_vec())]),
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

    let page = render_pdf_page_svg(&pdf, 1).expect("render mesh & function shadings");
    assert!(
        page.diagnostics.is_empty(),
        "ShadingTypes 1/4/5/6 must render cleanly without fallback: {:?}",
        page.diagnostics
    );
    assert_eq!(
        page.svg.matches("data:image/png;base64,").count(),
        4,
        "expected 4 rasterized shading PNGs: {}",
        page.svg
    );
    assert!(!page.svg.contains("style="));
}
