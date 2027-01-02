// SPDX-License-Identifier: MIT OR Apache-2.0

//! Focused security regression tests for `sorane-pdf`.

use lopdf::{
    Dictionary, Document, Object, Stream, StringFormat, content::Content, content::Operation,
};
use sorane_pdf::{
    PdfAttachmentSpec, PdfAuditOptions, PdfAuditSeverity, PdfDisarmOptions, PdfError,
    PdfFindingCode, PdfXmlPayloadKind, PostUpdateKind, audit_pdf_security,
    audit_pdf_security_with_options, classify_post_signature_bytes, disarm_pdf,
    embed_pdf_attachments, inspect_pdf, render_pdf_page_svg,
};

fn build_clean_pdf() -> Vec<u8> {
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
            Operation::new("Td", vec![72.into(), 720.into()]),
            Operation::new("Tj", vec![Object::string_literal("Clean Document")]),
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
    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save clean PDF");
    out
}

#[test]
fn audit_options_max_bytes_clamp_enforces_lower_limit() {
    let pdf = build_clean_pdf();
    assert!(pdf.len() > 200);
    let mut opts = PdfAuditOptions::default();
    opts.max_bytes = 1024;
    // Pad PDF past 1024 bytes with whitespace comments
    let mut padded = pdf.clone();
    padded.extend_from_slice(&vec![b' '; 2048]);
    let report = audit_pdf_security_with_options(&padded, &opts);
    assert!(!report.safe);
    assert!(report.blocked_by_strict_parser);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == PdfFindingCode::InputSizeLimitExceeded)
    );
}

#[test]
fn audit_and_disarm_fail_closed_on_deep_nesting() {
    let mut doc = Document::load_mem(&build_clean_pdf()).expect("load clean PDF");
    // Build a 25-deep nested array containing a hidden JS dictionary at the bottom
    let mut nested = Object::Dictionary(Dictionary::from_iter([
        ("S", Object::Name(b"JavaScript".to_vec())),
        ("JS", Object::string_literal("app.alert(1)")),
    ]));
    for _ in 0..25 {
        nested = Object::Array(vec![nested]);
    }
    doc.add_object(nested);
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).expect("save deeply nested PDF");

    let audit = audit_pdf_security(&bytes);
    assert!(!audit.safe, "deep nesting must fail closed in audit");
    assert!(audit.blocked_by_strict_parser);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code == PdfFindingCode::MalformedPdf)
    );

    let err = disarm_pdf(&bytes, &PdfDisarmOptions::standard())
        .expect_err("deep nesting must fail closed in disarm");
    assert!(matches!(err, PdfError::SizeLimit(_)), "got {err:?}");
}

#[test]
fn audit_and_disarm_catch_indirect_s_utf16_uris_dangerous_schemes_and_strict_af_attachments() {
    let mut doc = Document::load_mem(&build_clean_pdf()).expect("load clean PDF");

    // 1. Indirect /S -> /JavaScript
    let js_name_id = doc.add_object(Object::Name(b"JavaScript".to_vec()));
    let _ind_js = doc.add_object(Dictionary::from_iter([(
        "S",
        Object::Reference(js_name_id),
    )]));

    // 2. Indirect UTF-16BE /URI -> "javascript:alert(1)"
    let mut utf16 = vec![0xFEu8, 0xFF];
    for ch in "javascript:alert(1)".encode_utf16() {
        utf16.extend_from_slice(&ch.to_be_bytes());
    }
    let uri_str_id = doc.add_object(Object::String(utf16, StringFormat::Hexadecimal));
    let _utf16_uri_action = doc.add_object(Dictionary::from_iter([
        ("S", Object::Name(b"URI".to_vec())),
        ("URI", Object::Reference(uri_str_id)),
    ]));

    // 3. data:, vbscript:, and protocol-relative // URIs
    let _data_uri = doc.add_object(Dictionary::from_iter([(
        "URI",
        Object::string_literal("data:text/html,<script>alert(1)</script>"),
    )]));
    let _vbs_uri = doc.add_object(Dictionary::from_iter([(
        "URI",
        Object::string_literal("vbscript:msgbox(1)"),
    )]));
    let _proto_rel = doc.add_object(Dictionary::from_iter([(
        "URI",
        Object::string_literal("//evil.example/share"),
    )]));

    // 4. Two separate /XFA entries to confirm no early-stop
    let xfa1 = doc.add_object(Stream::new(Dictionary::new(), b"<xfa1/>".to_vec()));
    let xfa2 = doc.add_object(Stream::new(Dictionary::new(), b"<xfa2/>".to_vec()));
    let _d1 = doc.add_object(Dictionary::from_iter([("XFA", Object::Reference(xfa1))]));
    let _d2 = doc.add_object(Dictionary::from_iter([("XFA", Object::Reference(xfa2))]));

    // 5. Embedded XML disguised with .bin extension + MIME application/xml, and .txt with XML content
    let xml_by_mime = doc.add_object(Stream::new(
        Dictionary::from_iter([("Subtype", Object::Name(b"application/xml".to_vec()))]),
        b"<Root>mime</Root>".to_vec(),
    ));
    let fs_mime = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Filespec".to_vec())),
        ("F", Object::string_literal("payload.bin")),
        (
            "EF",
            Object::Dictionary(Dictionary::from_iter([(
                "F",
                Object::Reference(xml_by_mime),
            )])),
        ),
    ]));
    let xml_by_content = doc.add_object(Stream::new(
        Dictionary::from_iter([("Subtype", Object::Name(b"text/plain".to_vec()))]),
        b"<?xml version=\"1.0\"?><Secret/>".to_vec(),
    ));
    let fs_content = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Filespec".to_vec())),
        ("F", Object::string_literal("notes.txt")),
        (
            "EF",
            Object::Dictionary(Dictionary::from_iter([(
                "F",
                Object::Reference(xml_by_content),
            )])),
        ),
    ]));

    // 6. /FileAttachment annotation and /AF on Catalog
    let file_annot = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"FileAttachment".to_vec())),
        ("FS", Object::Reference(fs_mime)),
    ]));
    let catalog_id = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
    if let Ok(cat) = doc.get_dictionary_mut(catalog_id) {
        cat.set(
            "AF",
            Object::Array(vec![
                Object::Reference(fs_mime),
                Object::Reference(fs_content),
            ]),
        );
    }
    let _ = file_annot;

    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).expect("save evasive PDF");

    let audit = audit_pdf_security(&bytes);
    assert!(!audit.safe);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code == PdfFindingCode::PdfJavaScript)
    );
    assert!(
        audit
            .findings
            .iter()
            .filter(|f| f.code == PdfFindingCode::PdfExternalUri
                && matches!(
                    f.severity,
                    PdfAuditSeverity::Critical | PdfAuditSeverity::High
                ))
            .count()
            >= 4,
        "expected UTF-16 javascript:, data:, vbscript:, and // URIs flagged: {:?}",
        audit.findings
    );

    let xfa_count = audit
        .xml_payloads
        .iter()
        .filter(|p| p.kind == PdfXmlPayloadKind::Xfa)
        .count();
    assert_eq!(xfa_count, 2, "must extract ALL /XFA payloads");

    let ef_xml_count = audit
        .xml_payloads
        .iter()
        .filter(|p| p.kind == PdfXmlPayloadKind::EmbeddedFile)
        .count();
    assert_eq!(
        ef_xml_count, 2,
        "must detect embedded XML by MIME and by content sniffing"
    );

    // Standard CDR must strip indirect /S /JavaScript, UTF-16 javascript:, data:, vbscript:, // URIs, and both /XFA
    let std_disarmed = disarm_pdf(&bytes, &PdfDisarmOptions::standard()).expect("standard CDR");
    assert!(
        std_disarmed.report.output_safe,
        "standard CDR output findings: {:?}",
        std_disarmed.report.output_audit.findings
    );

    // Strict CDR must ALSO strip /AF and /FileAttachment
    let strict_disarmed = disarm_pdf(&bytes, &PdfDisarmOptions::strict()).expect("strict CDR");
    assert!(strict_disarmed.report.output_safe);
    let strict_doc = Document::load_mem(&strict_disarmed.bytes).expect("reload strict PDF");
    let strict_cat = strict_doc.catalog().expect("catalog");
    assert!(!strict_cat.has(b"AF"), "strict CDR must strip /AF");
    for obj in strict_doc.objects.values() {
        if let Ok(d) = obj.as_dict() {
            assert_ne!(
                d.get(b"Subtype").and_then(Object::as_name).ok(),
                Some(b"FileAttachment".as_slice()),
                "strict CDR must neutralize /FileAttachment"
            );
        }
    }
}

#[test]
fn embed_attachment_rejects_dot_dotdot_control_chars_and_stores_trimmed_filename() {
    let base = build_clean_pdf();
    for bad in [
        ".",
        "..",
        "   ..  ",
        "a\nb.xml",
        "a\x00b.xml",
        "a\rb.xml",
        "x/y.xml",
    ] {
        let spec = PdfAttachmentSpec::xml(bad, b"<x/>".to_vec());
        assert!(
            embed_pdf_attachments(&base, &[spec]).is_err(),
            "filename '{bad:?}' must be rejected"
        );
    }

    let trimmed_spec = PdfAttachmentSpec::xml("  invoice.xml  ", b"<Invoice/>".to_vec());
    let updated = embed_pdf_attachments(&base, &[trimmed_spec]).expect("embed trimmed filename");
    let info = inspect_pdf(&updated).expect("inspect updated");
    assert_eq!(info.embedded_files.len(), 1);
    assert_eq!(info.embedded_files[0].name, "invoice.xml");
}

#[test]
fn render_1bit_mask_and_raster_pixel_cap_and_defs_budget_stay_bounded() {
    // 1. 4000x4000 1-bit /ImageMask (16M pixels, Flate-compressed tiny stream) must downsample cleanly
    //    and 5000x5000 (25M > 16M) must safely fall back without OOM.
    let mut doc = Document::load_mem(&build_clean_pdf()).expect("load clean PDF");
    let mask_4k_plain = vec![0xAAu8; (4000 / 8) * 4000];
    let mask_4k_zlib = miniz_oxide::deflate::compress_to_vec_zlib(&mask_4k_plain, 1);
    let mask_4k_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Image".to_vec())),
            ("Width", Object::Integer(4000)),
            ("Height", Object::Integer(4000)),
            ("BitsPerComponent", Object::Integer(1)),
            ("ImageMask", Object::Boolean(true)),
            ("Filter", Object::Name(b"FlateDecode".to_vec())),
        ]),
        mask_4k_zlib,
    ));

    let bomb_5k_zlib = miniz_oxide::deflate::compress_to_vec_zlib(&[0u8; 64], 1);
    let bomb_5k_id = doc.add_object(Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Image".to_vec())),
            ("Width", Object::Integer(5000)),
            ("Height", Object::Integer(5000)),
            ("BitsPerComponent", Object::Integer(1)),
            ("ImageMask", Object::Boolean(true)),
            ("Filter", Object::Name(b"FlateDecode".to_vec())),
        ]),
        bomb_5k_zlib,
    ));

    let page_id = *doc.get_pages().values().next().unwrap();
    let res_id = doc
        .get_dictionary(page_id)
        .unwrap()
        .get(b"Resources")
        .unwrap()
        .as_reference()
        .unwrap();
    if let Ok(res) = doc.get_dictionary_mut(res_id) {
        res.set(
            "XObject",
            Object::Dictionary(Dictionary::from_iter([
                ("Im4k", Object::Reference(mask_4k_id)),
                ("Im5k", Object::Reference(bomb_5k_id)),
            ])),
        );
    }

    // Also include vertical TJ with i64::MIN to confirm no overflow panic
    let content = Content {
        operations: vec![
            Operation::new("q", vec![]),
            Operation::new(
                "cm",
                vec![
                    100.into(),
                    0.into(),
                    0.into(),
                    100.into(),
                    10.into(),
                    10.into(),
                ],
            ),
            Operation::new("Do", vec![Object::Name(b"Im4k".to_vec())]),
            Operation::new("Do", vec![Object::Name(b"Im5k".to_vec())]),
            Operation::new("Q", vec![]),
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec![Object::Name(b"F1".to_vec()), 12.into()]),
            Operation::new(
                "TJ",
                vec![Object::Array(vec![
                    Object::string_literal("Hi"),
                    Object::Integer(i64::MIN),
                    Object::string_literal("Lo"),
                ])],
            ),
            Operation::new("ET", vec![]),
        ],
    };
    let cid = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    if let Ok(page) = doc.get_dictionary_mut(page_id) {
        page.set("Contents", Object::Reference(cid));
    }

    let mut pdf_bytes = Vec::new();
    doc.save_to(&mut pdf_bytes).expect("save image test PDF");
    let rendered = render_pdf_page_svg(&pdf_bytes, 1).expect("render page 1");
    assert!(rendered.svg.contains("data:image/png;base64,"));
    assert!(rendered.svg.len() < 4 * 1024 * 1024);
}

#[test]
fn inspect_mcid_own_text_is_bounded_on_huge_k_array() {
    let mut doc = Document::load_mem(&build_clean_pdf()).expect("load clean PDF");
    let page_id = *doc.get_pages().values().next().unwrap();

    // Put a single MCID 0 with ~100 bytes of text in the page content stream
    let bdc_stream = b"/P <</MCID 0>> BDC BT /F1 12 Tf 72 720 Td (Repeated MCID Payload Text 0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ) Tj ET EMC";
    let cid = doc.add_object(Stream::new(Dictionary::new(), bdc_stream.to_vec()));
    if let Ok(page) = doc.get_dictionary_mut(page_id) {
        page.set("Contents", Object::Reference(cid));
    }

    // Create a /StructTreeRoot /K referencing MCID 0 ten thousand times
    let k_arr: Vec<Object> = (0..10_000).map(|_| Object::Integer(0)).collect();
    let elem_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"StructElem".to_vec())),
        ("S", Object::Name(b"P".to_vec())),
        ("Pg", Object::Reference(page_id)),
        ("K", Object::Array(k_arr)),
    ]));
    let tree_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"StructTreeRoot".to_vec())),
        ("K", Object::Reference(elem_id)),
    ]));
    let catalog_id = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
    if let Ok(cat) = doc.get_dictionary_mut(catalog_id) {
        cat.set("StructTreeRoot", Object::Reference(tree_id));
    }

    let mut pdf_bytes = Vec::new();
    doc.save_to(&mut pdf_bytes).expect("save tagged PDF");
    let info = inspect_pdf(&pdf_bytes).expect("inspect tagged PDF");
    assert!(info.is_tagged);
    let node_text = info.structure_tree[0].text.as_deref().unwrap_or("");
    assert!(!node_text.is_empty());
    assert!(node_text.chars().count() <= 8192);
}

#[test]
fn post_signature_bytes_heuristic_blocks_hex_escapes_objstm_and_ocproperties() {
    assert_eq!(
        classify_post_signature_bytes(
            b"\n10 0 obj\n<< /DSS 11 0 R /Type /#50age >>\nendobj\nstartxref\n10\n%%EOF\n"
        ),
        PostUpdateKind::ContentModified
    );
    assert_eq!(
        classify_post_signature_bytes(
            b"\n10 0 obj\n<< /DSS 11 0 R /Type /ObjStm /N 1 /First 5 >>\nendobj\n"
        ),
        PostUpdateKind::ContentModified
    );
    assert_eq!(
        classify_post_signature_bytes(
            b"\n10 0 obj\n<< /Type /Catalog /DSS 11 0 R /OCProperties << >> >>\nendobj\n"
        ),
        PostUpdateKind::ContentModified
    );
}

#[test]
fn audit_and_disarm_catch_and_strip_external_stream_file_specs() {
    for target in ["http://evil.example/payload", "/etc/passwd"] {
        let mut doc = Document::load_mem(&build_clean_pdf()).expect("load clean PDF");
        let ext_stream = Stream::new(
            Dictionary::from_iter([
                ("F", Object::string_literal(target)),
                ("FFilter", Object::Name(b"FlateDecode".to_vec())),
                (
                    "FDecodeParms",
                    Object::Dictionary(Dictionary::from_iter([("Columns", Object::Integer(4))])),
                ),
            ]),
            Vec::new(),
        );
        doc.add_object(ext_stream);
        let mut bytes = Vec::new();
        doc.save_to(&mut bytes).expect("save external-stream PDF");

        let report = audit_pdf_security(&bytes);
        assert!(
            !report.safe,
            "external stream /F ({target}) must mark PDF unsafe"
        );
        let finding = report
            .findings
            .iter()
            .find(|f| f.code == PdfFindingCode::PdfExternalStream)
            .expect("expected PdfExternalStream finding");
        assert_eq!(finding.severity, PdfAuditSeverity::High);
        assert_eq!(finding.snippet.as_deref(), Some(target));

        for options in [PdfDisarmOptions::standard(), PdfDisarmOptions::strict()] {
            let disarmed = disarm_pdf(&bytes, &options).expect("disarm external stream PDF");
            assert!(
                disarmed.report.output_safe,
                "disarmed output must be safe for {target} (strict={}): {:?}",
                options.strict, disarmed.report.output_audit.findings
            );
            assert!(
                disarmed
                    .report
                    .actions
                    .iter()
                    .any(|a| a.rule_id == "CDR-PDF-EXT-STREAM"),
                "expected CDR-PDF-EXT-STREAM action in report: {:?}",
                disarmed.report.actions
            );
            let reparsed = Document::load_mem(&disarmed.bytes).expect("reparse disarmed PDF");
            for obj in reparsed.objects.values() {
                if let Object::Stream(s) = obj {
                    assert!(!s.dict.has(b"F"), "stream /F must be stripped");
                    assert!(!s.dict.has(b"FFilter"), "stream /FFilter must be stripped");
                    assert!(
                        !s.dict.has(b"FDecodeParms"),
                        "stream /FDecodeParms must be stripped"
                    );
                }
            }
        }
    }

    // Benign non-stream dictionary with /F (e.g., annotation flags) must not trigger PdfExternalStream
    let mut benign_doc = Document::load_mem(&build_clean_pdf()).expect("load clean PDF");
    benign_doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Text".to_vec())),
        ("F", Object::Integer(4)),
    ]));
    let mut benign_bytes = Vec::new();
    benign_doc
        .save_to(&mut benign_bytes)
        .expect("save benign PDF");
    let benign_report = audit_pdf_security(&benign_bytes);
    assert!(benign_report.safe);
    assert!(
        !benign_report
            .findings
            .iter()
            .any(|f| f.code == PdfFindingCode::PdfExternalStream)
    );
}

#[test]
fn inspect_embedded_file_safe_filename_neutralizes_traversal() {
    let mut doc = Document::load_mem(&build_clean_pdf()).expect("load clean PDF");
    let ef_stream_id = doc.add_object(Stream::new(
        Dictionary::from_iter([("Subtype", Object::Name(b"text/plain".to_vec()))]),
        b"synthetic".to_vec(),
    ));
    doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Filespec".to_vec())),
        ("F", Object::string_literal("../../etc/passwd")),
        ("UF", Object::string_literal("../../etc/passwd")),
        (
            "EF",
            Object::Dictionary(Dictionary::from_iter([(
                "F",
                Object::Reference(ef_stream_id),
            )])),
        ),
    ]));
    let mut pdf = Vec::new();
    doc.save_to(&mut pdf)
        .expect("save PDF with traversal attachment");

    let inspection = inspect_pdf(&pdf).expect("inspect PDF");
    assert_eq!(inspection.embedded_files.len(), 1);
    assert_eq!(inspection.embedded_files[0].name, "../../etc/passwd");
    assert_eq!(inspection.embedded_files[0].safe_filename(), "passwd");
}

#[cfg(feature = "pades")]
mod common;

#[cfg(feature = "pades")]
mod pades_shadow_attack_tests {
    use super::*;
    use common::{EcdsaP256Signer, issue_p256_cert};
    use p256::ecdsa::SigningKey;
    use sorane_pdf::{
        PadesSignOptions, PdfDssData, PdfRevisionPostUpdate, PdfVriEntry, append_pdf_dss,
        sign_pdf_pades, verify_pdf_signatures,
    };
    use sorane_trust::{CmsSignOptions, DigestAlgorithm, SignatureAlgorithm, SignatureValidation};

    fn sign_base_pdf() -> Vec<u8> {
        let base = build_clean_pdf();
        let key = SigningKey::from_bytes(&[0x33u8; 32].into()).unwrap();
        let cert_der = issue_p256_cert(
            1,
            "Shadow Test Signer",
            "Shadow Test Signer",
            &key,
            &key,
            false,
            None,
        );
        let signer = EcdsaP256Signer {
            key,
            cert_der,
            chain: Vec::new(),
        };
        let opts = PadesSignOptions::new(CmsSignOptions::new(
            DigestAlgorithm::Sha256,
            SignatureAlgorithm::EcdsaSha256,
        ));
        sign_pdf_pades(&base, &signer, &opts, None).expect("sign base PDF")
    }

    fn find_last_startxref(pdf: &[u8]) -> usize {
        let pos = pdf
            .windows(9)
            .rposition(|w| w == b"startxref")
            .expect("startxref");
        let rest = std::str::from_utf8(&pdf[pos + 9..]).unwrap();
        rest.split_whitespace().next().unwrap().parse().unwrap()
    }

    #[test]
    fn shadow_attack_disguised_with_dss_token_or_ocproperties_is_detected() {
        let signed = sign_base_pdf();
        let doc = Document::load_mem(&signed).expect("load signed PDF");
        let prev_xref = find_last_startxref(&signed);
        let catalog_id = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
        let page_id = *doc.get_pages().values().next().unwrap();
        let next_id = doc.max_id + 1;

        // Attack 1: Incremental update adds /DSS (spoofing LTV) AND mutates /Page MediaBox (no stream!)
        let mut atk1 = signed.clone();
        let mut page_dict = doc.get_dictionary(page_id).unwrap().clone();
        page_dict.set(
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 100.into(), 100.into()]),
        );
        let mut cat_dict = doc.get_dictionary(catalog_id).unwrap().clone();
        let dss_id = (next_id, 0);
        cat_dict.set("DSS", Object::Reference(dss_id));

        let mut entries = Vec::new();
        for (id, dict) in [
            (dss_id, Dictionary::new()),
            (catalog_id, cat_dict),
            (page_id, page_dict),
        ] {
            let off = atk1.len();
            let obj_str = format!("{} {} obj\n", id.0, id.1);
            atk1.extend_from_slice(obj_str.as_bytes());
            let mut tmp = Document::new();
            tmp.objects.insert(id, Object::Dictionary(dict));
            // Write minimal dictionary directly
            let mut s = String::from("<<");
            if id == dss_id {
                s.push_str(" /Type /DSS ");
            } else if id == catalog_id {
                let pages_ref = doc
                    .get_dictionary(catalog_id)
                    .unwrap()
                    .get(b"Pages")
                    .unwrap()
                    .as_reference()
                    .unwrap();
                let acro_ref = doc
                    .get_dictionary(catalog_id)
                    .unwrap()
                    .get(b"AcroForm")
                    .unwrap()
                    .as_reference()
                    .unwrap();
                s.push_str(&format!(
                    " /Type /Catalog /Pages {} {} R /AcroForm {} {} R /DSS {} {} R ",
                    pages_ref.0, pages_ref.1, acro_ref.0, acro_ref.1, dss_id.0, dss_id.1
                ));
            } else {
                let parent_ref = doc
                    .get_dictionary(page_id)
                    .unwrap()
                    .get(b"Parent")
                    .unwrap()
                    .as_reference()
                    .unwrap();
                s.push_str(&format!(
                    " /Type /Page /Parent {} {} R /MediaBox [0 0 100 100] ",
                    parent_ref.0, parent_ref.1
                ));
            }
            s.push_str(">>\nendobj\n");
            atk1.extend_from_slice(s.as_bytes());
            entries.push((id.0, off));
        }
        let xref_off = atk1.len();
        atk1.extend_from_slice(b"xref\n");
        for (num, off) in entries {
            atk1.extend_from_slice(format!("{num} 1\n{off:010} 00000 n \n").as_bytes());
        }
        atk1.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root {} {} R /Prev {prev_xref} >>\nstartxref\n{xref_off}\n%%EOF\n",
                next_id + 1,
                catalog_id.0,
                catalog_id.1
            )
            .as_bytes(),
        );

        let audit1 = audit_pdf_security(&atk1);
        assert!(
            !audit1.safe
                && audit1
                    .findings
                    .iter()
                    .any(|f| f.code == PdfFindingCode::PdfShadowUpdateRisk),
            "Attack 1 (/DSS + /Page mutation without stream) must trigger PdfShadowUpdateRisk: {:?}",
            audit1.findings
        );
        let sigs1 = verify_pdf_signatures(&atk1, SignatureValidation::default()).unwrap();
        assert_eq!(
            sigs1[0].post_signature_update,
            Some(PdfRevisionPostUpdate::ContentModified)
        );

        // Attack 2: Incremental update adds /OCProperties to Catalog (Shadow Attack Hide/Replace)
        let mut atk2 = signed.clone();
        let cat_off = atk2.len();
        let pages_ref = doc
            .get_dictionary(catalog_id)
            .unwrap()
            .get(b"Pages")
            .unwrap()
            .as_reference()
            .unwrap();
        let acro_ref = doc
            .get_dictionary(catalog_id)
            .unwrap()
            .get(b"AcroForm")
            .unwrap()
            .as_reference()
            .unwrap();
        atk2.extend_from_slice(
            format!(
                "{} {} obj\n<< /Type /Catalog /Pages {} {} R /AcroForm {} {} R /OCProperties << /OCGs [] >> >>\nendobj\n",
                catalog_id.0, catalog_id.1, pages_ref.0, pages_ref.1, acro_ref.0, acro_ref.1
            )
            .as_bytes(),
        );
        let xref2 = atk2.len();
        atk2.extend_from_slice(
            format!(
                "xref\n{} 1\n{cat_off:010} 00000 n \ntrailer\n<< /Size {} /Root {} {} R /Prev {prev_xref} >>\nstartxref\n{xref2}\n%%EOF\n",
                catalog_id.0,
                next_id,
                catalog_id.0,
                catalog_id.1
            )
            .as_bytes(),
        );

        let audit2 = audit_pdf_security(&atk2);
        assert!(
            !audit2.safe
                && audit2
                    .findings
                    .iter()
                    .any(|f| f.code == PdfFindingCode::PdfShadowUpdateRisk),
            "Attack 2 (/OCProperties added to Catalog) must trigger PdfShadowUpdateRisk: {:?}",
            audit2.findings
        );
        let sigs2 = verify_pdf_signatures(&atk2, SignatureValidation::default()).unwrap();
        assert_eq!(
            sigs2[0].post_signature_update,
            Some(PdfRevisionPostUpdate::ContentModified)
        );
    }

    #[test]
    fn shadow_attack_hidden_inside_compressed_objstm_is_detected() {
        let signed = sign_base_pdf();
        let doc = Document::load_mem(&signed).expect("load signed PDF");
        let prev_xref = find_last_startxref(&signed);
        let catalog_id = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
        let page_id = *doc.get_pages().values().next().unwrap();
        let parent_ref = doc
            .get_dictionary(page_id)
            .unwrap()
            .get(b"Parent")
            .unwrap()
            .as_reference()
            .unwrap();

        let objstm_num = doc.max_id + 1;
        let xref_num = doc.max_id + 2;

        // Pack a modified /Page object inside a Flate-compressed /ObjStm
        let header = format!("{} 0 ", page_id.0);
        let body = format!(
            "<< /Type /Page /Parent {} {} R /MediaBox [0 0 200 200] >>",
            parent_ref.0, parent_ref.1
        );
        let mut plain = Vec::new();
        plain.extend_from_slice(header.as_bytes());
        plain.extend_from_slice(body.as_bytes());
        let first = header.len();
        let compressed = miniz_oxide::deflate::compress_to_vec_zlib(&plain, 6);

        let mut atk = signed.clone();
        if !atk.ends_with(b"\n") {
            atk.push(b'\n');
        }
        let objstm_off = atk.len();
        atk.extend_from_slice(
            format!(
                "{objstm_num} 0 obj\n<< /Type /ObjStm /N 1 /First {first} /Filter /FlateDecode /Length {} >>\nstream\n",
                compressed.len()
            )
            .as_bytes(),
        );
        atk.extend_from_slice(&compressed);
        atk.extend_from_slice(b"\nendstream\nendobj\n");

        // Build PDF 1.5 XRef stream with /W [1 4 2] indexing page_id (type 2 in objstm), objstm_num (type 1), xref_num (type 1)
        let xref_off = atk.len();
        let mut xref_data = Vec::new();
        // Entry for page_id: type 2 (compressed), field2 = objstm_num, field3 = 0
        xref_data.push(2u8);
        xref_data.extend_from_slice(&objstm_num.to_be_bytes());
        xref_data.extend_from_slice(&0u16.to_be_bytes());
        // Entry for objstm_num: type 1, offset = objstm_off, gen = 0
        xref_data.push(1u8);
        xref_data.extend_from_slice(&(objstm_off as u32).to_be_bytes());
        xref_data.extend_from_slice(&0u16.to_be_bytes());
        // Entry for xref_num: type 1, offset = xref_off, gen = 0
        xref_data.push(1u8);
        xref_data.extend_from_slice(&(xref_off as u32).to_be_bytes());
        xref_data.extend_from_slice(&0u16.to_be_bytes());

        atk.extend_from_slice(
            format!(
                "{xref_num} 0 obj\n<< /Type /XRef /Size {} /Root {} {} R /Prev {prev_xref} /W [1 4 2] /Index [{} 1 {objstm_num} 2] /Length {} >>\nstream\n",
                xref_num + 1,
                catalog_id.0,
                catalog_id.1,
                page_id.0,
                xref_data.len()
            )
            .as_bytes(),
        );
        atk.extend_from_slice(&xref_data);
        atk.extend_from_slice(
            format!("\nendstream\nendobj\nstartxref\n{xref_off}\n%%EOF\n").as_bytes(),
        );

        let audit = audit_pdf_security(&atk);
        assert!(
            !audit.safe
                && audit
                    .findings
                    .iter()
                    .any(|f| f.code == PdfFindingCode::PdfShadowUpdateRisk),
            "ObjStm-hidden /Page Shadow Attack must be caught: {:?}",
            audit.findings
        );
        let sigs = verify_pdf_signatures(&atk, SignatureValidation::default()).unwrap();
        assert_eq!(
            sigs[0].post_signature_update,
            Some(PdfRevisionPostUpdate::ContentModified)
        );
    }

    #[test]
    fn pades_lt_allows_info_moddate_and_extensions_but_rejects_info_title_tampering() {
        let placeholder_br = b"/ByteRange [0 00100 00110 00000]";
        let objs = [
            b"<< /Producer (FreePDF) /CreationDate (D:20261204111734+01'00') >>".to_vec(),
            b"<< /Type /Catalog /Pages 3 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [4 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 3 0 R /MediaBox [0 0 595 842] >>".to_vec(),
            [
                b"<< /Type /Sig /SubFilter /ETSI.CAdES.detached ".as_slice(),
                placeholder_br.as_slice(),
                b" /Contents <00> >>".as_slice(),
            ]
            .concat(),
        ];
        // Build base PDF with /Root 2 0 R and /Info 1 0 R.
        let mut base = Vec::new();
        base.extend_from_slice(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n");
        let mut offsets = vec![0usize];
        for (idx, body) in objs.iter().enumerate() {
            offsets.push(base.len());
            base.extend_from_slice(format!("{} 0 obj\n", idx + 1).as_bytes());
            base.extend_from_slice(body);
            base.extend_from_slice(b"\nendobj\n");
        }
        let base_xref = base.len();
        base.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
        );
        for off in &offsets[1..] {
            base.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        base.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 2 0 R /Info 1 0 R >>\nstartxref\n{base_xref}\n%%EOF\n",
                objs.len() + 1
            )
            .as_bytes(),
        );
        let base_len = base.len();
        let br_pos = base
            .windows(placeholder_br.len())
            .position(|w| w == placeholder_br)
            .unwrap();
        let actual_br = format!("/ByteRange [0 00100 00110 {:05}]", base_len - 110);
        base[br_pos..br_pos + actual_br.len()].copy_from_slice(actual_br.as_bytes());

        // Case 1: Legitimate PAdES-LT update adding /DSS, /Catalog /Extensions, and /Info /ModDate.
        let mut legit = base.clone();
        let off1 = legit.len();
        legit.extend_from_slice(
            b"1 0 obj\n<< /Producer (FreePDF) /CreationDate (D:20261204111734+01'00') /ModDate (D:20261204111735+01'00') >>\nendobj\n",
        );
        let off2 = legit.len();
        legit.extend_from_slice(
            b"2 0 obj\n<< /Type /Catalog /Pages 3 0 R /Extensions << /ESIC << /BaseVersion /1.7 /ExtensionLevel 2 >> >> /DSS 6 0 R >>\nendobj\n",
        );
        let off6 = legit.len();
        legit.extend_from_slice(b"6 0 obj\n<< /Certs [7 0 R] >>\nendobj\n");
        let off7 = legit.len();
        legit.extend_from_slice(b"7 0 obj\n<< /Length 4 >>\nstream\n0123\nendstream\nendobj\n");
        let inc_xref = legit.len();
        legit.extend_from_slice(
            format!(
                "xref\n1 2\n{off1:010} 00000 n \n{off2:010} 00000 n \n6 2\n{off6:010} 00000 n \n{off7:010} 00000 n \n\
trailer\n<< /Size 8 /Root 2 0 R /Info 1 0 R /Prev {base_xref} >>\nstartxref\n{inc_xref}\n%%EOF\n"
            )
            .as_bytes(),
        );
        let audit_legit = audit_pdf_security(&legit);
        assert!(
            audit_legit.safe,
            "legitimate PAdES-LT /Info /ModDate + /Extensions + /DSS must be safe: {:?}",
            audit_legit.findings
        );

        // Case 2: Tampering /Info /Title in the post-signature update must be flagged.
        let mut tampered = base;
        let off1_t = tampered.len();
        tampered.extend_from_slice(
            b"1 0 obj\n<< /Producer (FreePDF) /CreationDate (D:20261204111734+01'00') /Title (Tampered) >>\nendobj\n",
        );
        let inc_xref_t = tampered.len();
        tampered.extend_from_slice(
            format!(
                "xref\n1 1\n{off1_t:010} 00000 n \n\
trailer\n<< /Size 6 /Root 2 0 R /Info 1 0 R /Prev {base_xref} >>\nstartxref\n{inc_xref_t}\n%%EOF\n"
            )
            .as_bytes(),
        );
        let audit_tampered = audit_pdf_security(&tampered);
        assert!(
            !audit_tampered.safe
                && audit_tampered
                    .findings
                    .iter()
                    .any(|f| f.code == PdfFindingCode::PdfShadowUpdateRisk),
            "tampered /Info /Title must be flagged as Shadow Attack: {:?}",
            audit_tampered.findings
        );
    }

    #[test]
    fn repeated_append_pdf_dss_merges_existing_vri_entries() {
        let signed = sign_base_pdf();
        let vri_sha1_hex = "A1".repeat(20);
        let dss1 = PdfDssData {
            certs: vec![vec![0x30, 0x03, 0x01, 0x01, 0x01]],
            crls: Vec::new(),
            ocsps: Vec::new(),
            vri_entries: vec![PdfVriEntry {
                signature_sha1_hex: vri_sha1_hex.clone(),
                certs: vec![vec![0x30, 0x03, 0x01, 0x01, 0x01]],
                crls: vec![vec![0x30, 0x03, 0x01, 0x01, 0x02]],
                ocsps: Vec::new(),
            }],
        };
        let with_dss1 = append_pdf_dss(&signed, &dss1).expect("append first DSS");

        let dss2 = PdfDssData {
            certs: vec![vec![0x30, 0x03, 0x01, 0x01, 0x03]],
            crls: Vec::new(),
            ocsps: vec![vec![0x30, 0x03, 0x01, 0x01, 0x04]],
            vri_entries: vec![PdfVriEntry {
                signature_sha1_hex: vri_sha1_hex.clone(),
                certs: vec![vec![0x30, 0x03, 0x01, 0x01, 0x03]],
                crls: Vec::new(),
                ocsps: vec![vec![0x30, 0x03, 0x01, 0x01, 0x04]],
            }],
        };
        let with_dss2 = append_pdf_dss(&with_dss1, &dss2).expect("append second DSS");

        let doc = Document::load_mem(&with_dss2).expect("reparse merged DSS PDF");
        let catalog = doc.catalog().expect("catalog");
        let dss_dict = catalog
            .get_deref(b"DSS", &doc)
            .and_then(Object::as_dict)
            .expect("DSS dict");
        let vri_dict = dss_dict
            .get_deref(b"VRI", &doc)
            .and_then(Object::as_dict)
            .expect("VRI dict");
        let entry = vri_dict
            .get_deref(vri_sha1_hex.as_bytes(), &doc)
            .and_then(Object::as_dict)
            .expect("merged VRI entry");
        let certs = entry
            .get_deref(b"Cert", &doc)
            .and_then(Object::as_array)
            .expect("VRI Cert array");
        let crls = entry
            .get_deref(b"CRL", &doc)
            .and_then(Object::as_array)
            .expect("VRI CRL array");
        let ocsps = entry
            .get_deref(b"OCSP", &doc)
            .and_then(Object::as_array)
            .expect("VRI OCSP array");
        assert_eq!(certs.len(), 2, "both VRI certs must be preserved");
        assert_eq!(crls.len(), 1, "prior VRI CRL must be preserved");
        assert_eq!(ocsps.len(), 1, "new VRI OCSP must be appended");
    }
}

#[test]
fn cyclic_page_labels_and_embedded_files_trees_terminate_cleanly() {
    let mut doc = Document::load_mem(&build_clean_pdf()).expect("load clean PDF");

    // Create a cyclic /PageLabels tree: node A -> Kids [A, A]
    let pl_node_id = doc.new_object_id();
    doc.objects.insert(
        pl_node_id,
        Object::Dictionary(Dictionary::from_iter([
            (
                "Nums",
                Object::Array(vec![
                    Object::Integer(0),
                    Object::Dictionary(Dictionary::from_iter([("S", Object::Name(b"r".to_vec()))])),
                ]),
            ),
            (
                "Kids",
                Object::Array(vec![
                    Object::Reference(pl_node_id),
                    Object::Reference(pl_node_id),
                ]),
            ),
        ])),
    );

    // Create a cyclic /Names /EmbeddedFiles tree: node B -> Kids [B, B]
    let ef_node_id = doc.new_object_id();
    doc.objects.insert(
        ef_node_id,
        Object::Dictionary(Dictionary::from_iter([(
            "Kids",
            Object::Array(vec![
                Object::Reference(ef_node_id),
                Object::Reference(ef_node_id),
            ]),
        )])),
    );
    let names_id = doc.add_object(Dictionary::from_iter([(
        "EmbeddedFiles",
        Object::Reference(ef_node_id),
    )]));

    let catalog_id = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
    if let Ok(cat) = doc.get_dictionary_mut(catalog_id) {
        cat.set("PageLabels", Object::Reference(pl_node_id));
        cat.set("Names", Object::Reference(names_id));
    }

    let mut pdf_bytes = Vec::new();
    doc.save_to(&mut pdf_bytes).expect("save cyclic tree PDF");

    let info = inspect_pdf(&pdf_bytes).expect("inspect cyclic PDF must terminate");
    assert_eq!(info.page_labels, vec!["i"]);

    // embed_pdf_attachments walks the existing /EmbeddedFiles name tree before rebuilding it
    let spec = PdfAttachmentSpec::new("test.txt", "text/plain", b"hello".to_vec());
    let updated = embed_pdf_attachments(&pdf_bytes, &[spec]).expect("embed on cyclic tree PDF");
    let info2 = inspect_pdf(&updated).expect("inspect updated PDF");
    assert_eq!(info2.embedded_files.len(), 1);
}

#[test]
fn post_signature_vri_hex_keys_starting_with_aa_af_ef_are_not_shadow_false_positives() {
    for vri_key in [
        "AA0123456789ABCDEF0123456789ABCDEF012345",
        "AF0123456789ABCDEF0123456789ABCDEF012345",
        "EF0123456789ABCDEF0123456789ABCDEF012345",
    ] {
        let update = format!(
            "\n10 0 obj\n<< /DSS 11 0 R /VRI << /{vri_key} << /Cert [12 0 R] >> >> >>\nendobj\nstartxref\n10\n%%EOF\n"
        );
        assert_eq!(
            classify_post_signature_bytes(update.as_bytes()),
            PostUpdateKind::LtvOnly,
            "VRI SHA-1 key /{vri_key} must not trigger forbidden-token false positive"
        );
    }
}

#[test]
fn embedded_xml_with_multibyte_utf8_at_4096_boundary_and_xmp_rdf_list_prefix() {
    // 1. Construct XML where a 3-byte Japanese character straddles byte offset 4096.
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?><r>");
    while xml.len() < 4095 {
        xml.push('a');
    }
    xml.push('あ'); // bytes 4095..4098 straddle 4096
    xml.push_str("</r>");
    let base = build_clean_pdf();
    let spec = PdfAttachmentSpec::new("invoice.xml", "application/xml", xml.into_bytes());
    let with_xml = embed_pdf_attachments(&base, &[spec]).expect("embed XML");
    let info = inspect_pdf(&with_xml).expect("inspect XML attachment");
    assert_eq!(info.embedded_files.len(), 1);
    assert!(
        info.embedded_files[0].is_xml,
        "XML with multi-byte UTF-8 straddling byte 4096 must still classify as XML"
    );

    // 2. XMP with `<rdf:list>` must not be mistaken for `<rdf:li>`
    let xmp = br#"<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
  <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
           xmlns:dc="http://purl.org/dc/elements/1.1/">
    <rdf:Description rdf:about="">
      <dc:creator><rdf:Seq><rdf:list>WRONG</rdf:list><rdf:li>Right Author</rdf:li></rdf:Seq></dc:creator>
    </rdf:Description>
  </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>"#;
    let with_xmp = sorane_pdf::embed_pdf_xmp(&base, xmp).expect("embed XMP");
    let xmp_info = inspect_pdf(&with_xmp).expect("inspect XMP");
    assert_eq!(xmp_info.author.as_deref(), Some("Right Author"));
}
