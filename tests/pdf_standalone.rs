// SPDX-License-Identifier: MIT OR Apache-2.0

//! Standalone integration tests for `sorane-pdf` (independent of `sorane-xml`).

use lopdf::{Dictionary, Document, Object, Stream, content::Content, content::Operation};
use sorane_pdf::{
    PdfDisarmOptions, PdfError, PdfFindingCode, PdfInspection, PdfRenderedPage,
    PdfSecurityAuditReport, PdfXmlPayloadKind, PostUpdateKind, audit_pdf_security,
    classify_post_signature_bytes, disarm_pdf, inspect_pdf, is_pdf_bytes, render_pdf_page_svg,
    render_pdf_pages_html, render_pdf_pages_svg,
};

fn assert_send_sync<T: Send + Sync>() {}

fn build_sample_pdf(with_threats: bool) -> Vec<u8> {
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
            Operation::new("Tf", vec![Object::Name(b"F1".to_vec()), 14.into()]),
            Operation::new("Td", vec![72.into(), 720.into()]),
            Operation::new("Tj", vec![Object::string_literal("Sorane PDF Standalone")]),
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

    let mut catalog = Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]);

    if with_threats {
        let js_action = doc.add_object(Dictionary::from_iter([
            ("S", Object::Name(b"JavaScript".to_vec())),
            ("JS", Object::string_literal("app.alert('xss');")),
        ]));
        catalog.set("OpenAction", Object::Reference(js_action));

        let xfa_stream = doc.add_object(Stream::new(
            Dictionary::new(),
            b"<xdp:xdp><template><field/></template></xdp:xdp>".to_vec(),
        ));
        let acroform = doc.add_object(Dictionary::from_iter([
            ("Fields", Object::Array(vec![])),
            ("XFA", Object::Reference(xfa_stream)),
        ]));
        catalog.set("AcroForm", Object::Reference(acroform));

        let xml_stream = doc.add_object(Stream::new(
            Dictionary::from_iter([("Subtype", Object::Name(b"application#2Fxml".to_vec()))]),
            b"<?xml version=\"1.0\"?><Invoice><ID>INV-1</ID></Invoice>".to_vec(),
        ));
        let filespec = doc.add_object(Dictionary::from_iter([
            ("Type", Object::Name(b"Filespec".to_vec())),
            ("F", Object::string_literal("invoice.xml")),
            ("UF", Object::string_literal("invoice.xml")),
            (
                "EF",
                Object::Dictionary(Dictionary::from_iter([(
                    "F",
                    Object::Reference(xml_stream),
                )])),
            ),
        ]));
        let names = doc.add_object(Dictionary::from_iter([(
            "EmbeddedFiles",
            Object::Dictionary(Dictionary::from_iter([(
                "Names",
                Object::Array(vec![
                    Object::string_literal("invoice.xml"),
                    Object::Reference(filespec),
                ]),
            )])),
        )]));
        catalog.set("Names", Object::Reference(names));
    }

    let catalog_id = doc.add_object(catalog);
    let info_id = doc.add_object(Dictionary::from_iter([
        ("Title", Object::string_literal("Standalone PDF Test")),
        ("Author", Object::string_literal("Sorane")),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    doc.trailer.set("Info", Object::Reference(info_id));

    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save PDF");
    out
}

#[test]
fn core_pdf_types_are_send_and_sync() {
    assert_send_sync::<PdfError>();
    assert_send_sync::<PdfInspection>();
    assert_send_sync::<PdfRenderedPage>();
    assert_send_sync::<PdfSecurityAuditReport>();
}

#[test]
fn inspect_render_and_html_roundtrip_on_clean_pdf() {
    let bytes = build_sample_pdf(false);
    assert!(is_pdf_bytes(&bytes));
    assert!(!is_pdf_bytes(b"<?xml version=\"1.0\"?><Doc/>"));

    let info = inspect_pdf(&bytes).expect("inspect PDF");
    assert_eq!(info.page_count, 1);
    assert_eq!(info.title.as_deref(), Some("Standalone PDF Test"));
    assert!(info.page_texts[0].contains("Sorane PDF Standalone"));

    let page = render_pdf_page_svg(&bytes, 1).expect("render page 1");
    assert_eq!(page.page_number, 1);
    assert!(page.svg.contains("<svg"));
    assert!(page.svg.contains("Sorane PDF Standalone"));
    assert!(!page.svg.contains("<script"));

    let pages = render_pdf_pages_svg(&bytes, 4).expect("render pages");
    assert_eq!(pages.len(), 1);
    let html = render_pdf_pages_html(&info, &pages);
    assert!(html.contains("Standalone PDF Test"));
    assert!(!html.contains("<script"));

    let audit = audit_pdf_security(&bytes);
    assert!(audit.safe);
    assert!(audit.findings.is_empty());
    assert!(audit.xml_payloads.is_empty());
}

#[test]
fn audit_extracts_xml_payloads_and_disarm_neutralizes_threats() {
    let bytes = build_sample_pdf(true);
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
            .any(|f| f.code == PdfFindingCode::PdfActiveAction)
    );
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code == PdfFindingCode::PdfXfaForm)
    );
    assert!(
        audit
            .xml_payloads
            .iter()
            .any(|p| p.kind == PdfXmlPayloadKind::Xfa)
    );
    assert!(
        audit
            .xml_payloads
            .iter()
            .any(|p| p.kind == PdfXmlPayloadKind::EmbeddedFile)
    );

    let disarmed_std = disarm_pdf(&bytes, &PdfDisarmOptions::standard()).expect("standard CDR");
    assert!(disarmed_std.report.output_safe);
    assert!(disarmed_std.report.stripped_count >= 3);

    let disarmed_strict = disarm_pdf(&bytes, &PdfDisarmOptions::strict()).expect("strict CDR");
    assert!(disarmed_strict.report.output_safe);
    let strict_info = inspect_pdf(&disarmed_strict.bytes).expect("inspect strict disarmed PDF");
    assert!(strict_info.embedded_files.is_empty());
}

#[test]
fn post_signature_update_classifier_distinguishes_ltv_from_shadow_attack() {
    assert_eq!(
        classify_post_signature_bytes(b"  \r\n"),
        PostUpdateKind::Empty
    );
    assert_eq!(
        classify_post_signature_bytes(
            b"\n10 0 obj\n<< /Type /Catalog /DSS 11 0 R >>\nendobj\nstartxref\n100\n%%EOF\n"
        ),
        PostUpdateKind::LtvOnly
    );
    assert_eq!(
        classify_post_signature_bytes(
            b"\n10 0 obj\n<< /Type /Page /Contents 12 0 R >>\nendobj\nstream\nBT ET\nendstream\n"
        ),
        PostUpdateKind::ContentModified
    );
}

#[test]
fn pdf_a3_associated_files_and_xmp_embed_roundtrip() {
    use sorane_pdf::{
        PdfAfRelationship, PdfAttachmentSpec, embed_pdf_a3_hybrid, embed_pdf_attachments,
    };

    let base_pdf = build_sample_pdf(false);
    let mut invoice = PdfAttachmentSpec::xml(
        "jp-pint-invoice.xml",
        br#"<?xml version="1.0" encoding="UTF-8"?><Invoice><ID>INV-2026-001</ID></Invoice>"#
            .to_vec(),
    );
    invoice.relationship = PdfAfRelationship::Alternative;
    invoice.description = Some("JP PINT structured invoice".into());
    invoice.creation_date_unix = Some(1_780_315_200);

    let xmp = br#"<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/"><pdfaid:part>3</pdfaid:part><pdfaid:conformance>B</pdfaid:conformance></rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>"#;

    let hybrid_pdf =
        embed_pdf_a3_hybrid(&base_pdf, &[invoice], Some(xmp)).expect("embed PDF/A-3 hybrid");
    let info = inspect_pdf(&hybrid_pdf).expect("inspect hybrid PDF");
    assert_eq!(info.embedded_files.len(), 1);
    assert_eq!(info.embedded_files[0].name, "jp-pint-invoice.xml");
    assert_eq!(
        info.embedded_files[0].mime_type.as_deref(),
        Some("application/xml")
    );
    assert!(info.embedded_files[0].is_xml);
    assert!(
        std::str::from_utf8(&info.embedded_files[0].bytes)
            .unwrap()
            .contains("INV-2026-001")
    );
    assert!(
        info.xmp_metadata_xml
            .as_deref()
            .is_some_and(|s| s.contains("<pdfaid:part>3</pdfaid:part>"))
    );

    let extra = PdfAttachmentSpec::new(
        "manifest.json",
        "application/json",
        br#"{"ok":true}"#.to_vec(),
    );
    let merged_pdf =
        embed_pdf_attachments(&hybrid_pdf, &[extra]).expect("append second attachment");
    let merged_info = inspect_pdf(&merged_pdf).expect("inspect merged PDF");
    assert_eq!(merged_info.embedded_files.len(), 2);
    assert!(
        merged_info
            .embedded_files
            .iter()
            .any(|f| f.name == "jp-pint-invoice.xml")
    );
    assert!(
        merged_info
            .embedded_files
            .iter()
            .any(|f| f.name == "manifest.json" && !f.is_xml)
    );
}

#[test]
fn audit_and_disarm_handle_clean_and_hostile_xmp_metadata() {
    use sorane_pdf::embed_pdf_xmp;

    let base_pdf = build_sample_pdf(false);
    let clean_xmp = br#"<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/"><pdfaid:part>3</pdfaid:part><pdfaid:conformance>B</pdfaid:conformance></rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>"#;
    let clean_pdf = embed_pdf_xmp(&base_pdf, clean_xmp).expect("embed clean XMP");

    let clean_audit = audit_pdf_security(&clean_pdf);
    assert!(clean_audit.safe);
    assert!(
        !clean_audit
            .findings
            .iter()
            .any(|f| f.code == PdfFindingCode::PdfUnsafeXmpMetadata)
    );
    let clean_xmp_payloads: Vec<_> = clean_audit
        .xml_payloads
        .iter()
        .filter(|p| p.kind == PdfXmlPayloadKind::XmpMetadata)
        .collect();
    assert_eq!(clean_xmp_payloads.len(), 1);
    assert!(
        std::str::from_utf8(&clean_xmp_payloads[0].bytes)
            .unwrap()
            .contains("<pdfaid:part>3</pdfaid:part>")
    );

    let disarmed_clean =
        disarm_pdf(&clean_pdf, &PdfDisarmOptions::standard()).expect("disarm clean XMP PDF");
    assert!(disarmed_clean.report.output_safe);
    let clean_after = inspect_pdf(&disarmed_clean.bytes).expect("inspect disarmed clean XMP PDF");
    assert!(
        clean_after
            .xmp_metadata_xml
            .as_deref()
            .is_some_and(|s| s.contains("<pdfaid:part>3</pdfaid:part>")),
        "benign PDF/A XMP metadata should be preserved by CDR"
    );

    let hostile_xmp_cases: &[(&str, &[u8])] = &[
        (
            "xxe_doctype",
            br#"<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><!DOCTYPE x [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]><x:xmpmeta xmlns:x="adobe:ns:meta/">&xxe;</x:xmpmeta><?xpacket end="w"?>"#,
        ),
        (
            "charref_xinclude",
            br#"<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/" xmlns:inc="&#x68;ttp://www.w3.org/2001/XInclude"><inc:include href="file:///etc/passwd"/></x:xmpmeta><?xpacket end="w"?>"#,
        ),
        (
            "utf7_xmp",
            b"+/v8 +ADw-!DOCTYPE x+AD4-+ADw-x:xmpmeta/+AD4-",
        ),
    ];

    for &(label, payload) in hostile_xmp_cases {
        let hostile_pdf = embed_pdf_xmp(&base_pdf, payload).expect("embed hostile XMP");
        let audit = audit_pdf_security(&hostile_pdf);
        assert!(!audit.safe, "hostile XMP case '{label}' must fail audit");
        assert!(
            audit
                .findings
                .iter()
                .any(|f| f.code == PdfFindingCode::PdfUnsafeXmpMetadata),
            "hostile XMP case '{label}' must emit PdfUnsafeXmpMetadata"
        );
        assert!(
            audit
                .xml_payloads
                .iter()
                .any(|p| p.kind == PdfXmlPayloadKind::XmpMetadata),
            "hostile XMP case '{label}' must extract XmpMetadata payload for downstream XML audit"
        );

        let disarmed = disarm_pdf(&hostile_pdf, &PdfDisarmOptions::standard())
            .expect("disarm hostile XMP PDF");
        assert!(
            disarmed.report.output_safe,
            "hostile XMP case '{label}' must be safe after CDR"
        );
        assert!(
            disarmed
                .report
                .actions
                .iter()
                .any(|a| a.rule_id == "CDR-PDF-XMP"),
            "hostile XMP case '{label}' must record CDR-PDF-XMP action"
        );
        assert!(
            !disarmed
                .report
                .output_audit
                .xml_payloads
                .iter()
                .any(|p| p.kind == PdfXmlPayloadKind::XmpMetadata),
            "hostile XMP case '{label}' must not remain in output PDF"
        );
    }
}
