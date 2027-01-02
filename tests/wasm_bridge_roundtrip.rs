// SPDX-License-Identifier: MIT OR Apache-2.0

//! Host-side tests exercising every JSON & WebCrypto bridge entry point in
//! `sorane_pdf::wasm_bridge` (which directly backs `@sorane/pdf` on `wasm32`).

use lopdf::{Dictionary, Document, Object, Stream, content::Content, content::Operation};
use sorane_pdf::wasm_bridge;

fn build_sample_pdf() -> Vec<u8> {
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
            Operation::new("Td", vec![50.into(), 700.into()]),
            Operation::new("Tj", vec![Object::string_literal("Sorane PDF Wasm Bridge")]),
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
    doc.save_to(&mut out).expect("save PDF");
    out
}

#[test]
fn wasm_bridge_core_inspect_render_audit_disarm_and_embed() {
    let pdf = build_sample_pdf();

    let info_json = wasm_bridge::inspect_pdf_json(&pdf).expect("inspect JSON");
    let info: serde_json::Value = serde_json::from_str(&info_json).expect("parse inspect JSON");
    assert_eq!(info["page_count"], 1);

    let svg = wasm_bridge::render_pdf_page_svg_str(&pdf, 1).expect("render page 1 SVG");
    assert!(svg.starts_with("<svg"));
    assert!(svg.contains("Sorane PDF Wasm Bridge"));
    assert!(!svg.contains("style="));

    let pages_json = wasm_bridge::render_pdf_pages_svg_json(&pdf, Some(4)).expect("render pages");
    let pages: serde_json::Value = serde_json::from_str(&pages_json).expect("parse pages");
    assert_eq!(pages.as_array().unwrap().len(), 1);

    let html = wasm_bridge::render_pdf_pages_html_str(&pdf, Some(4)).expect("render HTML");
    assert!(html.contains("<svg"));

    let audit_json = wasm_bridge::audit_pdf_security_json(&pdf, None).expect("audit JSON");
    let audit: serde_json::Value = serde_json::from_str(&audit_json).expect("parse audit");
    assert_eq!(audit["safe"], true);

    let disarm_json =
        wasm_bridge::disarm_pdf_json(&pdf, Some(r#"{"strict":true}"#)).expect("disarm JSON");
    let disarmed: serde_json::Value = serde_json::from_str(&disarm_json).expect("parse disarm");
    assert_eq!(disarmed["report"]["output_safe"], true);
    assert!(!disarmed["disarmed_pdf_base64"].as_str().unwrap().is_empty());

    let disarmed_raw =
        wasm_bridge::disarm_pdf_bytes(&pdf, Some(r#"{"strict":false}"#)).expect("disarm bytes");
    assert!(disarmed_raw.starts_with(b"%PDF-"));

    let xmp = br#"<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"/></x:xmpmeta><?xpacket end="w"?>"#;
    let hybrid = wasm_bridge::embed_pdf_a3_hybrid_bytes(
        &pdf,
        b"<Invoice><ID>INV-001</ID></Invoice>",
        Some(xmp),
        r#"{"filename":"factur-x.xml","mime_type":"application/xml","relationship":"alternative","description":"Hybrid invoice"}"#,
    )
    .expect("embed PDF/A-3 hybrid");
    let hybrid_info: serde_json::Value =
        serde_json::from_str(&wasm_bridge::inspect_pdf_json(&hybrid).unwrap()).unwrap();
    let embedded = hybrid_info["embedded_files"].as_array().unwrap();
    assert_eq!(embedded.len(), 1);
    assert_eq!(embedded[0]["name"], "factur-x.xml");
    assert!(
        hybrid_info["xmp_metadata_xml"]
            .as_str()
            .unwrap()
            .contains("x:xmpmeta")
    );

    let presets_json = wasm_bridge::trust_presets_json().expect("trust presets JSON");
    let presets: serde_json::Value = serde_json::from_str(&presets_json).unwrap();
    assert!(presets.is_array());
    #[cfg(feature = "jp-trust-anchors")]
    assert!(!presets.as_array().unwrap().is_empty());
}

#[test]
fn wasm_bridge_password_inspect_and_render_helpers() {
    use lopdf::{EncryptionState, EncryptionVersion, Permissions};

    let mut doc = Document::load_mem(&build_sample_pdf()).expect("load sample PDF");
    doc.trailer.set(
        "ID",
        Object::Array(vec![
            Object::string_literal("fedcba9876543210"),
            Object::string_literal("fedcba9876543210"),
        ]),
    );
    let enc = EncryptionState::try_from(EncryptionVersion::V2 {
        document: &doc,
        owner_password: "owner-pw",
        user_password: "wasm-user-pw",
        key_length: 128,
        permissions: Permissions::PRINTABLE,
    })
    .expect("create V2 encryption");
    doc.encrypt(&enc).expect("encrypt PDF");
    let mut encrypted = Vec::new();
    doc.save_to(&mut encrypted).expect("save encrypted PDF");

    // Wrong / omitted password fails on user-password-protected PDF
    assert!(wasm_bridge::inspect_pdf_with_password_json(&encrypted, Some("wrong")).is_err());

    // Correct password unlocks inspect + SVG + pages + HTML
    let info_json = wasm_bridge::inspect_pdf_with_password_json(&encrypted, Some("wasm-user-pw"))
        .expect("inspect encrypted PDF with password");
    let info: serde_json::Value = serde_json::from_str(&info_json).expect("parse inspect JSON");
    assert_eq!(info["encrypted"], true);
    assert_eq!(info["decrypted"], true);
    assert!(
        info["page_texts"][0]
            .as_str()
            .unwrap()
            .contains("Sorane PDF Wasm Bridge")
    );

    let svg =
        wasm_bridge::render_pdf_page_svg_with_password_str(&encrypted, 1, Some("wasm-user-pw"))
            .expect("render page 1 SVG with password");
    assert!(svg.contains("Sorane PDF Wasm Bridge"));
    assert!(!svg.contains("style="));

    let pages_json = wasm_bridge::render_pdf_pages_svg_with_password_json(
        &encrypted,
        Some(4),
        Some("wasm-user-pw"),
    )
    .expect("render pages JSON with password");
    let pages: serde_json::Value = serde_json::from_str(&pages_json).expect("parse pages JSON");
    assert_eq!(pages.as_array().unwrap().len(), 1);

    let html = wasm_bridge::render_pdf_pages_html_with_password_str(
        &encrypted,
        Some(4),
        Some("wasm-user-pw"),
    )
    .expect("render HTML with password");
    assert!(html.contains("Sorane PDF Wasm Bridge"));
}

#[test]
fn ecdsa_p1363_to_der_handles_high_bit_and_leading_zeros() {
    // r has high bit set (needs 0x00 prefix), s has leading zeros (must strip)
    let mut raw = [0u8; 64];
    raw[0] = 0x80;
    raw[31] = 0x01;
    raw[63] = 0x7F;
    let der = wasm_bridge::ecdsa_p1363_to_der(&raw).expect("convert P1363 to DER");
    // Expected: 30 <len> 02 21 00 80 ... 01 02 01 7F
    assert_eq!(der[0], 0x30);
    assert_eq!(der[2], 0x02);
    assert_eq!(der[3], 33); // 32 + 1 sign pad byte
    assert_eq!(der[4], 0x00);
    assert_eq!(der[5], 0x80);
    let s_pos = 2 + 2 + 33;
    assert_eq!(der[s_pos], 0x02);
    assert_eq!(der[s_pos + 1], 1);
    assert_eq!(der[s_pos + 2], 0x7F);

    // Invalid lengths rejected
    assert!(wasm_bridge::ecdsa_p1363_to_der(&[]).is_err());
    assert!(wasm_bridge::ecdsa_p1363_to_der(&[1, 2, 3]).is_err());
}

#[cfg(feature = "pades")]
mod common;

#[cfg(feature = "pades")]
mod pades_webcrypto_bridge_tests {
    use super::*;
    use common::issue_p256_cert;
    use p256::ecdsa::{Signature, SigningKey, signature::Signer};

    #[test]
    fn webcrypto_p1363_two_phase_pades_sign_verify_dss_and_docts_roundtrip() {
        let pdf = build_sample_pdf();
        let ca_key = SigningKey::from_bytes(&[0x11u8; 32].into()).expect("valid CA P-256 key");
        let leaf_key = SigningKey::from_bytes(&[0x42u8; 32].into()).expect("valid leaf P-256 key");
        let ca_cert_der = issue_p256_cert(
            1,
            "Sorane WebCrypto Test Root CA",
            "Sorane WebCrypto Test Root CA",
            &ca_key,
            &ca_key,
            true,
            None,
        );
        let cert_der = issue_p256_cert(
            2,
            "Sorane WebCrypto Test Root CA",
            "Sorane WebCrypto Test Signer",
            &leaf_key,
            &ca_key,
            false,
            None,
        );

        let opts_json = r#"{
            "digest_algorithm": "sha256",
            "signature_algorithm": "ecdsa-sha256",
            "field_name": "WebCryptoSig1",
            "signer_name": "WebCrypto Alice",
            "reason": "Browser PAdES Test",
            "location": "Tokyo, JP",
            "signing_time_unix_seconds": 1767225600,
            "doc_mdp_permission": 2,
            "visible_signature": {
                "page_number": 1,
                "rect": [36, 36, 260, 112],
                "title": "Signed via WebCrypto"
            }
        }"#;

        let prepared =
            wasm_bridge::prepare_pades_signature_from_json(&pdf, &cert_der, &[], Some(opts_json))
                .expect("prepare PAdES signature");

        // Simulate browser WebCrypto crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" })
        // which outputs raw 64-byte IEEE P1363 (r || s).
        let raw_p1363: Signature = leaf_key.sign(prepared.signed_attrs_der());
        let p1363_bytes = raw_p1363.to_bytes();
        assert_eq!(p1363_bytes.len(), 64);

        let der_sig = wasm_bridge::ecdsa_p1363_to_der(&p1363_bytes).expect("P1363 -> DER");
        let signed_pdf = prepared
            .finalize(&der_sig, None)
            .expect("finalize PAdES PDF");

        // 1. Verify signature integrity via JSON bridge
        let verify_json =
            wasm_bridge::verify_pdf_signatures_json(&signed_pdf).expect("verify JSON");
        let results: serde_json::Value = serde_json::from_str(&verify_json).unwrap();
        let list = results.as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["check"]["status"], "match");
        assert_eq!(list[0]["signer_name"], "WebCrypto Alice");
        assert_eq!(list[0]["doc_mdp_permission"], 2);

        // 2. Verify with explicit offline trust anchor (at 2026-01-01T00:00:00Z = 1767225600)
        let trust_json = wasm_bridge::verify_pdf_signatures_with_trust_json(
            &signed_pdf,
            vec![ca_cert_der],
            vec![],
            vec![],
            vec![],
            1_767_225_600,
            false,
        )
        .expect("verify with trust JSON");
        let trust_results: serde_json::Value = serde_json::from_str(&trust_json).unwrap();
        assert_eq!(trust_results[0]["signer_trust"], "path_validated");

        // 3. Render page 1 and confirm the visible WebCrypto signature stamp appears in SVG
        let svg = wasm_bridge::render_pdf_page_svg_str(&signed_pdf, 1).expect("render signed SVG");
        assert!(svg.contains("Signed via WebCrypto"));
        assert!(svg.contains("WebCrypto Alice"));
        assert!(!svg.contains("style="));

        // 4. Append /DSS (PAdES-B-LT) and prepare DocTimeStamp (PAdES-B-LTA)
        let lt_pdf = wasm_bridge::append_pdf_dss_from_parts(
            &signed_pdf,
            vec![cert_der.clone()],
            vec![],
            vec![],
            None,
        )
        .expect("append DSS");
        let lt_verify: serde_json::Value =
            serde_json::from_str(&wasm_bridge::verify_pdf_signatures_json(&lt_pdf).unwrap())
                .unwrap();
        assert_eq!(lt_verify[0]["check"]["status"], "match");
        assert_eq!(lt_verify[0]["post_signature_update"], "ltv_only");
        assert_eq!(lt_verify[0]["pades_ltv"]["dss_certs_count"], 1);

        let prepared_ts = wasm_bridge::prepare_pdf_doc_timestamp_from_json(
            &lt_pdf,
            Some(r#"{"field_name":"WebCryptoDocTS"}"#),
        )
        .expect("prepare DocTimeStamp");
        let req_der = prepared_ts
            .timestamp_req_der(sorane_trust::DigestAlgorithm::Sha256)
            .expect("build TimeStampReq DER");
        assert_eq!(req_der[0], 0x30); // DER SEQUENCE
    }
}
