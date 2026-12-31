// SPDX-License-Identifier: MIT OR Apache-2.0

//! Smoke tests for the standalone `sorane-pdf` CLI binary.

#![cfg(feature = "cli")]

use std::{fs, process::Command};

use lopdf::{Dictionary, Document, Object, Stream, content::Content, content::Operation};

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
            Operation::new("Tf", vec![Object::Name(b"F1".to_vec()), 14.into()]),
            Operation::new("Td", vec![72.into(), 720.into()]),
            Operation::new("Tj", vec![Object::string_literal("CLI Smoke Test")]),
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
    doc.save_to(&mut out).expect("save sample PDF");
    out
}

#[test]
fn sorane_pdf_cli_inspect_audit_embed_render_disarm_verify() {
    let bin = env!("CARGO_BIN_EXE_sorane-pdf");
    let tmp = std::env::temp_dir().join(format!("sorane-pdf-cli-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create temp dir");

    let base_path = tmp.join("base.pdf");
    let xml_path = tmp.join("invoice.xml");
    let hybrid_path = tmp.join("hybrid.pdf");
    let disarmed_path = tmp.join("disarmed.pdf");
    let html_path = tmp.join("preview.html");

    fs::write(&base_path, build_sample_pdf()).expect("write base PDF");
    fs::write(
        &xml_path,
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Invoice><ID>CLI-1</ID></Invoice>",
    )
    .expect("write xml");

    // 1. embed
    let embed_out = Command::new(bin)
        .args([
            "embed",
            base_path.to_str().unwrap(),
            "--attach",
            xml_path.to_str().unwrap(),
            "--relationship",
            "alternative",
            "--out",
            hybrid_path.to_str().unwrap(),
        ])
        .output()
        .expect("run embed");
    assert!(
        embed_out.status.success(),
        "embed failed: {}",
        String::from_utf8_lossy(&embed_out.stderr)
    );

    // 2. inspect --json
    let inspect_out = Command::new(bin)
        .args(["inspect", hybrid_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run inspect");
    assert!(inspect_out.status.success());
    let inspect_json: serde_json::Value =
        serde_json::from_slice(&inspect_out.stdout).expect("parse inspect JSON");
    assert_eq!(inspect_json["page_count"], 1);
    assert_eq!(inspect_json["embedded_files"][0]["name"], "invoice.xml");

    // 3. audit --json
    let audit_out = Command::new(bin)
        .args(["audit", base_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run audit");
    assert!(audit_out.status.success());
    let audit_json: serde_json::Value =
        serde_json::from_slice(&audit_out.stdout).expect("parse audit JSON");
    assert_eq!(audit_json["safe"], true);

    // 4. render --format html
    let render_out = Command::new(bin)
        .args([
            "render",
            hybrid_path.to_str().unwrap(),
            "--format",
            "html",
            "--out",
            html_path.to_str().unwrap(),
        ])
        .output()
        .expect("run render");
    assert!(render_out.status.success());
    let html = fs::read_to_string(&html_path).expect("read html");
    assert!(html.contains("<svg"));
    assert!(html.contains("CLI Smoke Test"));

    // 5. disarm --strict
    let disarm_out = Command::new(bin)
        .args([
            "disarm",
            hybrid_path.to_str().unwrap(),
            "--strict",
            "--out",
            disarmed_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run disarm");
    assert!(disarm_out.status.success());
    let disarm_json: serde_json::Value =
        serde_json::from_slice(&disarm_out.stdout).expect("parse disarm JSON");
    assert_eq!(disarm_json["output_safe"], true);

    // 6. verify --json
    let verify_out = Command::new(bin)
        .args(["verify", base_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run verify");
    assert!(verify_out.status.success());
    let verify_json: serde_json::Value =
        serde_json::from_slice(&verify_out.stdout).expect("parse verify JSON");
    assert_eq!(verify_json, serde_json::json!([]));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn sorane_pdf_cli_inspect_and_render_with_password_and_labels() {
    use lopdf::{EncryptionState, EncryptionVersion, Permissions};

    let bin = env!("CARGO_BIN_EXE_sorane-pdf");
    let tmp = std::env::temp_dir().join(format!("sorane-pdf-cli-pw-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create temp dir");

    // Build an encrypted PDF with /PageLabels ("A-1") and user password "cli-secret".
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
            Operation::new("Tj", vec![Object::string_literal("CLI Secret Payload")]),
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
    let page_labels = Dictionary::from_iter([(
        "Nums",
        Object::Array(vec![
            Object::Integer(0),
            Object::Dictionary(Dictionary::from_iter([
                ("S", Object::Name(b"D".to_vec())),
                ("P", Object::string_literal("A-")),
            ])),
        ]),
    )]);
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
        ("PageLabels", Object::Dictionary(page_labels)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    doc.trailer.set(
        "ID",
        Object::Array(vec![
            Object::string_literal("0123456789abcdef"),
            Object::string_literal("0123456789abcdef"),
        ]),
    );
    let enc = EncryptionState::try_from(EncryptionVersion::V2 {
        document: &doc,
        owner_password: "owner-secret",
        user_password: "cli-secret",
        key_length: 128,
        permissions: Permissions::PRINTABLE,
    })
    .expect("create V2 encryption");
    doc.encrypt(&enc).expect("encrypt PDF");

    let enc_path = tmp.join("encrypted.pdf");
    let mut enc_bytes = Vec::new();
    doc.save_to(&mut enc_bytes).expect("save encrypted PDF");
    fs::write(&enc_path, &enc_bytes).expect("write encrypted PDF");

    // 1. inspect --password cli-secret --json
    let inspect_out = Command::new(bin)
        .args([
            "inspect",
            enc_path.to_str().unwrap(),
            "--password",
            "cli-secret",
            "--json",
        ])
        .output()
        .expect("run inspect --password");
    assert!(
        inspect_out.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let info: serde_json::Value = serde_json::from_slice(&inspect_out.stdout).expect("parse JSON");
    assert_eq!(info["encrypted"], true);
    assert_eq!(info["decrypted"], true);
    assert_eq!(info["page_labels"], serde_json::json!(["A-1"]));
    assert!(
        info["page_texts"][0]
            .as_str()
            .unwrap()
            .contains("CLI Secret Payload")
    );

    // 2. inspect human-readable output prints Encrypted + Page labels
    let summary_out = Command::new(bin)
        .args([
            "inspect",
            enc_path.to_str().unwrap(),
            "--password",
            "cli-secret",
        ])
        .output()
        .expect("run inspect summary");
    assert!(summary_out.status.success());
    let summary = String::from_utf8_lossy(&summary_out.stdout);
    assert!(summary.contains("Encrypted: true (decrypted: true)"));
    assert!(summary.contains("Page labels: A-1"));

    // 3. render --password cli-secret --format svg
    let render_out = Command::new(bin)
        .args([
            "render",
            enc_path.to_str().unwrap(),
            "--password",
            "cli-secret",
            "--format",
            "svg",
        ])
        .output()
        .expect("run render --password");
    assert!(
        render_out.status.success(),
        "render failed: {}",
        String::from_utf8_lossy(&render_out.stderr)
    );
    let svg = String::from_utf8_lossy(&render_out.stdout);
    assert!(svg.contains("<svg"));
    assert!(svg.contains("CLI Secret Payload"));

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn sorane_pdf_cli_enforces_bounded_file_read() {
    let bin = env!("CARGO_BIN_EXE_sorane-pdf");
    let out = Command::new(bin)
        .args(["inspect", "/dev/zero"])
        .output()
        .expect("run inspect /dev/zero");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("exceeds maximum CLI input limit"),
        "unexpected stderr: {stderr}"
    );
}
