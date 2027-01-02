// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared synthetic X.509 / DER / P-256 test helpers for integration tests.

#![allow(dead_code)]

#[cfg(feature = "pades")]
use p256::ecdsa::{DerSignature, SigningKey, signature::Signer};
#[cfg(feature = "pades")]
use sorane_trust::{CmsSigner, DigestAlgorithm, SignatureAlgorithm, TrustError};

#[cfg(feature = "pades")]
pub struct EcdsaP256Signer {
    pub key: SigningKey,
    pub cert_der: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
}

#[cfg(feature = "pades")]
impl CmsSigner for EcdsaP256Signer {
    fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    fn certificate_chain_der(&self) -> &[Vec<u8>] {
        &self.chain
    }

    fn digest_algorithm(&self) -> DigestAlgorithm {
        DigestAlgorithm::Sha256
    }

    fn signature_algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::EcdsaSha256
    }

    fn sign_signed_attrs(&self, signed_attrs_der: &[u8]) -> Result<Vec<u8>, TrustError> {
        let sig: DerSignature = self.key.sign(signed_attrs_der);
        Ok(sig.as_bytes().to_vec())
    }
}

pub fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

pub fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

pub fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
    sorted.sort_unstable();
    let mut body = Vec::new();
    for item in sorted {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

pub fn der_oid(content: &[u8]) -> Vec<u8> {
    der_tlv(0x06, content)
}

pub fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

pub fn der_name(cn: &str) -> Vec<u8> {
    let rdn = der_set(&[der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_tlv(0x0C, cn.as_bytes()),
    ])]);
    der_seq(&[rdn])
}

#[cfg(feature = "pades")]
pub fn issue_p256_cert(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_key: &SigningKey,
    issuer_key: &SigningKey,
    is_ca: bool,
    eku: Option<(&[u8], bool)>,
) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
    let ec_alg = der_seq(&[
        der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
        der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
    ]);
    let pub_point = subject_key.verifying_key().to_sec1_point(false);
    let spki = der_seq(&[ec_alg, der_bit_string(pub_point.as_bytes())]);

    let bc_val = if is_ca {
        der_seq(&[der_tlv(0x01, &[0xFF])])
    } else {
        der_seq(&[])
    };
    let ext_bc = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x13]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &bc_val),
    ]);
    let ku_bits = if is_ca {
        vec![0x01, 0x06]
    } else {
        vec![0x06, 0xC0]
    };
    let ext_ku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x0F]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &der_tlv(0x03, &ku_bits)),
    ]);

    let mut exts = vec![ext_bc, ext_ku];
    if let Some((eku_oid, critical)) = eku {
        let mut items = vec![der_oid(&[0x55, 0x1D, 0x25])];
        if critical {
            items.push(der_tlv(0x01, &[0xFF]));
        }
        items.push(der_tlv(0x04, &der_seq(&[der_oid(eku_oid)])));
        exts.push(der_seq(&items));
    }

    let tbs = der_seq(&[
        der_tlv(0xA0, &der_tlv(0x02, &[2])),
        der_tlv(0x02, &[serial]),
        sig_alg.clone(),
        der_name(issuer_cn),
        der_seq(&[
            der_tlv(0x17, b"250101000000Z"),
            der_tlv(0x17, b"350101000000Z"),
        ]),
        der_name(subject_cn),
        spki,
        der_tlv(0xA3, &der_seq(&exts)),
    ]);
    let sig: DerSignature = issuer_key.sign(&tbs);
    der_seq(&[tbs, sig_alg, der_bit_string(sig.as_bytes())])
}
