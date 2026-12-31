// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic adversarial fuzz-regression tests for `sorane-pdf`.

use sorane_pdf::{
    audit::audit_pdf_security,
    disarm::{PdfDisarmOptions, disarm_pdf},
    inspect::{inspect_pdf, render_pdf_page_svg},
};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next_u64() & 0xff) as u8).collect()
    }
}

fn exercise_pdf(buf: &[u8]) {
    let _ = inspect_pdf(buf);
    let _ = audit_pdf_security(buf);
    let _ = disarm_pdf(buf, &PdfDisarmOptions::standard());
    let _ = disarm_pdf(buf, &PdfDisarmOptions::strict());
    let _ = render_pdf_page_svg(buf, 1);
}

#[test]
fn pdf_parsers_survive_crafted_malformed_inputs_without_panic() {
    let samples: &[&[u8]] = &[
        b"",
        b"%PDF-1.7\n",
        b"%PDF-2.0\n1 0 obj\n<< /Type /Catalog /Pages 1 0 R >>\nendobj\n%%EOF",
        b"%PDF-1.7\n1 0 obj\n<< /Length 999999999 /Filter /FlateDecode >>\nstream\n\x78\x9c\nendstream\nendobj\n%%EOF",
        b"%PDF-1.7\nxref\n0 999999999\n0000000000 65535 f \ntrailer\n<< /Root 1 0 R >>\nstartxref\n9\n%%EOF",
        b"%PDF-1.7\n1 0 obj\n<< /JS (app.alert(1)) /OpenAction << /S /JavaScript >> >>\nendobj\n%%EOF",
        b"%PDF-1.4\n1 0 obj\n[[[[[[[[[[[[[[[[[[[[",
    ];
    for sample in samples {
        exercise_pdf(sample);
    }
}

#[test]
fn pdf_parsers_survive_deterministic_random_fuzz_corpus() {
    let mut rng = XorShift64(0x5044_465F_4655_5A5A);
    let header = b"%PDF-1.7\n";
    for i in 0..250 {
        let len = (i * 19) % 1024;
        let mut buf = if i % 2 == 0 {
            let mut v = header.to_vec();
            v.extend(rng.bytes(len));
            v
        } else {
            rng.bytes(len)
        };
        if i % 5 == 0 {
            buf.extend_from_slice(b"\n%%EOF");
        }
        exercise_pdf(&buf);
    }
}
