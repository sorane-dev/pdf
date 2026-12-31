// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = sorane_pdf::audit_pdf_security(data);
    let _ = sorane_pdf::disarm_pdf(data, &sorane_pdf::PdfDisarmOptions::standard());
    let _ = sorane_pdf::disarm_pdf(data, &sorane_pdf::PdfDisarmOptions::strict());
});
