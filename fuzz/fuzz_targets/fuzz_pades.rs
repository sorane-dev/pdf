// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;
use sorane_trust::SignatureValidation;

fuzz_target!(|data: &[u8]| {
    let _ = sorane_pdf::verify_pdf_signatures(data, SignatureValidation::default());
});
