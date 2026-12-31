// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(inspection) = sorane_pdf::inspect_pdf(data) {
        for file in &inspection.embedded_files {
            let _ = file.safe_filename();
        }
    }
});
