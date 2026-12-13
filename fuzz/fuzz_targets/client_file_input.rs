#![no_main]

use libfuzzer_sys::fuzz_target;
use majik_signature_client::ipc::input::{FileInput, LoadLimits};

fuzz_target!(|data: &[u8]| {
    // Bound the JSON parser input itself. Never open a fuzz-controlled filesystem path.
    if data.len() > 2 * 1024 * 1024 {
        return;
    }

    if let Ok(input) = serde_json::from_slice::<FileInput>(data) {
        if matches!(&input, FileInput::Bytes { .. }) {
            let _ = input.load_with(LoadLimits {
                max_bytes: 1024 * 1024,
                allow_empty: true,
            });
        }
    }
});
