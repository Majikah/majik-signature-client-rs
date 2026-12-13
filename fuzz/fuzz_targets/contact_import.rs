#![no_main]

use base64::{engine::general_purpose::STANDARD, Engine as _};
use libfuzzer_sys::fuzz_target;
use majik_signature_client::contacts::codec::{contact_from_card_json, import_compressed};

fuzz_target!(|data: &[u8]| {
    // libFuzzer's max_len is also set in CI; keep this guard for local runs.
    if data.len() > 1024 * 1024 {
        return;
    }

    if let Ok(json) = std::str::from_utf8(data) {
        let _ = contact_from_card_json(json);
    }

    // Exercise compressed share-string parsing with bounded Base64 input.
    let encoded = STANDARD.encode(data);
    let _ = import_compressed(&encoded);
});
