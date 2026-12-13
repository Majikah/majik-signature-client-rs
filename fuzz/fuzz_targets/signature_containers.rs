#![no_main]

use libfuzzer_sys::fuzz_target;
use majik_signature::{MajikSignatureEnvelope, MajikSignatureMap};

fuzz_target!(|data: &[u8]| {
    // Fuzz only bounded protocol containers; do not unlock accounts or verify signatures here.
    if data.len() > 16 * 1024 * 1024 {
        return;
    }

    let _ = MajikSignatureEnvelope::from_mjksig(data);
    let _ = MajikSignatureMap::from_mjksmap(data);
});
