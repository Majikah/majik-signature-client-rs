//! Contact card import/export: JSON, and gzip+base64 "share string". Interoperable with the TS
//! `exportContactCompressed` / `importContactCompressed` (fflate gzip + standard base64 of the
//! card JSON). Decompression is size-capped because the input is untrusted.

use std::io::{Read, Write};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use majik_contact::{
    normalize_majik_contact_card_slice, ContactPublicKeyEntry, MajikContact, MajikContactCardV2,
    MajikContactDataV2, MajikContactMeta,
};

use super::error::{ContactManagerError, Result};

/// A card is a few KB (ML-KEM + ML-DSA public keys). Anything near this cap is not a card.
pub const MAX_DECOMPRESSED_BYTES: u64 = 1024 * 1024;
/// Maximum compressed contact-card bytes accepted before Base64 decoding.
pub const MAX_COMPRESSED_BYTES: usize = 2 * 1024 * 1024;
const MAX_COMPRESSED_BASE64_CHARS: usize = MAX_COMPRESSED_BYTES.div_ceil(3) * 4;

fn merr(msg: impl Into<String>) -> ContactManagerError {
    ContactManagerError::Manager(msg.into())
}

pub fn card_to_json(contact: &MajikContact, pretty: bool) -> Result<String> {
    // Majik Contact 1.0 emits the canonical versioned card and revalidates
    // metadata at the serialization boundary.
    let card = contact.to_contact_card()?;
    Ok(if pretty {
        serde_json::to_string_pretty(&card)?
    } else {
        serde_json::to_string(&card)?
    })
}

/// Reconstruct a contact from a normalized V2 card. V1 cards are normalized
/// before reaching this function, so imported identities use the same
/// algorithm-indexed key representation as newly created contacts.
pub fn contact_from_card(card: MajikContactCardV2) -> Result<MajikContact> {
    let keys = card
        .keys
        .into_iter()
        .map(|entry| {
            let public_key = STANDARD
                .decode(entry.public_key.as_bytes())
                .map_err(|error| merr(format!("Invalid public key for {}: {error}", entry.id)))?;
            Ok(ContactPublicKeyEntry {
                id: entry.id,
                public_key,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(MajikContact::new_v2(MajikContactDataV2 {
        id: card.id,
        fingerprint: card.fingerprint,
        keys,
        meta: Some(MajikContactMeta {
            label: Some(card.label),
            ..Default::default()
        }),
        majikah_registered: None,
    })?)
}

pub fn contact_from_card_json(json: &str) -> Result<MajikContact> {
    let card = normalize_majik_contact_card_slice(json.as_bytes())?;
    contact_from_card(card)
}

pub fn export_compressed(contact: &MajikContact) -> Result<String> {
    let json = card_to_json(contact, false)?;
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(json.as_bytes())
        .map_err(|e| merr(format!("gzip failed: {e}")))?;
    let bytes = enc
        .finish()
        .map_err(|e| merr(format!("gzip failed: {e}")))?;
    Ok(STANDARD.encode(bytes))
}

pub fn import_compressed(base64_str: &str) -> Result<MajikContact> {
    let encoded = base64_str.trim();
    if encoded.len() > MAX_COMPRESSED_BASE64_CHARS {
        return Err(merr("Compressed contact exceeds the compressed size limit"));
    }
    let compressed = STANDARD
        .decode(encoded)
        .map_err(|e| merr(format!("Invalid base64: {e}")))?;
    if compressed.len() > MAX_COMPRESSED_BYTES {
        return Err(merr("Compressed contact exceeds the compressed size limit"));
    }
    let mut out = Vec::new();
    GzDecoder::new(&compressed[..])
        .take(MAX_DECOMPRESSED_BYTES + 1)
        .read_to_end(&mut out)
        .map_err(|e| merr(format!("Invalid compressed contact: {e}")))?;
    if out.len() as u64 > MAX_DECOMPRESSED_BYTES {
        return Err(merr("Compressed contact exceeds the size limit"));
    }
    let json = String::from_utf8(out).map_err(|_| merr("Contact is not valid UTF-8"))?;
    contact_from_card_json(&json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversized_compressed_contact_before_base64_decode() {
        let input = "A".repeat(MAX_COMPRESSED_BASE64_CHARS + 1);
        let error = import_compressed(&input).unwrap_err();
        assert!(error.to_string().contains("compressed size limit"));
    }
}
