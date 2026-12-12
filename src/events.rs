//! Signature-client events: every key-client event, plus the signature client's own.
//! Wire format is the same for both: `{ "type": "<kebab-name>", "payload": ... }`, so the TS side
//! sees one stream.

use crate::contacts::majik_contact::{
    SerializedMajikContactGroup, SerializedMajikContactV2 as SerializedMajikContact,
};
use majik_key_client::ClientEvent;
use serde::Serialize;

use crate::logs::{HistoryLog, UserActivityLog};
use crate::signing::{SignEventPayload, VerifyResult};
use crate::stamps::StampMeta;
use serde_json::Value;

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum VerifyEventPayload {
    /// Legacy V1 verify result retains its existing wire representation.
    V1(VerifyResult),
    /// Versioned V2 verification summary.
    V2(Value),
}

impl From<VerifyResult> for VerifyEventPayload {
    fn from(value: VerifyResult) -> Self {
        Self::V1(value)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", content = "payload", rename_all = "kebab-case")]
pub enum SigOnlyEvent {
    Sign(Box<SignEventPayload>),
    Verify(VerifyEventPayload),
    NewStamp(StampMeta),
    RemovedStamp(String),
    NewContact(SerializedMajikContact),
    NewContactGroup(SerializedMajikContactGroup),
    RemovedContact(String),
    RemovedContactGroup(SerializedMajikContactGroup),
    ContactGroupChange(SerializedMajikContactGroup),
    HistoryLog(HistoryLog),
    ActivityLog(UserActivityLog),
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum SigEvent {
    Key(ClientEvent),
    Sig(SigOnlyEvent),
}

impl SigOnlyEvent {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Sign(_) => "sign",
            Self::Verify(_) => "verify",
            Self::NewStamp(_) => "new-stamp",
            Self::RemovedStamp(_) => "removed-stamp",
            Self::NewContact(_) => "new-contact",
            Self::NewContactGroup(_) => "new-contact-group",
            Self::RemovedContact(_) => "removed-contact",
            Self::RemovedContactGroup(_) => "removed-contact-group",
            Self::ContactGroupChange(_) => "contact-group-change",
            Self::HistoryLog(_) => "history-log",
            Self::ActivityLog(_) => "activity-log",
        }
    }
}

impl SigEvent {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Key(e) => e.name(),
            Self::Sig(e) => e.name(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::SignV2Result;
    use majik_signature::{MajikHashJSON, MajikSignatureV2JSON};


    #[test]
    fn v2_verify_event_keeps_the_verify_wire_name_and_unwrapped_payload() {
        let payload = serde_json::json!({
            "valid": false,
            "results": [],
            "tsaResults": [],
            "policyIntegrity": { "valid": true },
            "versionChainIntegrity": { "valid": true },
            "sealIntegrity": { "valid": true },
            "reason": "session context missing"
        });
        let event = SigOnlyEvent::Verify(VerifyEventPayload::V2(payload.clone()));
        let json = serde_json::to_value(event).unwrap();

        assert_eq!(json["type"], "verify");
        assert_eq!(json["payload"]["valid"], false);
        assert_eq!(json["payload"]["reason"], "session context missing");
        assert_eq!(json["payload"]["results"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn v2_sign_event_keeps_the_sign_wire_name_and_unwrapped_record() {
        let content_hash = MajikHashJSON {
            alg: "SHA-256".into(),
            hash: "c".repeat(64),
        };
        let signature = MajikSignatureV2JSON {
            version: 2,
            payload_version: 2,
            signer_id: "test-signer".into(),
            keys: Vec::new(),
            content_hash: content_hash.clone(),
            content_type: Some("text/plain".into()),
            timestamp: "2026-12-13T00:00:00.000Z".into(),
            signatures: Vec::new(),
            allowlist_hash: None,
            valid_until: None,
            version_chain_hash: None,
            session_context_hash: None,
            policy_hash: None,
            tsa: None,
        };
        let result = SignV2Result {
            signature: signature.clone(),
            protocol_version: 2,
            signer_id: signature.signer_id.clone(),
            content_hash: content_hash.clone(),
            timestamp: signature.timestamp.clone(),
            content_type: signature.content_type.clone(),
        };

        let event = SigOnlyEvent::Sign(Box::new(SignEventPayload::from(&result)));
        let json = serde_json::to_value(event).unwrap();

        assert_eq!(json["type"], "sign");
        assert_eq!(json["payload"]["protocolVersion"], 2);
        assert_eq!(json["payload"]["signature"]["version"], 2);
        assert_eq!(json["payload"]["contentHash"], content_hash.hash);
        assert_eq!(json["payload"]["contentHashAlgorithm"], content_hash.alg);
        assert_eq!(json["payload"]["contentHashEntry"]["alg"], content_hash.alg);
        assert_eq!(
            json["payload"]["contentHashEntry"]["hash"],
            content_hash.hash
        );
    }
}
