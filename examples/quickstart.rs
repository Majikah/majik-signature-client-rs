use std::error::Error;

use majik_signature_client::{
    majik_key_client::MnemonicLanguage,
    OpContext,
    SignatureClient,
};

fn main() -> Result<(), Box<dyn Error>> {
    let mut client = SignatureClient::in_memory();

    // Demo placeholder only. Collect this from a secure user-facing flow in an application.
    let passphrase = "replace-with-a-user-supplied-passphrase";

    let mnemonic = client
        .keys_mut()
        .generate_mnemonic(128, MnemonicLanguage::En)?;

    let account = client.keys_mut().create_account(
        &mnemonic,
        passphrase,
        Some("Example account"),
        None,
        MnemonicLanguage::En,
    )?;

    client
        .keys_mut()
        .unlock_account(&account.id, passphrase)?;

    let context = OpContext::default();
    let content = b"Hello, Majik!";

    // The versioned facade defaults to the V2 protocol.
    let signed = client.sign_versioned(content, None, &context)?;

    // Resolve trust from the local account rather than trusting embedded keys.
    let verification = client.verify_versioned_for_account(
        content,
        &signed.signature,
        None,
        None,
        &context,
    )?;

    assert!(verification.is_valid());
    Ok(())
}
