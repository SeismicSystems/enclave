use seismic_custodian::{
    Custodian, VerifiedPeerAuthorization, generate_bootstrap_keypair, unwrap_root_key,
};

// End-to-end wrap/unwrap with matching transcripts recovers the key; this
// exercises the KEM + AEAD path without needing real attestation evidence.
#[test]
fn wrap_then_unwrap_roundtrips() {
    let root_key = [0x42u8; 32];
    let custodian = Custodian::new(root_key);
    let auth = VerifiedPeerAuthorization {
        root_key_request_binding: [0x33; 32],
    };

    let (secret_key, public_key) = generate_bootstrap_keypair();
    let response = custodian
        .wrap_root_key_for_peer(&auth, &public_key)
        .unwrap();

    let recovered = unwrap_root_key(
        &secret_key,
        &response.kem_ciphertext,
        &response.wrapped,
        &auth.root_key_request_binding,
    )
    .unwrap();
    assert_eq!(recovered, root_key);
}

// The wrapped key is bound to the verified transcript via the AEAD AAD:
// open it under any other binding digest (a different nonce, network, or
// ephemeral key upstream) and the tag check must fail.
#[test]
fn unwrap_rejects_foreign_request_binding() {
    let root_key = [0x42u8; 32];
    let custodian = Custodian::new(root_key);
    let auth = VerifiedPeerAuthorization {
        root_key_request_binding: [0x33; 32],
    };

    let (secret_key, public_key) = generate_bootstrap_keypair();
    let response = custodian
        .wrap_root_key_for_peer(&auth, &public_key)
        .unwrap();

    let err = unwrap_root_key(
        &secret_key,
        &response.kem_ciphertext,
        &response.wrapped,
        &[0xFF; 32],
    )
    .unwrap_err();
    assert!(err.to_string().contains("AEAD tag mismatch"));
}
