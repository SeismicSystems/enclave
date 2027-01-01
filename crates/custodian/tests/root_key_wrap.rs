use seismic_crypto::{
    AESGCM_NONCE_SIZE,
    pq::{Kem, RootKeyKem},
};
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

    let (secret_key, public_key) = generate_bootstrap_keypair().unwrap();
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

    let (secret_key, public_key) = generate_bootstrap_keypair().unwrap();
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

#[test]
fn refuses_a_noncanonical_encapsulation_key() {
    let auth = VerifiedPeerAuthorization {
        root_key_request_binding: [0x33; 32],
    };
    let invalid = [0xff; RootKeyKem::ENCAPSULATION_KEY_LEN];
    assert!(
        Custodian::new([0x42; 32])
            .wrap_root_key_for_peer(&auth, &invalid.into())
            .is_err()
    );
}

#[test]
fn only_the_matching_attempt_can_open_an_intact_response() {
    let auth = VerifiedPeerAuthorization {
        root_key_request_binding: [0x33; 32],
    };
    let (secret_key, public_key) = generate_bootstrap_keypair().unwrap();
    let (other_key, _) = generate_bootstrap_keypair().unwrap();
    let mut response = Custodian::new([0x42; 32])
        .wrap_root_key_for_peer(&auth, &public_key)
        .unwrap();
    let open = |key, ct: &[u8], wrapped: &[u8]| {
        unwrap_root_key(key, ct, wrapped, &auth.root_key_request_binding)
    };
    assert!(open(&other_key, &response.kem_ciphertext, &response.wrapped).is_err());
    response.kem_ciphertext[0] ^= 1;
    assert!(open(&secret_key, &response.kem_ciphertext, &response.wrapped).is_err());
    response.kem_ciphertext[0] ^= 1;
    response.wrapped[AESGCM_NONCE_SIZE] ^= 1;
    assert!(open(&secret_key, &response.kem_ciphertext, &response.wrapped).is_err());
}
