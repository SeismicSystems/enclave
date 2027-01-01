use seismic_attestation_rpc::{AttestationExchangeMessage, RootKeyRequest, RootKeyResponse};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

fn decodes<T: DeserializeOwned>(value: &Value) -> bool {
    serde_json::from_slice::<T>(&serde_json::to_vec(value).unwrap()).is_ok()
}

#[test]
fn rpc_accepts_only_v2_key_and_ciphertext_widths() {
    let evidence = AttestationExchangeMessage::without_attestation();
    let mut request = json!({
        "nonce_b": vec![0u8; 32],
        "encapsulation_key": vec![7u8; 1184],
        "evidence": evidence,
    });
    assert!(decodes::<RootKeyRequest>(&request));
    for len in [33, 1183, 1185] {
        request["encapsulation_key"] = json!(vec![7u8; len]);
        assert!(!decodes::<RootKeyRequest>(&request));
    }
    let mut response = json!({
        "kem_ciphertext": vec![1u8; 1088],
        "wrapped": vec![2u8; 60],
        "evidence": evidence,
    });
    assert!(decodes::<RootKeyResponse>(&response));
    for (field, len) in [
        ("kem_ciphertext", 1087),
        ("kem_ciphertext", 1089),
        ("wrapped", 59),
        ("wrapped", 61),
    ] {
        let original = response[field].take();
        response[field] = json!(vec![0u8; len]);
        assert!(!decodes::<RootKeyResponse>(&response));
        response[field] = original;
    }
}
