use seismic_key_types::{BootstrapPublicKey, TxIoPublicKey};
use serde_bytes::Bytes;

#[test]
fn keys_keep_the_json_array_and_cbor_byte_string_encodings() {
    for len in [
        0,
        33,
        TxIoPublicKey::LEN - 1,
        TxIoPublicKey::LEN,
        TxIoPublicKey::LEN + 1,
    ] {
        let bytes = vec![9u8; len];
        let json = serde_json::to_vec(&bytes).unwrap();
        let mut cbor = Vec::new();
        ciborium::into_writer(Bytes::new(&bytes), &mut cbor).unwrap();

        let from_json = serde_json::from_slice::<TxIoPublicKey>(&json);
        let from_cbor = ciborium::from_reader::<TxIoPublicKey, _>(cbor.as_slice());
        let bootstrap_json = serde_json::from_slice::<BootstrapPublicKey>(&json);
        let bootstrap_cbor = ciborium::from_reader::<BootstrapPublicKey, _>(cbor.as_slice());
        if len != TxIoPublicKey::LEN {
            assert!(bootstrap_json.is_err());
            assert!(bootstrap_cbor.is_err());
            assert!(from_json.is_err());
            assert!(from_cbor.is_err());
            continue;
        }
        assert_eq!(bootstrap_json.unwrap(), bootstrap_cbor.unwrap());
        let key = from_json.unwrap();
        assert_eq!(from_cbor.unwrap(), key);
        assert_eq!(key.as_ref(), bytes);
        assert_eq!(serde_json::to_vec(&key).unwrap(), json);
        let mut encoded = Vec::new();
        ciborium::into_writer(&key, &mut encoded).unwrap();
        assert_eq!(encoded, cbor);
    }
}
