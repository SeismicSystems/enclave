use seismic_network_manifest::{ArchivedTxIoPublicKey, NetworkManifestV1, TxIoPublicKey};

#[test]
fn only_replay_accepts_a_pre_kem_pin() {
    let fixture = include_bytes!("../fixtures/network-manifest-v1.json");
    let mut value: serde_json::Value = serde_json::from_slice(fixture).unwrap();
    for len in [
        0,
        32,
        33,
        34,
        TxIoPublicKey::LEN - 1,
        TxIoPublicKey::LEN,
        TxIoPublicKey::LEN + 1,
    ] {
        value["founding_tx_io_pk"] = format!("0x{}", "02".repeat(len)).into();
        let bytes = serde_json::to_vec(&value).unwrap();
        assert_eq!(
            NetworkManifestV1::from_json_bytes(&bytes).is_ok(),
            len == TxIoPublicKey::LEN
        );
        let archived = NetworkManifestV1::from_archived_json_bytes(&bytes);
        assert_eq!(archived.is_ok(), len == 33 || len == TxIoPublicKey::LEN);
        if len == 33 {
            assert_eq!(
                archived.unwrap().founding_tx_io_pk,
                ArchivedTxIoPublicKey::Legacy([2; 33])
            );
        }
    }
}
