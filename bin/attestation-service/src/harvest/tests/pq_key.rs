use super::*;

// Only a full encapsulation key is quoted: a pre-ML-KEM custodian's 33-byte
// secp256k1 key (or any other width) is refused before evidence generation.
#[test]
fn a_candidate_tx_io_pk_of_the_wrong_width_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let harvest = Harvest::new(
        AttestationType::AzureTdx,
        dir.path().join("public-keys.json"),
        dir.path().join("network-manifest.json"),
        dir.path().join("candidate-tx-io-pk"),
    );
    for width in [32, 33, TxIoPublicKey::LEN - 1, TxIoPublicKey::LEN + 1] {
        fs::write(dir.path().join("candidate-tx-io-pk"), vec![0x02u8; width]).unwrap();
        assert!(
            matches!(
                harvest.candidate_tx_io_public_key(),
                Err(HarvestError::CandidateTxIoPk(_))
            ),
            "{width} bytes"
        );
    }
    fs::write(
        dir.path().join("candidate-tx-io-pk"),
        vec![0x02u8; TxIoPublicKey::LEN],
    )
    .unwrap();
    assert_eq!(
        harvest.candidate_tx_io_public_key().unwrap().len(),
        TxIoPublicKey::LEN
    );
}

#[tokio::test]
async fn a_malformed_candidate_tx_io_pk_is_500() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("public-keys.json"), KEYS_JSON).unwrap();
    fs::write(dir.path().join("candidate-tx-io-pk"), [0x02u8; 33]).unwrap();
    let (status, body) = get(router_in(dir.path()), &quote_uri()).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body, b"internal error");
}
