use super::*;

/// A second scheme with different lengths, to exercise the trait independently of the production algorithm.
struct Toy;

impl SignatureScheme for Toy {
    const PUBLIC_KEY_LEN: usize = 4;
    const SIGNATURE_LEN: usize = 8;
    type SigningKey = [u8; 4];

    fn signing_key_from_seed(seed: &[u8; 32]) -> Result<[u8; 4], CryptoError> {
        Ok([seed[0], seed[1], seed[2], seed[3]])
    }
    fn public_key(signing_key: &[u8; 4]) -> Vec<u8> {
        signing_key.to_vec()
    }
    fn sign(signing_key: &[u8; 4], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut out = signing_key.to_vec();
        out.extend((0..4).map(|i| message.get(i).copied().unwrap_or(0)));
        Ok(out)
    }
    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        <[u8; 4]>::try_from(public_key)
            .is_ok_and(|sk| Self::sign(&sk, message).is_ok_and(|sig| sig == signature))
    }
}

fn sign_verify_roundtrip<S: SignatureScheme>() -> Result<(), CryptoError> {
    let sk = S::signing_key_from_seed(&[7u8; 32])?;
    let pk = S::public_key(&sk);
    let sig = S::sign(&sk, b"message")?;

    assert_eq!(pk.len(), S::PUBLIC_KEY_LEN);
    assert_eq!(sig.len(), S::SIGNATURE_LEN);
    assert!(S::verify(&pk, b"message", &sig));
    assert!(S::verify(&pk, b"message", &S::sign(&sk, b"message")?));
    assert_eq!(pk, S::public_key(&S::signing_key_from_seed(&[7u8; 32])?));

    assert!(!S::verify(&pk, b"other message", &sig));
    let other_pk = S::public_key(&S::signing_key_from_seed(&[8u8; 32])?);
    assert!(!S::verify(&other_pk, b"message", &sig));
    for i in [0, sig.len() / 2, sig.len() - 1] {
        let mut bad = sig.clone();
        bad[i] ^= 1;
        assert!(!S::verify(&pk, b"message", &bad), "bit flip at byte {i}");
    }
    assert!(!S::verify(&pk, b"message", &sig[1..]));
    assert!(!S::verify(&pk[1..], b"message", &sig));
    assert!(!S::verify(&[], b"message", &[]));
    Ok(())
}

#[test]
fn tx_signature_scheme_roundtrip() {
    sign_verify_roundtrip::<TxSignatureScheme>().unwrap();
}

#[test]
fn a_scheme_with_other_lengths_fits_the_trait() {
    sign_verify_roundtrip::<Toy>().unwrap();
}

#[test]
fn tx_kem_roundtrip() {
    let (dk, ek) = TxKem::keypair_from_seed(&[3u8; 64]).unwrap();
    assert_eq!(ek.len(), TxKem::ENCAPSULATION_KEY_LEN);

    let (ct, client_secret) = TxKem::encapsulate(&ek).unwrap();
    assert_eq!(ct.len(), TxKem::CIPHERTEXT_LEN);
    assert_eq!(TxKem::decapsulate(&dk, &ct).unwrap(), client_secret);

    let (ct2, secret2) = TxKem::encapsulate(&ek).unwrap();
    assert_ne!(ct, ct2, "fresh randomness per encapsulation");
    assert_ne!(client_secret, secret2);
}

#[test]
fn tx_kem_rejects_malformed_input() {
    let (dk, ek) = TxKem::keypair_from_seed(&[3u8; 64]).unwrap();
    let (ct, secret) = TxKem::encapsulate(&ek).unwrap();

    let err = TxKem::encapsulate(&ek[1..]).unwrap_err();
    assert!(matches!(err, CryptoError::EncapsulationKey(_)));
    assert!(
        std::error::Error::source(&err)
            .unwrap()
            .is::<aws_lc_rs::error::KeyRejected>()
    );
    assert!(TxKem::encapsulate(&vec![0xff; TxKem::ENCAPSULATION_KEY_LEN]).is_err());
    assert!(matches!(
        TxKem::decapsulate(&dk, &ct[1..]),
        Err(CryptoError::InvalidLength { expected, actual, .. })
            if expected == TxKem::CIPHERTEXT_LEN && actual == ct.len() - 1
    ));

    // Implicit rejection: a tampered ciphertext decapsulates to a different secret.
    let mut tampered = ct;
    tampered[0] ^= 1;
    assert_ne!(TxKem::decapsulate(&dk, &tampered).unwrap(), secret);
}

#[test]
fn shared_secret_aead_roundtrip_and_domain_separation() {
    let (dk, ek) = TxKem::keypair_from_seed(&[3u8; 64]).unwrap();
    let (ct, client) = TxKem::encapsulate(&ek).unwrap();
    let node = TxKem::decapsulate(&dk, &ct).unwrap();

    let sealed = client
        .encrypt_aead(AesKeyDomain::TxRequest, b"calldata", [1u8; 12], b"aad")
        .unwrap();
    assert_eq!(
        node.decrypt_aead(AesKeyDomain::TxRequest, &sealed, [1u8; 12], b"aad")
            .unwrap(),
        b"calldata"
    );
    let err = node
        .decrypt_aead(AesKeyDomain::TxResponse, &sealed, [1u8; 12], b"aad")
        .unwrap_err();
    assert!(matches!(err, CryptoError::Decryption(_)));
    assert!(
        std::error::Error::source(&err)
            .unwrap()
            .is::<aes_gcm::Error>()
    );
    assert!(
        node.decrypt_aead(AesKeyDomain::TxRequest, &sealed, [1u8; 12], b"other")
            .is_err()
    );
}

/// Clients on running networks encapsulate to this key, so it must never drift.
/// Pinned as the SHA-256 of the encoded encapsulation key.
#[test]
fn well_known_tx_io_keypair_is_stable() {
    let keys = TxIoKeypair::well_known().unwrap();
    assert_eq!(
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(keys.public_key())),
        "4e31b6e93580b30d016e35f9200badbb79a8d2a8e0ce85f16961696dfa4b4b7b"
    );
    let (ct, secret) = TxKem::encapsulate(keys.public_key()).unwrap();
    assert_eq!(TxKem::decapsulate(keys.secret_key(), &ct).unwrap(), secret);
}
