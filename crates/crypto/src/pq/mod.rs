//! Post-quantum signature and key-encapsulation schemes behind two traits.
//!
//! This module is the only place in the Seismic stack that names a concrete
//! post-quantum algorithm or its sizes. Everything else goes through
//! [`TxSignatureScheme`] and [`TxKem`] and treats keys, signatures and
//! ciphertexts as opaque bytes, so switching scheme means adding one file here
//! and changing those two aliases.

mod ml_dsa;
mod ml_kem;

pub use ml_dsa::MlDsa65;
pub use ml_kem::MlKem768;

use aes_gcm::{Aes256Gcm, Key};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{AesKeyDomain, Nonce, aes_decrypt_aead, aes_encrypt_aead, hkdf_aes_key};

/// The scheme that signs transactions.
pub type TxSignatureScheme = MlDsa65;
/// The scheme that establishes the calldata-encryption key between a client
/// and the TEE.
pub type TxKem = MlKem768;

/// Signing key of [`TxSignatureScheme`].
pub type TxSigningKey = <TxSignatureScheme as SignatureScheme>::SigningKey;
/// Decapsulation key of [`TxKem`].
pub type TxDecapsulationKey = <TxKem as Kem>::DecapsulationKey;

/// A signature scheme whose public keys and signatures have fixed lengths.
///
/// Public keys and signatures cross this boundary as byte slices so no caller
/// depends on a scheme's types. `verify` takes them untrusted: a wrong length
/// is an invalid signature, never a panic.
pub trait SignatureScheme {
    /// Length of an encoded public key in bytes.
    const PUBLIC_KEY_LEN: usize;
    /// Length of an encoded signature in bytes.
    const SIGNATURE_LEN: usize;

    /// The secret half. Holds its own public key.
    type SigningKey: Clone;

    /// Derives a signing key from a 32-byte seed. Same seed, same key.
    fn signing_key_from_seed(seed: &[u8; 32]) -> Self::SigningKey;

    /// The encoded public key, [`PUBLIC_KEY_LEN`](Self::PUBLIC_KEY_LEN) bytes.
    fn public_key(signing_key: &Self::SigningKey) -> Vec<u8>;

    /// Signs `message`, returning [`SIGNATURE_LEN`](Self::SIGNATURE_LEN) bytes. May be
    /// randomized: two signatures of the same message need not be equal.
    fn sign(signing_key: &Self::SigningKey, message: &[u8]) -> Vec<u8>;

    /// Whether `signature` is a valid signature of `message` under `public_key`.
    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool;
}

/// A key-encapsulation mechanism with fixed-length keys and ciphertexts.
pub trait Kem {
    /// Length of an encoded encapsulation (public) key in bytes.
    const ENCAPSULATION_KEY_LEN: usize;
    /// Length of an encoded ciphertext in bytes.
    const CIPHERTEXT_LEN: usize;

    /// The secret half.
    type DecapsulationKey: Clone;

    /// Derives a key pair from a 64-byte seed. Same seed, same pair. Returns
    /// the decapsulation key and the encoded encapsulation key.
    fn keypair_from_seed(seed: &[u8; 64]) -> (Self::DecapsulationKey, Vec<u8>);

    /// Encapsulates to `encapsulation_key` with caller-supplied randomness.
    /// Returns the ciphertext to send and the shared secret to keep.
    ///
    /// The randomness must be secret and never reused across encapsulations
    /// unless the caller wants the same ciphertext and secret again.
    fn encapsulate_derand(
        encapsulation_key: &[u8],
        randomness: [u8; 32],
    ) -> anyhow::Result<(Vec<u8>, SharedSecret)>;

    /// Recovers the shared secret from `ciphertext`.
    ///
    /// A well-formed ciphertext that was not produced for this key yields an
    /// unrelated secret rather than an error (implicit rejection), so callers
    /// learn of a mismatch only when the AEAD tag fails.
    fn decapsulate(
        decapsulation_key: &Self::DecapsulationKey,
        ciphertext: &[u8],
    ) -> anyhow::Result<SharedSecret>;

    /// Encapsulates to `encapsulation_key` with fresh randomness.
    fn encapsulate(encapsulation_key: &[u8]) -> anyhow::Result<(Vec<u8>, SharedSecret)> {
        let mut randomness = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut randomness);
        Self::encapsulate_derand(encapsulation_key, randomness)
    }
}

/// The 32-byte secret both sides of a [`Kem`] exchange end up with.
///
/// Zeroized on drop, compared in constant time, redacted in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret([u8; 32]);

impl SharedSecret {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derives the domain-separated AES-256 key for `domain`.
    pub fn aes_key(&self, domain: AesKeyDomain) -> anyhow::Result<Key<Aes256Gcm>> {
        hkdf_aes_key(&self.0, domain).map_err(|e| anyhow::anyhow!("Error deriving AES key: {e:?}"))
    }

    /// Encrypts `data` under the key this secret derives for `domain`.
    pub fn encrypt_aead(
        &self,
        domain: AesKeyDomain,
        data: &[u8],
        nonce: impl Into<Nonce>,
        aad: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        aes_encrypt_aead(&self.aes_key(domain)?, data, nonce, aad)
    }

    /// Decrypts `data` under the key this secret derives for `domain`.
    pub fn decrypt_aead(
        &self,
        domain: AesKeyDomain,
        data: &[u8],
        nonce: impl Into<Nonce>,
        aad: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        aes_decrypt_aead(&self.aes_key(domain)?, data, nonce, aad)
    }
}

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for SharedSecret {}

impl std::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedSecret(<redacted>)")
    }
}

/// The network's tx-io key pair: clients encapsulate to the public half to
/// encrypt calldata, the node decapsulates with the secret half. Held as one
/// value so a mismatched pair is unrepresentable.
///
/// `==` compares the public halves, which determine the pair. `Debug` shows
/// only the public half.
#[derive(Clone)]
pub struct TxIoKeypair {
    secret_key: TxDecapsulationKey,
    public_key: Vec<u8>,
}

impl TxIoKeypair {
    /// Derives the pair from its 64-byte seed. Same seed, same pair.
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        let (secret_key, public_key) = TxKem::keypair_from_seed(seed);
        Self {
            secret_key,
            public_key,
        }
    }

    /// The pair for networks running the well-known keys.
    pub fn well_known() -> Self {
        Self::from_seed(&WELL_KNOWN_TX_IO_SEED)
    }

    pub const fn secret_key(&self) -> &TxDecapsulationKey {
        &self.secret_key
    }

    /// The encoded encapsulation key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }
}

impl PartialEq for TxIoKeypair {
    fn eq(&self, other: &Self) -> bool {
        self.public_key == other.public_key
    }
}

impl Eq for TxIoKeypair {}

impl std::fmt::Debug for TxIoKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxIoKeypair")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

/// Seed of the well-known tx-io key pair. Published in this repository, so the
/// pair gives no confidentiality; its only property is that every node and
/// client agrees on it.
pub const WELL_KNOWN_TX_IO_SEED: [u8; 64] = hex_literal::hex!(
    "311d54d3bf8359c70827122a44a7b4458733adce3c51c6b59d9acfce85e07505"
    "7a1f0c6e9b2d4853a6c1e07f94b3d2685c0e17a93f6b84d2e5c07a19b3f4d682"
);

#[cfg(test)]
mod tests {
    use super::*;

    /// A second scheme with different lengths, to prove nothing outside the
    /// scheme files depends on one algorithm's sizes.
    struct Toy;

    impl SignatureScheme for Toy {
        const PUBLIC_KEY_LEN: usize = 4;
        const SIGNATURE_LEN: usize = 8;
        type SigningKey = [u8; 4];

        fn signing_key_from_seed(seed: &[u8; 32]) -> [u8; 4] {
            [seed[0], seed[1], seed[2], seed[3]]
        }
        fn public_key(signing_key: &[u8; 4]) -> Vec<u8> {
            signing_key.to_vec()
        }
        fn sign(signing_key: &[u8; 4], message: &[u8]) -> Vec<u8> {
            let mut out = signing_key.to_vec();
            out.extend((0..4).map(|i| message.get(i).copied().unwrap_or(0)));
            out
        }
        fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
            <[u8; 4]>::try_from(public_key).is_ok_and(|sk| Self::sign(&sk, message) == signature)
        }
    }

    fn sign_verify_roundtrip<S: SignatureScheme>() {
        let sk = S::signing_key_from_seed(&[7u8; 32]);
        let pk = S::public_key(&sk);
        let sig = S::sign(&sk, b"message");

        assert_eq!(pk.len(), S::PUBLIC_KEY_LEN);
        assert_eq!(sig.len(), S::SIGNATURE_LEN);
        assert!(S::verify(&pk, b"message", &sig));
        assert!(S::verify(&pk, b"message", &S::sign(&sk, b"message")));
        assert_eq!(pk, S::public_key(&S::signing_key_from_seed(&[7u8; 32])));

        assert!(!S::verify(&pk, b"other message", &sig));
        let other_pk = S::public_key(&S::signing_key_from_seed(&[8u8; 32]));
        assert!(!S::verify(&other_pk, b"message", &sig));
        for i in [0, sig.len() / 2, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[i] ^= 1;
            assert!(!S::verify(&pk, b"message", &bad), "bit flip at byte {i}");
        }
        assert!(!S::verify(&pk, b"message", &sig[1..]));
        assert!(!S::verify(&pk[1..], b"message", &sig));
        assert!(!S::verify(&[], b"message", &[]));
    }

    #[test]
    fn tx_signature_scheme_roundtrip() {
        sign_verify_roundtrip::<TxSignatureScheme>();
    }

    #[test]
    fn a_scheme_with_other_lengths_fits_the_trait() {
        sign_verify_roundtrip::<Toy>();
    }

    #[test]
    fn tx_kem_roundtrip() {
        let (dk, ek) = TxKem::keypair_from_seed(&[3u8; 64]);
        assert_eq!(ek.len(), TxKem::ENCAPSULATION_KEY_LEN);

        let (ct, client_secret) = TxKem::encapsulate(&ek).unwrap();
        assert_eq!(ct.len(), TxKem::CIPHERTEXT_LEN);
        assert_eq!(TxKem::decapsulate(&dk, &ct).unwrap(), client_secret);

        let (ct2, secret2) = TxKem::encapsulate(&ek).unwrap();
        assert_ne!(ct, ct2, "fresh randomness per encapsulation");
        assert_ne!(client_secret, secret2);

        let derand = TxKem::encapsulate_derand(&ek, [9u8; 32]).unwrap();
        assert_eq!(derand, TxKem::encapsulate_derand(&ek, [9u8; 32]).unwrap());
    }

    #[test]
    fn tx_kem_rejects_malformed_input() {
        let (dk, ek) = TxKem::keypair_from_seed(&[3u8; 64]);
        let (ct, secret) = TxKem::encapsulate(&ek).unwrap();

        assert!(TxKem::encapsulate(&ek[1..]).is_err());
        assert!(TxKem::encapsulate(&vec![0xff; TxKem::ENCAPSULATION_KEY_LEN]).is_err());
        assert!(TxKem::decapsulate(&dk, &ct[1..]).is_err());

        // Implicit rejection: a tampered ciphertext decapsulates to a different secret.
        let mut tampered = ct;
        tampered[0] ^= 1;
        assert_ne!(TxKem::decapsulate(&dk, &tampered).unwrap(), secret);
    }

    #[test]
    fn shared_secret_aead_roundtrip_and_domain_separation() {
        let (dk, ek) = TxKem::keypair_from_seed(&[3u8; 64]);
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
        assert!(
            node.decrypt_aead(AesKeyDomain::TxResponse, &sealed, [1u8; 12], b"aad")
                .is_err()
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
        let keys = TxIoKeypair::well_known();
        assert_eq!(
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(keys.public_key())),
            "4e31b6e93580b30d016e35f9200badbb79a8d2a8e0ce85f16961696dfa4b4b7b"
        );
        let (ct, secret) = TxKem::encapsulate(keys.public_key()).unwrap();
        assert_eq!(TxKem::decapsulate(keys.secret_key(), &ct).unwrap(), secret);
    }
}
