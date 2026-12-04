//! ML-DSA-65 (FIPS 204, security category 3), backed by AWS-LC.

use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::SignatureScheme;

const PUBLIC_KEY_LEN: usize = 1952;
const SIGNATURE_LEN: usize = 3309;

/// ML-DSA-65 with an empty FIPS 204 context string: transaction signing hashes already bind the
/// chain id and transaction type.
#[derive(Debug, Clone, Copy)]
pub struct MlDsa65;

/// An ML-DSA-65 signing key, held as its 32-byte seed together with its public key. Zeroized on
/// drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MlDsa65SigningKey {
    seed: [u8; 32],
    #[zeroize(skip)]
    public_key: Vec<u8>,
}

impl MlDsa65SigningKey {
    fn key_pair(&self) -> PqdsaKeyPair {
        PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &self.seed)
            .expect("a 32-byte seed is a valid ML-DSA seed")
    }
}

impl std::fmt::Debug for MlDsa65SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MlDsa65SigningKey(<redacted>)")
    }
}

impl SignatureScheme for MlDsa65 {
    const PUBLIC_KEY_LEN: usize = PUBLIC_KEY_LEN;
    const SIGNATURE_LEN: usize = SIGNATURE_LEN;

    type SigningKey = MlDsa65SigningKey;

    fn signing_key_from_seed(seed: &[u8; 32]) -> Self::SigningKey {
        let mut key = MlDsa65SigningKey {
            seed: *seed,
            public_key: Vec::new(),
        };
        key.public_key = key.key_pair().public_key().as_ref().to_vec();
        key
    }

    fn public_key(signing_key: &Self::SigningKey) -> Vec<u8> {
        signing_key.public_key.clone()
    }

    fn sign(signing_key: &Self::SigningKey, message: &[u8]) -> Vec<u8> {
        let mut signature = vec![0u8; SIGNATURE_LEN];
        signing_key
            .key_pair()
            .sign(message, &mut signature)
            .expect("ML-DSA signing into a buffer of the signature length cannot fail");
        signature
    }

    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if public_key.len() != Self::PUBLIC_KEY_LEN || signature.len() != Self::SIGNATURE_LEN {
            return false;
        }
        UnparsedPublicKey::new(&ML_DSA_65, public_key)
            .verify(message, signature)
            .is_ok()
    }
}
