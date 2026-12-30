//! ML-KEM-768 (FIPS 203, security category 3), backed by AWS-LC.
//!
//! Only deterministic key generation from the shared network seed needs the C API.

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{CryptoError, Kem, SharedSecret};

mod ffi;

const ENCAPSULATION_KEY_LEN: usize = 1184;
const DECAPSULATION_KEY_LEN: usize = 2400;
const CIPHERTEXT_LEN: usize = 1088;

/// ML-KEM-768.
#[derive(Debug, Clone, Copy)]
pub struct MlKem768;

/// An ML-KEM-768 decapsulation key in its expanded encoding. Zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MlKem768DecapsulationKey(Box<[u8; DECAPSULATION_KEY_LEN]>);

impl std::fmt::Debug for MlKem768DecapsulationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MlKem768DecapsulationKey(<redacted>)")
    }
}

impl Kem for MlKem768 {
    const ENCAPSULATION_KEY_LEN: usize = ENCAPSULATION_KEY_LEN;
    const CIPHERTEXT_LEN: usize = CIPHERTEXT_LEN;

    type DecapsulationKey = MlKem768DecapsulationKey;

    fn keypair_from_seed(
        seed: &[u8; 64],
    ) -> Result<(Self::DecapsulationKey, Vec<u8>), CryptoError> {
        ffi::keypair_from_seed(seed)
    }

    fn encapsulate(encapsulation_key: &[u8]) -> Result<(Vec<u8>, SharedSecret), CryptoError> {
        let key = EncapsulationKey::new(&ML_KEM_768, encapsulation_key)
            .map_err(CryptoError::EncapsulationKey)?;
        let (ciphertext, secret) = key.encapsulate().map_err(CryptoError::Encapsulation)?;
        Ok((
            ciphertext.as_ref().to_vec(),
            shared_secret(secret.as_ref())?,
        ))
    }

    fn decapsulate(
        decapsulation_key: &Self::DecapsulationKey,
        ciphertext: &[u8],
    ) -> Result<SharedSecret, CryptoError> {
        if ciphertext.len() != CIPHERTEXT_LEN {
            return Err(CryptoError::InvalidLength {
                field: "ML-KEM ciphertext",
                expected: CIPHERTEXT_LEN,
                actual: ciphertext.len(),
            });
        }
        let key = DecapsulationKey::new(&ML_KEM_768, decapsulation_key.0.as_slice())
            .map_err(CryptoError::DecapsulationKey)?;
        let secret = key
            .decapsulate(Ciphertext::from(ciphertext))
            .map_err(CryptoError::Decapsulation)?;
        shared_secret(secret.as_ref())
    }
}

fn shared_secret(bytes: &[u8]) -> Result<SharedSecret, CryptoError> {
    <[u8; 32]>::try_from(bytes)
        .map(SharedSecret::from_bytes)
        .map_err(|_| CryptoError::InvalidLength {
            field: "ML-KEM shared secret",
            expected: 32,
            actual: bytes.len(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moving_a_decapsulation_key_preserves_its_zeroizing_allocation() {
        let (key, _) = MlKem768::keypair_from_seed(&[7; 64]).unwrap();
        let allocation = key.0.as_ptr();
        let mut owner = Box::new(key);
        assert_eq!(allocation, owner.0.as_ptr());
        owner.zeroize();
        assert!(owner.0.iter().all(|byte| *byte == 0));
    }
}
