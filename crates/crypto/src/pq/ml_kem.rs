//! ML-KEM-768 (FIPS 203, security category 3), backed by AWS-LC.
//!
//! Only deterministic key generation from the shared network seed needs the C API.

use anyhow::anyhow;
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{Kem, SharedSecret};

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

    fn keypair_from_seed(seed: &[u8; 64]) -> (Self::DecapsulationKey, Vec<u8>) {
        ffi::keypair_from_seed(seed).expect("ML-KEM key generation from a 64-byte seed")
    }

    fn encapsulate(encapsulation_key: &[u8]) -> anyhow::Result<(Vec<u8>, SharedSecret)> {
        let key = EncapsulationKey::new(&ML_KEM_768, encapsulation_key)
            .map_err(|_| anyhow!("invalid encapsulation key"))?;
        let (ciphertext, secret) = key
            .encapsulate()
            .map_err(|_| anyhow!("ML-KEM encapsulation failed"))?;
        Ok((
            ciphertext.as_ref().to_vec(),
            shared_secret(secret.as_ref())?,
        ))
    }

    fn decapsulate(
        decapsulation_key: &Self::DecapsulationKey,
        ciphertext: &[u8],
    ) -> anyhow::Result<SharedSecret> {
        if ciphertext.len() != CIPHERTEXT_LEN {
            return Err(anyhow!("ciphertext must be {CIPHERTEXT_LEN} bytes"));
        }
        let key = DecapsulationKey::new(&ML_KEM_768, decapsulation_key.0.as_slice())
            .map_err(|_| anyhow!("invalid decapsulation key"))?;
        let secret = key
            .decapsulate(Ciphertext::from(ciphertext))
            .map_err(|_| anyhow!("ML-KEM decapsulation failed"))?;
        shared_secret(secret.as_ref())
    }
}

fn shared_secret(bytes: &[u8]) -> anyhow::Result<SharedSecret> {
    <[u8; 32]>::try_from(bytes)
        .map(SharedSecret::from_bytes)
        .map_err(|_| anyhow!("shared secret must be 32 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moving_a_decapsulation_key_preserves_its_zeroizing_allocation() {
        let (key, _) = MlKem768::keypair_from_seed(&[7; 64]);
        let allocation = key.0.as_ptr();
        let mut owner = Box::new(key);
        assert_eq!(allocation, owner.0.as_ptr());
        owner.zeroize();
        assert!(owner.0.iter().all(|byte| *byte == 0));
    }
}
