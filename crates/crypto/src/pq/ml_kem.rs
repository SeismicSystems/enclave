//! ML-KEM-768 (FIPS 203, security category 3), backed by AWS-LC.
//!
//! `aws-lc-rs` has no safe API for the two deterministic operations this scheme needs: deriving
//! a key pair from a seed (every TEE derives the same tx-io key from the shared root key) and
//! encapsulating with caller-supplied randomness. Those two go through the AWS-LC C API directly,
//! in [`ffi`]; everything else uses the safe API.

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
pub struct MlKem768DecapsulationKey([u8; DECAPSULATION_KEY_LEN]);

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
        let (decapsulation_key, encapsulation_key) =
            ffi::keypair_from_seed(seed).expect("ML-KEM key generation from a 64-byte seed");
        (
            MlKem768DecapsulationKey(decapsulation_key),
            encapsulation_key,
        )
    }

    fn encapsulate_derand(
        encapsulation_key: &[u8],
        randomness: [u8; 32],
    ) -> anyhow::Result<(Vec<u8>, SharedSecret)> {
        // Parses the key and applies the FIPS 203 section 7.2 input check, which rejects
        // coefficients that are not reduced.
        EncapsulationKey::new(&ML_KEM_768, encapsulation_key)
            .map_err(|_| anyhow!("invalid encapsulation key"))?;
        let (ciphertext, secret) = ffi::encapsulate_derand(encapsulation_key, &randomness)
            .ok_or_else(|| anyhow!("ML-KEM encapsulation failed"))?;
        Ok((ciphertext, SharedSecret::from_bytes(secret)))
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
        let key = DecapsulationKey::new(&ML_KEM_768, &decapsulation_key.0)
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
