//! Deterministic ML-KEM-768 key generation, through the AWS-LC C API.
//!
//! Every pointer AWS-LC returns is freed before returning, and every output buffer is checked
//! against the length AWS-LC reports.

use aws_lc_sys::{
    EVP_PKEY, EVP_PKEY_CTX, EVP_PKEY_CTX_free, EVP_PKEY_CTX_kem_set_params, EVP_PKEY_CTX_new_id,
    EVP_PKEY_KEM, EVP_PKEY_free, EVP_PKEY_get_raw_private_key, EVP_PKEY_get_raw_public_key,
    EVP_PKEY_keygen_deterministic, EVP_PKEY_keygen_init, NID_MLKEM768,
};
use std::ptr::null_mut;

use super::{CryptoError, DECAPSULATION_KEY_LEN, ENCAPSULATION_KEY_LEN, MlKem768DecapsulationKey};

/// Frees an `EVP_PKEY_CTX` on drop.
struct Ctx(*mut EVP_PKEY_CTX);

impl Drop for Ctx {
    fn drop(&mut self) {
        // SAFETY: the pointer came from an `EVP_PKEY_CTX_new*` call, and is freed only here.
        // EVP_PKEY_CTX_free accepts null on allocation failure.
        unsafe { EVP_PKEY_CTX_free(self.0) }
    }
}

/// Frees an `EVP_PKEY` on drop.
struct Key(*mut EVP_PKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: as for `Ctx`; `EVP_PKEY_free` also accepts null.
        unsafe { EVP_PKEY_free(self.0) }
    }
}

/// FIPS 203 `ML-KEM.KeyGen_internal(d, z)` with `seed = d ‖ z`. Returns the decapsulation
/// key and the encapsulation key.
pub(super) fn keypair_from_seed(
    seed: &[u8; 64],
) -> Result<(MlKem768DecapsulationKey, Vec<u8>), CryptoError> {
    // SAFETY: each call gets live, correctly sized buffers and the length AWS-LC expects;
    // pointers are checked for null before use and freed by `Ctx` / `Key`.
    unsafe {
        let ctx = Ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, null_mut()));
        if ctx.0.is_null() {
            return Err(CryptoError::KeyGeneration("EVP_PKEY_CTX_new_id"));
        }
        if EVP_PKEY_keygen_init(ctx.0) != 1 {
            return Err(CryptoError::KeyGeneration("EVP_PKEY_keygen_init"));
        }
        if EVP_PKEY_CTX_kem_set_params(ctx.0, NID_MLKEM768) != 1 {
            return Err(CryptoError::KeyGeneration("EVP_PKEY_CTX_kem_set_params"));
        }
        let mut key = Key(null_mut());
        let mut seed_len = seed.len();
        if EVP_PKEY_keygen_deterministic(ctx.0, &mut key.0, seed.as_ptr(), &mut seed_len) != 1
            || key.0.is_null()
        {
            return Err(CryptoError::KeyGeneration("EVP_PKEY_keygen_deterministic"));
        }

        let mut decapsulation_key = MlKem768DecapsulationKey(Box::new([0; DECAPSULATION_KEY_LEN]));
        let mut len = DECAPSULATION_KEY_LEN;
        if EVP_PKEY_get_raw_private_key(key.0, decapsulation_key.0.as_mut_ptr(), &mut len) != 1 {
            return Err(CryptoError::KeyGeneration("EVP_PKEY_get_raw_private_key"));
        }
        if len != DECAPSULATION_KEY_LEN {
            return Err(CryptoError::InvalidLength {
                field: "ML-KEM private key",
                expected: DECAPSULATION_KEY_LEN,
                actual: len,
            });
        }
        let mut encapsulation_key = vec![0u8; ENCAPSULATION_KEY_LEN];
        let mut len = ENCAPSULATION_KEY_LEN;
        if EVP_PKEY_get_raw_public_key(key.0, encapsulation_key.as_mut_ptr(), &mut len) != 1 {
            return Err(CryptoError::KeyGeneration("EVP_PKEY_get_raw_public_key"));
        }
        if len != ENCAPSULATION_KEY_LEN {
            return Err(CryptoError::InvalidLength {
                field: "ML-KEM public key",
                expected: ENCAPSULATION_KEY_LEN,
                actual: len,
            });
        }
        Ok((decapsulation_key, encapsulation_key))
    }
}
