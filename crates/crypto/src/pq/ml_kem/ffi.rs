//! Deterministic ML-KEM-768 key generation, through the AWS-LC C API.
//!
//! Every pointer AWS-LC returns is freed before returning, and every output buffer is checked
//! against the length AWS-LC reports.
//!
//! AWS-LC sources bundled with `aws-lc-sys` 0.47.0
//! - [Key allocation and failure cleanup](https://github.com/aws/aws-lc/blob/cd481c207e38f06aeb5766f4a1cdfce10a4c0af8/crypto/fipsmodule/evp/evp_ctx.c#L411-L456)
//! - [KEM seed check and key generation](https://github.com/aws/aws-lc/blob/cd481c207e38f06aeb5766f4a1cdfce10a4c0af8/crypto/fipsmodule/evp/p_kem.c#L37-L88)
//! - [Raw key export](https://github.com/aws/aws-lc/blob/cd481c207e38f06aeb5766f4a1cdfce10a4c0af8/crypto/fipsmodule/evp/evp.c#L625-L650)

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
        // SAFETY: release the key-generation context once, including on early returns.
        // We own the result of EVP_PKEY_CTX_new_id. Freeing null is a no-op.
        unsafe { EVP_PKEY_CTX_free(self.0) }
    }
}

/// Frees an `EVP_PKEY` on drop.
struct Key(*mut EVP_PKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: release our reference to the generated key after export or on error.
        // AWS-LC leaves the output null on failure, which EVP_PKEY_free accepts.
        unsafe { EVP_PKEY_free(self.0) }
    }
}

/// FIPS 203 `ML-KEM.KeyGen_internal(d, z)` with `seed = d ‖ z`. Returns the decapsulation
/// key and the encapsulation key.
pub(super) fn keypair_from_seed(
    seed: &[u8; 64],
) -> Result<(MlKem768DecapsulationKey, Vec<u8>), CryptoError> {
    /*
     * Review sketch of the same calls if failures panicked. The implementation
     * below returns the failing call or the observed length as a CryptoError.
     *
     * let ctx = Ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, null_mut()));
     * assert!(!ctx.0.is_null());
     * assert_eq!(EVP_PKEY_keygen_init(ctx.0), 1);
     * assert_eq!(EVP_PKEY_CTX_kem_set_params(ctx.0, NID_MLKEM768), 1);
     * let mut key = Key(null_mut());
     * let mut n = seed.len();
     * assert_eq!(EVP_PKEY_keygen_deterministic(ctx.0, &mut key.0, seed.as_ptr(), &mut n), 1);
     * assert!(!key.0.is_null());
     * // For each export, out is the private or public buffer and get_raw is its getter.
     * let mut n = out.len();
     * assert_eq!(get_raw(key.0, out.as_mut_ptr(), &mut n), 1);
     * assert_eq!(n, out.len());
     */
    // SAFETY: Ctx and Key own the C allocations. Check each pointer before use
    // and keep the seed and both output buffers alive for their respective calls.
    unsafe {
        // Select ML-KEM-768 on a fresh key-generation context.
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

        // A null output asks AWS-LC to allocate a key. It reads exactly 64 seed bytes.
        let mut key = Key(null_mut());
        let mut seed_len = seed.len();
        if EVP_PKEY_keygen_deterministic(ctx.0, &mut key.0, seed.as_ptr(), &mut seed_len) != 1
            || key.0.is_null()
        {
            return Err(CryptoError::KeyGeneration("EVP_PKEY_keygen_deterministic"));
        }

        // Both getters take capacity in bytes and write back the actual length.
        // Export the secret directly into its zeroizing owner, even if a later check fails.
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

        // Reset the capacity for the shorter public key.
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
