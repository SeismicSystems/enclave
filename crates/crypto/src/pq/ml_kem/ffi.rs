//! The two deterministic ML-KEM-768 operations, through the AWS-LC C API.
//!
//! Every pointer AWS-LC returns is freed before returning, and every output buffer is checked
//! against the length AWS-LC reports.

use aws_lc_sys::{
    EVP_PKEY, EVP_PKEY_CTX, EVP_PKEY_CTX_free, EVP_PKEY_CTX_kem_set_params, EVP_PKEY_CTX_new,
    EVP_PKEY_CTX_new_id, EVP_PKEY_KEM, EVP_PKEY_encapsulate_deterministic, EVP_PKEY_free,
    EVP_PKEY_get_raw_private_key, EVP_PKEY_get_raw_public_key, EVP_PKEY_kem_new_raw_public_key,
    EVP_PKEY_keygen_deterministic, EVP_PKEY_keygen_init, NID_MLKEM768,
};
use std::ptr::null_mut;

use super::{CIPHERTEXT_LEN, DECAPSULATION_KEY_LEN, ENCAPSULATION_KEY_LEN};

/// Frees an `EVP_PKEY_CTX` on drop.
struct Ctx(*mut EVP_PKEY_CTX);

impl Drop for Ctx {
    fn drop(&mut self) {
        // SAFETY: the pointer came from an `EVP_PKEY_CTX_new*` call, is non-null (checked
        // where `Ctx` is built) and is freed only here.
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
pub(super) fn keypair_from_seed(seed: &[u8; 64]) -> Option<([u8; DECAPSULATION_KEY_LEN], Vec<u8>)> {
    // SAFETY: each call gets live, correctly sized buffers and the length AWS-LC expects;
    // pointers are checked for null before use and freed by `Ctx` / `Key`.
    unsafe {
        let ctx = Ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, null_mut()));
        if ctx.0.is_null()
            || EVP_PKEY_keygen_init(ctx.0) != 1
            || EVP_PKEY_CTX_kem_set_params(ctx.0, NID_MLKEM768) != 1
        {
            return None;
        }
        let mut key = Key(null_mut());
        let mut seed_len = seed.len();
        if EVP_PKEY_keygen_deterministic(ctx.0, &mut key.0, seed.as_ptr(), &mut seed_len) != 1
            || key.0.is_null()
        {
            return None;
        }

        let mut decapsulation_key = [0u8; DECAPSULATION_KEY_LEN];
        let mut len = DECAPSULATION_KEY_LEN;
        if EVP_PKEY_get_raw_private_key(key.0, decapsulation_key.as_mut_ptr(), &mut len) != 1
            || len != DECAPSULATION_KEY_LEN
        {
            return None;
        }
        let mut encapsulation_key = vec![0u8; ENCAPSULATION_KEY_LEN];
        let mut len = ENCAPSULATION_KEY_LEN;
        if EVP_PKEY_get_raw_public_key(key.0, encapsulation_key.as_mut_ptr(), &mut len) != 1
            || len != ENCAPSULATION_KEY_LEN
        {
            return None;
        }
        Some((decapsulation_key, encapsulation_key))
    }
}

/// FIPS 203 `ML-KEM.Encaps_internal(ek, m)` with `m = randomness`. Returns the ciphertext
/// and the shared secret.
pub(super) fn encapsulate_derand(
    encapsulation_key: &[u8],
    randomness: &[u8; 32],
) -> Option<(Vec<u8>, [u8; 32])> {
    // SAFETY: as in `keypair_from_seed`.
    unsafe {
        let key = Key(EVP_PKEY_kem_new_raw_public_key(
            NID_MLKEM768,
            encapsulation_key.as_ptr(),
            encapsulation_key.len(),
        ));
        if key.0.is_null() {
            return None;
        }
        let ctx = Ctx(EVP_PKEY_CTX_new(key.0, null_mut()));
        if ctx.0.is_null() {
            return None;
        }
        let mut ciphertext = vec![0u8; CIPHERTEXT_LEN];
        let mut ciphertext_len = CIPHERTEXT_LEN;
        let mut secret = [0u8; 32];
        let mut secret_len = secret.len();
        let mut randomness_len = randomness.len();
        if EVP_PKEY_encapsulate_deterministic(
            ctx.0,
            ciphertext.as_mut_ptr(),
            &mut ciphertext_len,
            secret.as_mut_ptr(),
            &mut secret_len,
            randomness.as_ptr(),
            &mut randomness_len,
        ) != 1
            || ciphertext_len != CIPHERTEXT_LEN
            || secret_len != secret.len()
        {
            return None;
        }
        Some((ciphertext, secret))
    }
}
