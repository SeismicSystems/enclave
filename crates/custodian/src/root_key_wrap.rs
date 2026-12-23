//! Wrapping `root_key` to an authorized peer's ephemeral ML-KEM encapsulation key.
//!
//! This is the custody half of the root-key bootstrap handshake: the caller
//! (the attestation service) runs the attested protocol — verifying
//! the requester's quote and minting the responder's — while this module only
//! turns "authorized peer + its ephemeral key" into an AEAD-wrapped root key.
//! The transcript digest the caller verified rides along as the AEAD AAD, so
//! a wrapped key cannot be lifted onto a different handshake.

use crate::custodian::Custodian;
use anyhow::{Context, Result, ensure};
use rand::{TryRngCore as _, rngs::OsRng};
use seismic_crypto::{
    AESGCM_NONCE_SIZE, AesKeyDomain, Nonce,
    pq::{Kem, RootKeyKem},
};
use zeroize::Zeroizing;

/// Generate a fresh key pair for one requester attempt. Only the public half leaves the custodian.
pub fn generate_bootstrap_keypair() -> (<RootKeyKem as Kem>::DecapsulationKey, Vec<u8>) {
    let mut seed = Zeroizing::new([0u8; 64]);
    OsRng
        .try_fill_bytes(seed.as_mut())
        .expect("OS RNG must produce bootstrap key material");
    RootKeyKem::keypair_from_seed(&seed)
}

/// Attestation-verified permission to release `root_key` to one peer.
///
/// Constructing one asserts that the peer's evidence for exactly this
/// handshake transcript has been verified against admission policy. The
/// custodian trusts it blindly — by design it cannot re-check — so build one
/// only at the point where verification just succeeded. Who verifies, and
/// against what policy, is the caller's affair; that is what keeps this crate
/// free of the attestation stack.
pub struct VerifiedPeerAuthorization {
    /// Digest of the verified request transcript (network id, request nonce,
    /// peer ephemeral key), as defined by
    /// `seismic_attestation::bindings::root_key_request_binding`. The wire
    /// protocol pins that choice: the digest becomes the AEAD AAD, and the
    /// requester independently recomputes it to unwrap, tying the wrapped
    /// root key to the transcript that was actually verified. The custodian
    /// never computes or checks the digest — it carries opaque bytes into the
    /// AAD, which is what keeps this crate free of the attestation stack.
    pub root_key_request_binding: [u8; 32],
}

/// The two ciphertexts sent back to the requester.
pub struct WrappedRootKey {
    /// Encapsulation to the requester's attested, single-use public key.
    pub kem_ciphertext: Vec<u8>,
    /// `nonce(12) || AES-256-GCM ciphertext+tag` over `root_key`.
    pub wrapped: Vec<u8>,
}

impl Custodian {
    /// Wrap the root for the attested encapsulation key under the verified request digest.
    pub fn wrap_root_key_for_peer(
        &self,
        auth: &VerifiedPeerAuthorization,
        encapsulation_key: &[u8],
    ) -> Result<WrappedRootKey> {
        let (kem_ciphertext, shared) = RootKeyKem::encapsulate(encapsulation_key)?;
        let nonce = Nonce::new_rand();
        let ciphertext = shared
            .encrypt_aead(
                AesKeyDomain::RootKeyWrap,
                &self.root_key,
                nonce.clone(),
                &auth.root_key_request_binding,
            )
            .context("AEAD-wrapping root key")?;
        let mut wrapped = nonce.0.to_vec();
        wrapped.extend_from_slice(&ciphertext);
        Ok(WrappedRootKey {
            kem_ciphertext,
            wrapped,
        })
    }
}

/// Open a verified response using the decapsulation key retained for this attempt.
pub fn unwrap_root_key(
    secret_key: &<RootKeyKem as Kem>::DecapsulationKey,
    kem_ciphertext: &[u8],
    wrapped: &[u8],
    root_key_request_binding: &[u8; 32],
) -> Result<[u8; 32]> {
    ensure!(
        wrapped.len() == AESGCM_NONCE_SIZE + 32 + 16,
        "invalid wrapped root key length"
    );
    let (nonce, ciphertext) = wrapped
        .split_first_chunk::<AESGCM_NONCE_SIZE>()
        .expect("checked length");
    let shared = RootKeyKem::decapsulate(secret_key, kem_ciphertext)?;
    let plaintext = Zeroizing::new(
        shared
            .decrypt_aead(
                AesKeyDomain::RootKeyWrap,
                ciphertext,
                *nonce,
                root_key_request_binding,
            )
            .context("opening wrapped root key (AEAD tag mismatch)")?,
    );
    Ok(plaintext.as_slice().try_into()?)
}
#[cfg(test)]
mod tests {
    use super::*;

    // End-to-end wrap/unwrap with matching transcripts recovers the key; this
    // exercises the ECDH + AEAD path without needing real attestation evidence.
    #[test]
    fn wrap_then_unwrap_roundtrips() {
        let root_key = [0x42u8; 32];
        let custodian = Custodian::new(root_key);
        let auth = VerifiedPeerAuthorization {
            root_key_request_binding: [0x33; 32],
        };

        let requester = EphemeralKeypair::generate();
        let response = custodian
            .wrap_root_key_for_peer(&auth, &requester.pk)
            .unwrap();

        let recovered = unwrap_root_key(
            &requester.sk,
            &response.responder_eph_pk,
            &response.wrapped,
            &auth.root_key_request_binding,
        )
        .unwrap();
        assert_eq!(recovered, root_key);
    }

    // The wrapped key is bound to the verified transcript via the AEAD AAD:
    // open it under any other binding digest (a different nonce, network, or
    // ephemeral key upstream) and the tag check must fail.
    #[test]
    fn unwrap_rejects_foreign_request_binding() {
        let root_key = [0x42u8; 32];
        let custodian = Custodian::new(root_key);
        let auth = VerifiedPeerAuthorization {
            root_key_request_binding: [0x33; 32],
        };

        let requester = EphemeralKeypair::generate();
        let response = custodian
            .wrap_root_key_for_peer(&auth, &requester.pk)
            .unwrap();

        let err = unwrap_root_key(
            &requester.sk,
            &response.responder_eph_pk,
            &response.wrapped,
            &[0xFF; 32],
        )
        .unwrap_err();
        assert!(err.to_string().contains("AEAD tag mismatch"));
    }
}
