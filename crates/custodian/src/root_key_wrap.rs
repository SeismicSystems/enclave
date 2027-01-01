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
    pq::{BootstrapPublicKey, Kem, RootKeyKem},
};
use zeroize::Zeroizing;

/// Generate a fresh key pair for one requester attempt. Only the public half leaves the custodian.
pub fn generate_bootstrap_keypair()
-> Result<(<RootKeyKem as Kem>::DecapsulationKey, BootstrapPublicKey)> {
    let mut seed = Zeroizing::new([0u8; 64]);
    OsRng
        .try_fill_bytes(seed.as_mut())
        .context("generating bootstrap key material")?;
    let (secret, public) = RootKeyKem::keypair_from_seed(&seed)?;
    let bytes: [u8; BootstrapPublicKey::LEN] =
        public
            .try_into()
            .map_err(|key: Vec<u8>| seismic_crypto::CryptoError::InvalidLength {
                field: "bootstrap public key",
                expected: BootstrapPublicKey::LEN,
                actual: key.len(),
            })?;
    Ok((secret, bytes.into()))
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
        encapsulation_key: &BootstrapPublicKey,
    ) -> Result<WrappedRootKey> {
        let (kem_ciphertext, shared) = RootKeyKem::encapsulate(encapsulation_key.as_ref())?;
        let mut nonce = Nonce([0; AESGCM_NONCE_SIZE]);
        OsRng
            .try_fill_bytes(&mut nonce.0)
            .context("generating root-key nonce")?;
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
        .context("missing root-key nonce")?;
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
