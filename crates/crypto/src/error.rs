//! Failures returned by the crypto backends. Never include key material in diagnostics.

use aws_lc_rs::error::{KeyRejected, Unspecified};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    #[error("ML-DSA signing key rejected")]
    SigningKey(#[source] KeyRejected),
    #[error("ML-DSA signing failed")]
    Signing(#[source] Unspecified),
    /// The C API returns a status code. Keep the failing operation name.
    #[error("ML-KEM key generation failed at {0}")]
    KeyGeneration(&'static str),
    #[error("ML-KEM encapsulation key rejected")]
    EncapsulationKey(#[source] KeyRejected),
    #[error("ML-KEM decapsulation key rejected")]
    DecapsulationKey(#[source] KeyRejected),
    #[error("ML-KEM encapsulation failed")]
    Encapsulation(#[source] Unspecified),
    #[error("ML-KEM decapsulation failed")]
    Decapsulation(#[source] Unspecified),
    #[error("invalid {field} length (expected {expected} bytes, got {actual})")]
    InvalidLength {
        field: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("HKDF key derivation failed")]
    KeyDerivation(#[from] hkdf::InvalidLength),
    #[error("AES-GCM encryption failed")]
    Encryption(#[source] aes_gcm::Error),
    #[error("AES-GCM decryption failed")]
    Decryption(#[source] aes_gcm::Error),
}
