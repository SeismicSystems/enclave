//! Post-quantum signature and key-encapsulation schemes behind two traits.
//!
//! These aliases select the transaction signing and encryption primitives. Protocol users that
//! assign a scheme a wire tag, gas price or precompile ABI must bind those contracts separately.

mod ml_dsa;
mod ml_kem;

pub use ml_dsa::MlDsa65;
pub use ml_kem::MlKem768;
pub use seismic_key_types::{BootstrapPublicKey, TxIoPublicKey};

use aes_gcm::{Aes256Gcm, Key};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{AesKeyDomain, CryptoError, Nonce, aes_decrypt_aead, aes_encrypt_aead, hkdf_aes_key};

/// HKDF purpose for deriving a KEM seed from a network root and epoch.
pub const TX_IO_KEM_PURPOSE: &str = "tx-io-kem-v1";

/// The scheme that signs transactions.
pub type TxSignatureScheme = MlDsa65;
/// The scheme that establishes the calldata-encryption key between a client
/// and the TEE.
pub type TxKem = MlKem768;

/// The fixed algorithm for the v2 attested root-key exchange.
pub type RootKeyKem = MlKem768;
const _: () = assert!(BootstrapPublicKey::LEN == RootKeyKem::ENCAPSULATION_KEY_LEN);

const _: () = assert!(TxIoPublicKey::LEN == TxKem::ENCAPSULATION_KEY_LEN);

/// Signing key of [`TxSignatureScheme`].
pub type TxSigningKey = <TxSignatureScheme as SignatureScheme>::SigningKey;
/// Decapsulation key of [`TxKem`].
pub type TxDecapsulationKey = <TxKem as Kem>::DecapsulationKey;

/// A signature scheme whose public keys and signatures have fixed lengths.
///
/// Public keys and signatures cross this boundary as byte slices so no caller
/// depends on a scheme's types. `verify` takes them untrusted: a wrong length
/// is an invalid signature, never a panic.
pub trait SignatureScheme {
    /// Length of an encoded public key in bytes.
    const PUBLIC_KEY_LEN: usize;
    /// Length of an encoded signature in bytes.
    const SIGNATURE_LEN: usize;

    /// The secret half. Holds its own public key.
    type SigningKey: Clone;

    /// Derives a signing key from a 32-byte seed. Same seed, same key.
    fn signing_key_from_seed(seed: &[u8; 32]) -> Result<Self::SigningKey, CryptoError>;

    /// The encoded public key, [`PUBLIC_KEY_LEN`](Self::PUBLIC_KEY_LEN) bytes.
    fn public_key(signing_key: &Self::SigningKey) -> Vec<u8>;

    /// Signs `message`, returning [`SIGNATURE_LEN`](Self::SIGNATURE_LEN) bytes. May be
    /// randomized: two signatures of the same message need not be equal.
    fn sign(signing_key: &Self::SigningKey, message: &[u8]) -> Result<Vec<u8>, CryptoError>;

    /// Whether `signature` is a valid signature of `message` under `public_key`.
    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool;
}

/// A key-encapsulation mechanism with fixed-length keys and ciphertexts.
pub trait Kem {
    /// Length of an encoded encapsulation (public) key in bytes.
    const ENCAPSULATION_KEY_LEN: usize;
    /// Length of an encoded ciphertext in bytes.
    const CIPHERTEXT_LEN: usize;

    /// The secret half.
    type DecapsulationKey: Clone;

    /// Derives a key pair from a 64-byte seed. Same seed, same pair. Returns
    /// the decapsulation key and the encoded encapsulation key.
    fn keypair_from_seed(seed: &[u8; 64])
    -> Result<(Self::DecapsulationKey, Vec<u8>), CryptoError>;

    /// Recovers the shared secret from `ciphertext`.
    ///
    /// A well-formed ciphertext that was not produced for this key yields an
    /// unrelated secret rather than an error (implicit rejection), so callers
    /// learn of a mismatch only when the AEAD tag fails.
    fn decapsulate(
        decapsulation_key: &Self::DecapsulationKey,
        ciphertext: &[u8],
    ) -> Result<SharedSecret, CryptoError>;

    /// Encapsulates to `encapsulation_key` with fresh randomness.
    fn encapsulate(encapsulation_key: &[u8]) -> Result<(Vec<u8>, SharedSecret), CryptoError>;
}

/// The 32-byte secret both sides of a [`Kem`] exchange end up with.
///
/// Zeroized on drop, compared in constant time, redacted in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret([u8; 32]);

impl SharedSecret {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derives the domain-separated AES-256 key for `domain`.
    pub fn aes_key(&self, domain: AesKeyDomain) -> Result<Key<Aes256Gcm>, CryptoError> {
        Ok(hkdf_aes_key(&self.0, domain)?)
    }

    /// Encrypts `data` under the key this secret derives for `domain`.
    pub fn encrypt_aead(
        &self,
        domain: AesKeyDomain,
        data: &[u8],
        nonce: impl Into<Nonce>,
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        aes_encrypt_aead(&self.aes_key(domain)?, data, nonce, aad)
    }

    /// Decrypts `data` under the key this secret derives for `domain`.
    pub fn decrypt_aead(
        &self,
        domain: AesKeyDomain,
        data: &[u8],
        nonce: impl Into<Nonce>,
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        aes_decrypt_aead(&self.aes_key(domain)?, data, nonce, aad)
    }
}

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for SharedSecret {}

impl std::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedSecret(<redacted>)")
    }
}

/// The network's tx-io key pair: clients encapsulate to the public half to
/// encrypt calldata, the node decapsulates with the secret half. Held as one
/// value so a mismatched pair is unrepresentable.
///
/// `==` compares the public halves, which determine the pair. `Debug` shows
/// only the public half.
#[derive(Clone)]
pub struct TxIoKeypair {
    secret_key: TxDecapsulationKey,
    public_key: TxIoPublicKey,
}

impl TxIoKeypair {
    /// Derives the pair from its 64-byte seed. Same seed, same pair.
    pub fn from_seed(seed: &[u8; 64]) -> Result<Self, CryptoError> {
        let (secret_key, public_key) = TxKem::keypair_from_seed(seed)?;
        let public_key = TxIoPublicKey::try_from(public_key.as_slice()).map_err(|err| {
            CryptoError::InvalidLength {
                field: "tx-io public key",
                expected: TxIoPublicKey::LEN,
                actual: err.actual,
            }
        })?;
        Ok(Self {
            secret_key,
            public_key,
        })
    }

    /// The pair for networks running the well-known keys.
    #[cfg(any(test, feature = "dev-keys"))]
    pub fn well_known() -> Result<Self, CryptoError> {
        Self::from_seed(&WELL_KNOWN_TX_IO_SEED)
    }

    pub const fn secret_key(&self) -> &TxDecapsulationKey {
        &self.secret_key
    }

    /// Keep only the public half, dropping the decapsulation key.
    pub fn into_public_key(self) -> TxIoPublicKey {
        self.public_key
    }

    /// The encoded encapsulation key.
    pub fn public_key(&self) -> &[u8; TxIoPublicKey::LEN] {
        self.public_key.as_array()
    }
}

impl PartialEq for TxIoKeypair {
    fn eq(&self, other: &Self) -> bool {
        self.public_key == other.public_key
    }
}

impl Eq for TxIoKeypair {}

impl std::fmt::Debug for TxIoKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxIoKeypair")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

/// Seed of the well-known tx-io key pair. Published in this repository, so the
/// pair gives no confidentiality; its only property is that every node and
/// client agrees on it.
#[cfg(any(test, feature = "dev-keys"))]
pub const WELL_KNOWN_TX_IO_SEED: [u8; 64] = hex_literal::hex!(
    "311d54d3bf8359c70827122a44a7b4458733adce3c51c6b59d9acfce85e07505"
    "7a1f0c6e9b2d4853a6c1e07f94b3d2685c0e17a93f6b84d2e5c07a19b3f4d682"
);

#[cfg(test)]
mod tests;
