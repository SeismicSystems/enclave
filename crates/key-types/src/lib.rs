//! Public key encodings shared by the manifest and IPC without linking a crypto backend.

mod bootstrap;
pub use bootstrap::BootstrapPublicKey;

const ML_KEM_768_PUBLIC_KEY_LEN: usize = 1184;

use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

/// The public encapsulation key for a transaction I/O epoch. Boxed to keep
/// messages small. The wire representation is still a single byte string.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TxIoPublicKey(Box<ByteArray<{ Self::LEN }>>);

impl TxIoPublicKey {
    /// Wire width, checked against the active KEM in seismic-crypto.
    pub const LEN: usize = ML_KEM_768_PUBLIC_KEY_LEN;

    pub fn as_array(&self) -> &[u8; Self::LEN] {
        self.0.as_ref().as_ref()
    }
}

impl From<[u8; Self::LEN]> for TxIoPublicKey {
    fn from(bytes: [u8; Self::LEN]) -> Self {
        Self(Box::new(ByteArray::new(bytes)))
    }
}

#[derive(Debug, thiserror::Error)]
#[error(
    "expected a {}-byte tx-io public key, got {actual} bytes",
    TxIoPublicKey::LEN
)]
pub struct InvalidTxIoPublicKeyLength {
    pub actual: usize,
}

impl TryFrom<&[u8]> for TxIoPublicKey {
    type Error = InvalidTxIoPublicKeyLength;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let key: [u8; Self::LEN] = bytes.try_into().map_err(|_| InvalidTxIoPublicKeyLength {
            actual: bytes.len(),
        })?;
        Ok(key.into())
    }
}

impl AsRef<[u8]> for TxIoPublicKey {
    fn as_ref(&self) -> &[u8] {
        self.as_array()
    }
}

impl std::ops::Deref for TxIoPublicKey {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_ref()
    }
}
