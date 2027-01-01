use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

/// Ephemeral public key bound into one v2 root-key request. It has the
/// same encoding as a transaction key but is never interchangeable with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BootstrapPublicKey(Box<ByteArray<{ Self::LEN }>>);

impl BootstrapPublicKey {
    pub const LEN: usize = super::ML_KEM_768_PUBLIC_KEY_LEN;
}

impl From<[u8; Self::LEN]> for BootstrapPublicKey {
    fn from(bytes: [u8; Self::LEN]) -> Self {
        Self(Box::new(ByteArray::new(bytes)))
    }
}

impl AsRef<[u8]> for BootstrapPublicKey {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref().as_ref()
    }
}
