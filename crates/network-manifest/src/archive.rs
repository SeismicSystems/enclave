//! Historical manifests and signed harvests retain the exact key they committed to.
use super::{NetworkManifestV1, TxIoPublicKey};

pub type ArchivedNetworkManifestV1 = NetworkManifestV1<ArchivedTxIoPublicKey>;

/// Only offline replay can encounter a signed pre-KEM record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchivedTxIoPublicKey {
    Current(TxIoPublicKey),
    Legacy([u8; 33]),
}

impl AsRef<[u8]> for ArchivedTxIoPublicKey {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Current(key) => key,
            Self::Legacy(key) => key,
        }
    }
}

impl ArchivedTxIoPublicKey {
    pub fn from_hex(digits: &str) -> Result<Self, String> {
        if digits.len() == 2 * 33 {
            let mut key = [0; 33];
            hex::decode_to_slice(digits, &mut key).map_err(|e| e.to_string())?;
            Ok(Self::Legacy(key))
        } else {
            super::current_key(digits).map(Self::Current)
        }
    }
}
