use anyhow::Result;
use hkdf::Hkdf;
use rand::{TryRngCore as _, rngs::OsRng};
use seismic_crypto::{
    CryptoError,
    pq::{Kem, TxKem},
};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

/// Salt used during HKDF key derivation for purpose-specific keys.
const PURPOSE_DERIVE_SALT: &[u8] = b"seismic-purpose-derive-salt";
/// Prefix used in domain separation when deriving purpose-specific keys.
const PREFIX: &str = "seismic-purpose";

/// Holder of the network root key; every other secret is derived from it on
/// demand. Deliberately not `Clone`: exactly one copy per process, zeroized
/// when the custodian drops.
#[derive(ZeroizeOnDrop)]
pub struct Custodian {
    pub(crate) root_key: [u8; 32],
}

/// The seed of a tx-io KEM key pair: the secret key in its compact form, which
/// `TxKem::keypair_from_seed` expands into the pair.
///
/// Modelled on [`seismic_crypto::RngIkm`]: zeroized on drop, `Debug` is
/// redacted so a stray `{:?}` cannot log the seed, and `==` is constant-time.
#[derive(ZeroizeOnDrop)]
pub struct TxIoSeed([u8; Self::LEN]);

impl TxIoSeed {
    /// Length of the seed in bytes.
    pub const LEN: usize = 64;

    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl PartialEq for TxIoSeed {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for TxIoSeed {}

impl std::fmt::Debug for TxIoSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TxIoSeed(<redacted>)")
    }
}

/// Enum representing the intended usage ("purpose") of a derived key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum KeyPurpose {
    Snapshot,
    RngPrecompile,
    TxIo,
    /// LUKS volume unlock key.
    Storage,
    /// HMAC key for verifying the LUKS2 header against tampering:
    /// <https://blog.trailofbits.com/2025/10/30/vulnerabilities-in-luks2-disk-encryption-for-confidential-vms/>
    /// Used by setup-persistent-luks to MAC `segments + keyslots + digests`
    /// and store the result as a custom LUKS2 token; verified on every subsequent boot
    /// before `cryptsetup open`.
    LuksHeaderMac,
}

impl KeyPurpose {
    /// Returns the short string label for the purpose.
    fn label(&self) -> &'static str {
        match self {
            KeyPurpose::Snapshot => "snapshot",
            KeyPurpose::RngPrecompile => "rng-precompile",
            KeyPurpose::TxIo => seismic_crypto::pq::TX_IO_KEM_PURPOSE,
            KeyPurpose::Storage => "storage",
            KeyPurpose::LuksHeaderMac => "luks-header-mac",
        }
    }

    /// Returns the domain separator for this purpose, used in HKDF expansion.
    fn domain_separator(&self) -> Vec<u8> {
        format!("{PREFIX}-{}", self.label()).into_bytes()
    }
}

impl Custodian {
    /// Install an already-obtained root key (the joining-node path: the caller
    /// ran the attested bootstrap handshake and unwrapped the peer's response).
    pub fn new(root_key: [u8; 32]) -> Self {
        Self { root_key }
    }

    /// Mint a fresh root key from the OS CSPRNG: every node's candidate at
    /// boot, kept only if the manifest pins its `tx_io_pk@0`.
    pub fn mint() -> Result<Self> {
        let mut rng = OsRng;
        let mut rng_bytes = [0u8; 32];
        rng.try_fill_bytes(&mut rng_bytes)?;

        let km = Custodian::new(rng_bytes);
        Ok(km)
    }

    /// HKDF-expands the root key into `N` bytes for one purpose and epoch.
    /// Every purpose takes 32 bytes except `RngPrecompile`, whose precompile
    /// wants 64 bytes of IKM, and `TxIo`, whose KEM key generation takes a
    /// 64-byte seed.
    ///
    /// Crate-internal, so every purpose has exactly one way out: `get_*` for
    /// the keys a caller holds in memory, and `write_luks_keyfile` for the
    /// LUKS pair, which leaves only as a file.
    pub(crate) fn expand_purpose<const N: usize>(
        &self,
        purpose: KeyPurpose,
        epoch: u64,
    ) -> Result<[u8; N], CryptoError> {
        let mut derived = [0u8; N];
        self.expand_purpose_into(purpose, epoch, &mut derived)?;
        Ok(derived)
    }

    /// [`expand_purpose`](Self::expand_purpose) into a buffer the caller
    /// owns, for a key whose holder wipes itself on drop: the bytes go
    /// straight into the holder rather than first into a plain array that
    /// nothing wipes.
    pub(crate) fn expand_purpose_into(
        &self,
        purpose: KeyPurpose,
        epoch: u64,
        derived: &mut [u8],
    ) -> Result<(), CryptoError> {
        let hk = Hkdf::<Sha256>::new(Some(PURPOSE_DERIVE_SALT), &self.root_key);
        let mut info = purpose.domain_separator();
        info.extend_from_slice(&epoch.to_be_bytes());
        hk.expand(&info, derived)?;
        Ok(())
    }

    /// The seed of this epoch's tx-io KEM key pair: the secret key in its
    /// compact form. Holders expand it with `TxKem::keypair_from_seed`.
    pub fn get_tx_io_sk(&self, epoch: u64) -> Result<TxIoSeed, CryptoError> {
        let mut seed = TxIoSeed([0u8; TxIoSeed::LEN]);
        self.expand_purpose_into(KeyPurpose::TxIo, epoch, &mut seed.0)?;
        Ok(seed)
    }

    /// Retrieves the encapsulation (public) key corresponding to the TxIo
    /// secret key.
    pub fn get_tx_io_pk(&self, epoch: u64) -> Result<Vec<u8>, CryptoError> {
        let (_, public_key) = TxKem::keypair_from_seed(self.get_tx_io_sk(epoch)?.as_bytes())?;
        Ok(public_key)
    }

    /// Derives the 64 bytes of HKDF input key material that seed the RNG
    /// precompile (0x64). The precompile re-derives from them on every call,
    /// so these bytes are consensus for the network's lifetime.
    pub fn get_rng_ikm(&self, epoch: u64) -> Result<seismic_crypto::RngIkm, CryptoError> {
        Ok(seismic_crypto::RngIkm::from_bytes(
            self.expand_purpose(KeyPurpose::RngPrecompile, epoch)?,
        ))
    }

    /// Retrieves the AES-256-GCM encryption key used for snapshot operations.
    pub fn get_snapshot_key(
        &self,
        epoch: u64,
    ) -> Result<aes_gcm::Key<aes_gcm::Aes256Gcm>, CryptoError> {
        let key: [u8; 32] = self.expand_purpose(KeyPurpose::Snapshot, epoch)?;
        Ok(key.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excessive_expansion_returns_the_backend_error() {
        let custodian = Custodian::new([23; 32]);
        let mut bytes = [0; 255 * 32 + 1];
        let result = custodian.expand_purpose_into(KeyPurpose::TxIo, 0, &mut bytes);
        assert!(matches!(result, Err(CryptoError::KeyDerivation(_))));
    }

    #[test]
    fn kem_seed_is_separate_from_the_previous_tx_io_secret() {
        let root = [23; 32];
        let epoch = 7u64;
        let mut info = b"seismic-purpose-tx-io".to_vec();
        info.extend_from_slice(&epoch.to_be_bytes());
        let mut old = [0; 32];
        Hkdf::<Sha256>::new(Some(PURPOSE_DERIVE_SALT), &root)
            .expand(&info, &mut old)
            .unwrap();
        let seed = Custodian::new(root).get_tx_io_sk(epoch).unwrap();
        assert_ne!(old.as_slice(), &seed.as_bytes()[..32]);
    }

    #[test]
    fn tx_io_seed_debug_is_redacted_and_eq_compares_every_byte() {
        let custodian = Custodian::new([23; 32]);
        let seed = custodian.get_tx_io_sk(0).unwrap();
        assert_eq!(format!("{seed:?}"), "TxIoSeed(<redacted>)");

        assert_eq!(seed, custodian.get_tx_io_sk(0).unwrap());
        assert_ne!(seed, custodian.get_tx_io_sk(1).unwrap());
        let mut last_byte_flipped = custodian.get_tx_io_sk(0).unwrap();
        last_byte_flipped.0[TxIoSeed::LEN - 1] ^= 1;
        assert_ne!(seed, last_byte_flipped);
    }
}
