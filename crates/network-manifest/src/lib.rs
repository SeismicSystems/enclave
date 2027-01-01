//! Schema for `network-manifest.json` and derivation of the [`NetworkId`]
//! that every transcript binding consumes.
//!
//! This crate is deliberately dependency-light (serde + sha2): parsing the
//! manifest and deriving `network_id` must be possible without the
//! attestation stack — in the boot binary (tdx-init) and in deploy-side
//! manifest tooling. Consumers that also verify evidence depend on
//! `seismic-attestation`, which builds on this crate and re-exports it.
//!
//! The manifest is the deploy-time artifact that defines a network's identity:
//! `network_id = SHA-256(exact file bytes)`. The file travels as opaque bytes
//! through every hop (deploy artifact → node.toml embed → tdx-init → network-manifest.json).
//! Consumers hash the bytes they read themselves rather than trusting a precomputed id.
//!
//! This crate deliberately implements `Deserialize` only. The manifest's sole
//! emitter is the `seismic-manifest` crate (`crates/manifest`), which
//! deploy tooling links; nothing on the node side may
//! parse-and-re-serialize the file, because any re-rendering risks changing the
//! bytes and therefore the `network_id`. The emitter renders deterministically
//! (2-space indent, key-sorted, single trailing newline); the parser accepts
//! any key order — ordering matters only because the bytes are hashed.

mod archive;
pub use archive::{ArchivedNetworkManifestV1, ArchivedTxIoPublicKey};
pub use seismic_key_types::TxIoPublicKey;
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use std::fmt;
use thiserror::Error;

/// A network's identity: SHA-256 of the exact bytes of its
/// `network-manifest.json`.
///
/// Note that we don't serialize before hashing on purpose. We want the
/// artifact itself to be the identity, not its values. This is similar to
/// git objects, OCI digests, and other content-addressed objects. The manifest
/// has a single emitter and travels verbatim, so any holder of the bytes
/// derives the id with no schema and no canonical-JSON spec that every
/// language must reimplement bit-identically, and there is no canonicalizer
/// whose bugs could silently give two differing documents one id. The flip
/// side is intended: any byte change, even a reformat, names a different
/// network and fails loudly at the first binding check.
///
/// Transcript form is the raw 32 bytes ([`NetworkId::as_bytes`]).
/// Presentation form is lowercase 0x-hex ([`fmt::Display`]).
/// Equivalently: `sha256sum network-manifest.json`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct NetworkId([u8; 32]);

impl NetworkId {
    /// Derive the id from manifest file bytes. Hash the same bytes you parse.
    pub fn from_manifest_bytes(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// Wrap an already-computed id (e.g. received in an addendum or test vector).
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for NetworkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex::encode(self.0))
    }
}

impl fmt::Debug for NetworkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NetworkId({self})")
    }
}

/// Parsed `network-manifest.json` (schema v1).
///
/// A network's identity must be unique at every layer where signatures or
/// transcripts could leak across chains, and the manifest carries one
/// separator per layer:
///
/// - `eth.chain_id` — kills transaction replay (EIP-155): a tx signed for one
///   network is invalid on another.
/// - `summit.genesis_config_digest` (via `network_id`) — kills
///   attestation-transcript replay: quotes and root-key handshake bindings
///   from one network can't verify on a clone deployment. The digest covers
///   the validator pubkeys harvested during that founding, so two foundings
///   cannot share one — distinct deployments get distinct `network_id`s by
///   construction, with no authored nonce needed.
/// - `summit.namespace` — kills BLS consensus-signature replay: without a
///   distinct signing domain, a validator key active on two chains (cloned
///   devnets, a fork) produces votes valid on both — manufactured
///   equivocation.
///
/// Only `summit.genesis_config_digest` differs between clone deployments for
/// free; operators must vary `eth.chain_id` and `summit.namespace` too for the
/// other two layers to hold.
///
/// Parsing is strict: unknown keys are rejected, so two verifiers can never
/// disagree on field semantics. Until a permanent network pins a v1 manifest,
/// v1 changes in place; after that, new fields require `manifest_version = 2`
/// and a `NetworkManifestV2` type. Strictness is about semantics only —
/// `network_id` hashes raw bytes, so an unknown field could never silently
/// change the id.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(bound(deserialize = "K: ManifestKey"))]
pub struct NetworkManifestV1<K = TxIoPublicKey> {
    pub manifest_version: u64,
    /// Human label; intentionally part of the hash (intent is identity).
    pub name: String,
    pub eth: EthManifest,
    pub summit: SummitManifest,
    pub measurements: MeasurementsManifest,
    /// The pin on `root_key`: `tx_io_pk@0`, the tx-io public key that the
    /// root key this network was founded with derives at epoch 0.
    ///
    /// Every founding box mints a candidate `root_key` before the manifest
    /// exists, and the harvest quotes each candidate's `tx_io_pk@0`; assemble
    /// pins one here, so `network_id` commits to the network's key. A
    /// custodian keeps its candidate only if it derives this key, and installs
    /// a fetched `root_key` only if it does. A client that pins `network_id`
    /// reads the key it encrypts to from here.
    ///
    /// It is the founding key, never "the current key": later epochs and root
    /// versions are anchored elsewhere.
    ///
    /// Reject wrong-width pins before any founder can discard its candidate.
    #[serde(deserialize_with = "hex_tx_io_pk")]
    pub founding_tx_io_pk: K,
}

/// Execution-layer (reth) identity.
///
/// Both fields are needed: `genesis_hash` covers the header (state root,
/// alloc) but not `config.chainId`, which lives outside the header — so the
/// chain id is an independent commitment, not derivable from the hash.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EthManifest {
    /// Must equal `config.chainId` inside the reth genesis JSON (deploy-time
    /// cross-artifact validation; not checked here).
    pub chain_id: u64,
    /// `keccak(rlp(header(reth-genesis.json)))`; commits to the full genesis
    /// alloc including `MeasurementRegistry` initial measurements.
    #[serde(deserialize_with = "hex_32")]
    pub genesis_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SummitManifest {
    /// Summit's own `config_digest` of the complete founding `genesis.toml`:
    /// SHA-256 over summit's domain-prefixed SSZ serialization, computed by
    /// `summit genesis digest <file>`. Covers the consensus parameters plus
    /// every validator's ed25519 node pubkey, BLS consensus pubkey, and
    /// withdrawal credentials; excludes `ip_address` (summit annotates it
    /// "network topology, not consensus identity"), so refreshing a
    /// delivered IP never changes `network_id`. It is also the value summit
    /// derives `chain_domain` from, so live nodes already enforce agreement
    /// on everything it covers.
    #[serde(deserialize_with = "hex_32")]
    pub genesis_config_digest: [u8; 32],
    /// BLS signature domain separator; duplicated from the genesis so
    /// verifiers don't need to parse TOML.
    pub namespace: String,
}

/// The TEE admission policy: which measurements may join, and who decides.
///
/// The same measurement set exists in two representations: the bootstrap
/// artifact pinned by `bootstrap_policy_hash` (the deploy tools' source,
/// readable before any chain exists) and `MeasurementRegistry` genesis storage
/// (the responder's source). Their consistency at genesis is a deploy-time
/// validation; afterwards the contract carries the live policy while the
/// artifact stays frozen.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasurementsManifest {
    /// SHA-256 of the measurement-policy artifact bytes, eg:
    /// <https://github.com/flashbots/attested-tls/blob/f3b47739d17650a9489c8707cd94d0e80751ec40/crates/attestation/test-assets/measurements.json>
    /// Produced by seismic-images' `make measure`, and lands under `build/measurements.json`.
    /// `seismic-attestation`'s `SeismicMeasurementPolicy` parses this file.
    ///
    /// Pins the *bootstrap* policy only — the measurement set in force at
    /// genesis, frozen forever by this hash. Post-genesis additions and
    /// deprecations happen on-chain in `registry`; read the contract, not
    /// this artifact, for the current allowlist.
    #[serde(deserialize_with = "hex_32")]
    pub bootstrap_policy_hash: [u8; 32],
    /// Address of the measurement registry (`MeasurementRegistry.sol`): the
    /// allowlist new Seismic nodes are checked against (`isAccepted()`).
    /// Duplicated from the genesis alloc for verifiers that don't hold the
    /// genesis file, and also exposed as
    /// `seismic_measurement_registry_client::MEASUREMENT_REGISTRY_ADDRESS`.
    /// This is the *live* policy, updated on-chain over the network's
    /// lifetime — `bootstrap_policy_hash` freezes only the genesis-time set.
    ///
    /// Named by role, not by contract class name, so the hashed artifact
    /// schema survives a contract rename. Who may mutate the registry is
    /// registry state (`admin()`), not a manifest field: the genesis admin is
    /// committed through `eth.genesis_hash`, and the role can move on-chain
    /// without changing the network's identity.
    #[serde(deserialize_with = "hex_20")]
    pub registry: [u8; 20],
}

impl NetworkManifestV1 {
    /// The `manifest_version` value this schema corresponds to.
    pub const VERSION: u64 = 1;

    /// Strictly parse manifest bytes against the v1 schema.
    ///
    /// Callers that also need the `network_id` must derive it from the same
    /// bytes via [`NetworkId::from_manifest_bytes`] — never from a
    /// re-serialization of the parsed value.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ManifestError> {
        Self::parse(bytes)
    }

    /// Read historical deployments for offline replay. Node configuration
    /// always calls `from_json_bytes`, which only produces a current pin.
    pub fn from_archived_json_bytes(
        bytes: &[u8],
    ) -> Result<ArchivedNetworkManifestV1, ManifestError> {
        Self::parse(bytes)
    }

    fn parse<K: ManifestKey>(bytes: &[u8]) -> Result<NetworkManifestV1<K>, ManifestError> {
        // Probe the version before the strict parse: a future-version manifest
        // carries fields this schema doesn't know, and "unsupported
        // manifest_version 2" is the actionable error, not "unknown field".
        #[derive(Deserialize)]
        struct VersionProbe {
            manifest_version: u64,
        }
        let probe: VersionProbe = serde_json::from_slice(bytes)?;
        if probe.manifest_version != Self::VERSION {
            return Err(ManifestError::UnsupportedVersion {
                found: probe.manifest_version,
            });
        }
        Ok(serde_json::from_slice(bytes)?)
    }
}

#[derive(Debug, Error)]
pub enum ManifestError {
    /// The serde error is the source, not part of the message: every
    /// consumer renders the chain, which would otherwise print it twice.
    #[error(
        "manifest does not match schema v{version}",
        version = NetworkManifestV1::VERSION
    )]
    Json(#[from] serde_json::Error),
    #[error(
        "unsupported manifest_version {found}; this parser implements v{}",
        NetworkManifestV1::VERSION
    )]
    UnsupportedVersion { found: u64 },
}

fn hex_32<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
    decode_fixed_hex(deserializer)
}

fn hex_20<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 20], D::Error> {
    decode_fixed_hex(deserializer)
}

trait ManifestKey: Sized {
    fn decode(digits: &str) -> Result<Self, String>;
}

impl ManifestKey for TxIoPublicKey {
    fn decode(digits: &str) -> Result<Self, String> {
        current_key(digits)
    }
}

impl ManifestKey for ArchivedTxIoPublicKey {
    fn decode(digits: &str) -> Result<Self, String> {
        Self::from_hex(digits)
    }
}

fn hex_tx_io_pk<'de, D: Deserializer<'de>, K: ManifestKey>(deserializer: D) -> Result<K, D::Error> {
    let s = String::deserialize(deserializer)?;
    let digits = s
        .strip_prefix("0x")
        .ok_or_else(|| serde::de::Error::custom("founding_tx_io_pk must be 0x-prefixed hex"))?;
    K::decode(digits).map_err(serde::de::Error::custom)
}

fn current_key(digits: &str) -> Result<TxIoPublicKey, String> {
    if digits.len() != 2 * TxIoPublicKey::LEN {
        return Err(format!(
            "founding_tx_io_pk must be {} bytes ({} hex digits), got {} hex digits",
            TxIoPublicKey::LEN,
            2 * TxIoPublicKey::LEN,
            digits.len()
        ));
    }
    let mut key = [0; TxIoPublicKey::LEN];
    hex::decode_to_slice(digits, &mut key)
        .map_err(|err| format!("invalid founding_tx_io_pk: {err}"))?;
    Ok(key.into())
}

fn decode_fixed_hex<'de, D: Deserializer<'de>, const N: usize>(
    deserializer: D,
) -> Result<[u8; N], D::Error> {
    let s = String::deserialize(deserializer)?;
    let digits = s.strip_prefix("0x").ok_or_else(|| {
        serde::de::Error::custom(format!("expected 0x-prefixed hex string, got {s:?}"))
    })?;
    let mut bytes = [0u8; N];
    hex::decode_to_slice(digits, &mut bytes).map_err(|err| {
        serde::de::Error::custom(format!("expected {N}-byte hex string, got {s:?}: {err}"))
    })?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rendered by the canonical emitter (`crates/manifest`, whose
    /// round-trip test holds `parse → render` to these exact bytes): 2-space
    /// indent, key-sorted, single trailing newline. Key order is irrelevant
    /// to the parser but is part of the hashed bytes; regenerate the pinned
    /// `network_id` below whenever the fixture changes.
    const FIXTURE: &[u8] = include_bytes!("../fixtures/network-manifest-v1.json");

    #[test]
    fn parses_v1_fixture_and_derives_network_id() {
        let manifest = NetworkManifestV1::from_json_bytes(FIXTURE).unwrap();

        assert_eq!(manifest.manifest_version, 1);
        assert_eq!(manifest.name, "seismic-devnet-3");
        assert_eq!(manifest.eth.chain_id, 5124);
        assert_eq!(
            hex::encode(manifest.eth.genesis_hash),
            "78ab9057bb67f95a6182969c5d755ac02802c98c0d2f0d8daeb52f4bddc60be5"
        );
        assert_eq!(manifest.summit.genesis_config_digest, [0xBB; 32]);
        assert_eq!(manifest.summit.namespace, "seismic-devnet-3");
        assert_eq!(manifest.measurements.bootstrap_policy_hash, [0xCC; 32]);
        assert_eq!(
            hex::encode(manifest.measurements.registry),
            "1000000000000000000000000000000000000001"
        );
        // The key itself is long; pinned by its SHA-256.
        assert_eq!(
            hex::encode(Sha256::digest(&manifest.founding_tx_io_pk)),
            "214b4332a08256933cc491c4c409ec51ec6119e74ff7b691799b65cc3f765ad7"
        );

        // Stable vector: sha256sum of the fixture file. Display is the
        // presentation form (lowercase 0x-hex).
        let network_id = NetworkId::from_manifest_bytes(FIXTURE);
        assert_eq!(
            network_id.to_string(),
            "0xc596a003ca0cc8bcb9a1e2cccfc6df75d7dd9dd70914fa604548983e053891dc"
        );
    }

    // The byte-exactness rule: network_id is a hash of bytes, not of parsed
    // content, so a cosmetic edit (trailing newline) is a different network.
    #[test]
    fn network_id_is_over_raw_bytes_not_parsed_content() {
        let mut edited = FIXTURE.to_vec();
        edited.push(b'\n');
        assert_eq!(
            NetworkManifestV1::from_json_bytes(&edited).unwrap(),
            NetworkManifestV1::from_json_bytes(FIXTURE).unwrap()
        );
        assert_ne!(
            NetworkId::from_manifest_bytes(&edited),
            NetworkId::from_manifest_bytes(FIXTURE)
        );
    }

    /// Parse the fixture after applying `mutate` to its JSON value.
    fn parse_mutated(
        mutate: impl FnOnce(&mut serde_json::Value),
    ) -> Result<NetworkManifestV1, ManifestError> {
        let mut value: serde_json::Value = serde_json::from_slice(FIXTURE).unwrap();
        mutate(&mut value);
        NetworkManifestV1::from_json_bytes(&serde_json::to_vec(&value).unwrap())
    }

    #[test]
    fn rejects_unknown_fields() {
        let result = parse_mutated(|v| v["genesis_node"] = true.into());
        assert!(matches!(result, Err(ManifestError::Json(_))));
    }

    #[test]
    fn requires_the_founding_tx_io_pk() {
        let result = parse_mutated(|v| {
            v.as_object_mut().unwrap().remove("founding_tx_io_pk");
        });
        assert!(matches!(result, Err(ManifestError::Json(_))));
    }

    #[test]
    fn rejects_a_founding_tx_io_pk_that_is_not_0x_hex() {
        let result = parse_mutated(|v| v["founding_tx_io_pk"] = "ab".repeat(33).into());
        assert!(matches!(result, Err(ManifestError::Json(_))));

        let result = parse_mutated(|v| v["founding_tx_io_pk"] = "0xabc".into());
        assert!(matches!(result, Err(ManifestError::Json(_))));
    }

    #[test]
    fn reports_unsupported_version_before_unknown_fields() {
        // A v2 manifest carries fields this schema doesn't know; the error
        // must name the version, not the first unknown field.
        let result = parse_mutated(|v| {
            v["manifest_version"] = 2.into();
            v["some_v2_field"] = "new".into();
        });
        assert!(matches!(
            result,
            Err(ManifestError::UnsupportedVersion { found: 2 })
        ));
    }

    #[test]
    fn rejects_malformed_hex_fields() {
        // wrong length for a 32-byte field
        let result = parse_mutated(|v| {
            v["summit"]["genesis_config_digest"] = format!("0x{}", "bb".repeat(31)).into()
        });
        assert!(matches!(result, Err(ManifestError::Json(_))));

        // missing 0x prefix
        let result = parse_mutated(|v| v["eth"]["genesis_hash"] = "ab".repeat(32).into());
        assert!(matches!(result, Err(ManifestError::Json(_))));

        // non-hex digits
        let result = parse_mutated(|v| {
            v["measurements"]["bootstrap_policy_hash"] = format!("0x{}", "zz".repeat(32)).into()
        });
        assert!(matches!(result, Err(ManifestError::Json(_))));
    }
}
