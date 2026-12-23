//! Purpose-specific JSON-RPC APIs for Seismic attestation evidence.
//!
//! This crate keeps attestation RPC types separate from the key-operation
//! crates, so consumers such as reth can build the key APIs without
//! platform-attestation dependencies.

use jsonrpsee::{core::RpcResult, proc_macros::rpc};
use serde::{Deserialize, Serialize};

pub use seismic_attestation::AttestationExchangeMessage;
use seismic_crypto::pq::{Kem, RootKeyKem, TxKem};

/// Network-facing attestation evidence methods.
///
/// Each method derives a purpose-specific evidence binding from its request
/// inputs and the measured service's local state, and serves one kind of
/// relying party, named in its doc.
#[rpc(client, server)]
pub trait AttestationRpc {
    /// Attest this node's tx-io public key for `epoch`, for clients
    /// authenticating the network's tx-io key before encrypting a TxSeismic
    /// to it.
    ///
    /// The service derives `tx_io_binding(own_network_id, own_tx_io_pk, epoch)`.
    #[method(name = "getTxIoAttestationEvidence")]
    async fn get_tx_io_attestation_evidence(
        &self,
        epoch: u64,
    ) -> RpcResult<TxIoAttestationResponse>;

    /// Attest this node for an operator verifying a freshly provisioned node
    /// before relying on it — publishing its address, handing it to later
    /// nodes as a bootnode, pointing tooling at it. The check protects only
    /// those operator decisions: membership in the network itself is granted
    /// by the network's own gates (the attested root-key handshake and its
    /// admission policy), never by this check.
    ///
    /// The service derives
    /// `deploy_verification_binding(own_network_id, deployment_nonce)`: the
    /// caller contributes only freshness, and the method answers one fixed
    /// question — a measured node holding the verifier's expected manifest is
    /// live at this endpoint.
    #[method(name = "getDeployVerificationEvidence")]
    async fn get_deploy_verification_evidence(
        &self,
        deployment_nonce: [u8; 32],
    ) -> RpcResult<DeployVerificationResponse>;

    /// Return the network root key wrapped to an attested booting peer.
    ///
    /// The caller is a joining node's own attestation service, acquiring the
    /// network root key it does not yet hold from an existing node. The
    /// responder verifies `request.evidence` and appraises the requester's
    /// measurements before wrapping anything; see [`RootKeyRequest`] and
    /// [`RootKeyResponse`] for the transcript each side attests.
    #[method(name = "getWrappedRootKeyV2")]
    async fn get_wrapped_root_key(&self, request: RootKeyRequest) -> RpcResult<RootKeyResponse>;
}

/// V2 requester quote over the network ID, fresh nonce and single-use ML-KEM public key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RootKeyRequest {
    pub nonce_b: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub encapsulation_key: [u8; RootKeyKem::ENCAPSULATION_KEY_LEN],
    pub evidence: AttestationExchangeMessage,
}

/// V2 responder quote over the request binding, KEM ciphertext and wrapped root key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RootKeyResponse {
    #[serde(with = "serde_bytes")]
    pub kem_ciphertext: [u8; RootKeyKem::CIPHERTEXT_LEN],
    /// AES-GCM nonce (12 bytes), encrypted root (32 bytes) and tag (16 bytes).
    #[serde(with = "serde_bytes")]
    pub wrapped: [u8; 60],
    pub evidence: AttestationExchangeMessage,
}

/// Check the key width before including the public key in founding or runtime evidence.
pub fn check_tx_io_pk_width(pk: &[u8]) -> Result<(), String> {
    let expected = TxKem::ENCAPSULATION_KEY_LEN;
    let found = pk.len();
    if found == expected {
        Ok(())
    } else {
        Err(format!(
            "tx-io public key must be {expected} bytes, found {found}"
        ))
    }
}

/// Complete evidence needed by a relying client to authenticate a tx-io key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TxIoAttestationResponse {
    /// The encapsulation key claimed by, and bound into, `evidence`.
    pub tx_io_pk: Vec<u8>,
    /// The requested tx-io key epoch.
    pub epoch: u64,
    /// Complete backend evidence envelope. The relying client must verify this
    /// itself against its expected network, key, epoch, and measurement policy.
    pub evidence: AttestationExchangeMessage,
}

/// Evidence answering an operator's deploy verification of one candidate node.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeployVerificationResponse {
    /// Complete backend evidence envelope. The verifying operator must
    /// recompute `deploy_verification_binding` from its own manifest's
    /// `network_id` and the `deployment_nonce` it sent, then verify this
    /// envelope against that binding and its measurement policy.
    pub evidence: AttestationExchangeMessage,
}
