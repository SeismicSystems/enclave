//! The encrypted root-key bootstrap.
//!
//! A booting node whose candidate the manifest does not pin (the
//! *requester*, side `b` in the binding helpers) needs the network root key.
//! A node that already holds it (the *responder*, side `a`) returns it
//! AEAD-wrapped to the requester's attested ephemeral key.
//! The exchange is a one-round handshake, both halves attested and bound to the
//! same `network_id = H(network-manifest.json)`:
//!
//! ```text
//!   requester                                            responder
//!   ---------                                            ---------
//!   generate a one-use ML-KEM key pair and nonce
//!   quote the network ID, nonce and encapsulation key
//!   ----  RootKeyRequest { nonce_b, encapsulation_key, evidence } --->
//!                                      verify request quote and admission
//!                                      encapsulate to the quoted public key
//!                                      wrap root with request digest as AAD
//!                                      quote request digest and both ciphertexts
//!   <---  RootKeyResponse { kem_ciphertext, wrapped, evidence }  ----
//!   verify response quote against our own request
//!   decapsulate, authenticate and open the wrapped root
//! ```
//!
//! This module runs in the network-facing attestation service and owns only
//! the *evidence* side of the exchange: minting and verifying quotes over the
//! transcript bindings. Every key operation happens in the key custodian,
//! reached over its Unix socket: the requester's ephemeral secret never
//! leaves it (`CreateRootKeyBootstrapAttempt` retains it there), the
//! responder wraps there (`WrapRootKey`), and the requester unwraps and
//! installs there (`InstallRootKeyFromVerifiedBootstrapResponse`).

use anyhow::{Context, Result};
use rand::{TryRngCore as _, rngs::OsRng};
use seismic_attestation::{
    AdmissionPredicate, AttestationError, AttestationType, NetworkId,
    bindings::{
        RootKeyRequestBinding, binding64_from_digest32, root_key_request_binding,
        root_key_response_binding,
    },
    generate_evidence, verify_evidence_with_predicate,
};
use seismic_attestation_rpc::{RootKeyRequest, RootKeyResponse};
use seismic_custodian_ipc::{AdmittedOn, CustodianClient, IpcError, WrappedRootKeyBytes};

/// Requester step 1: build the request the booting node POSTs to a peer.
///
/// `encapsulation_key` is the public half of the ephemeral key the local
/// custodian retained for this bootstrap attempt
/// (`CreateRootKeyBootstrapAttempt`); the matching secret never enters this
/// process.
pub fn build_root_key_request(
    network_id: &NetworkId,
    encapsulation_key: Vec<u8>,
    attestation_type: AttestationType,
) -> Result<RootKeyRequest> {
    let mut nonce_b = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut nonce_b)
        .context("generating the root-key handshake nonce")?;

    let encapsulation_key: [u8; _] = encapsulation_key
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid custodian encapsulation key length"))?;
    let binding = root_key_request_binding(network_id, &nonce_b, &encapsulation_key);
    let evidence = generate_evidence(attestation_type, binding.binding64())
        .context("generating requester attestation evidence")?;

    Ok(RootKeyRequest {
        nonce_b,
        encapsulation_key,
        evidence,
    })
}

/// Why a responder could not answer a root-key request: one variant per step of
/// [`answer_root_key_request`], because which step failed is what says whose
/// problem the failure is. Only the first appraises the requester; the rest is
/// this responder's own machinery. Verifying the requester's evidence and
/// minting this node's own both surface an [`AttestationError`], and the step
/// they came from is the only thing that separates them.
#[derive(Debug, thiserror::Error)]
pub enum AnswerError {
    /// The requester's evidence failed verification, or the admission predicate
    /// denied the verified guest.
    #[error("verifying requester attestation evidence: {source}")]
    VerifyRequester {
        #[source]
        source: AttestationError,
    },
    /// The requester was admitted on the founding policy, and this custodian
    /// does not honor it: it did not mint `root_key`, or it has seen the chain
    /// past genesis. Only the minting custodian admits on it.
    #[error("admitted on the founding policy, which the custodian has retired")]
    FoundingPolicyRetired,
    /// The custodian would not wrap the root key.
    #[error("wrapping root key for peer: {source}")]
    WrapRootKey {
        #[source]
        source: IpcError,
    },
    #[error("custodian returned a malformed wrapped root-key response")]
    MalformedWrap,
    /// This responder could not attest its own half of the exchange.
    #[error("generating responder attestation evidence: {source}")]
    GenerateResponderEvidence {
        #[source]
        source: AttestationError,
    },
}

/// Responder step: verify the requester's evidence, have the custodian wrap
/// the root key for it, and attest the response.
///
/// The root key itself never appears here: only the custodian touches it, and
/// only to wrap it once the requester's evidence has verified. `admission` is
/// the responder's appraisal of the requester's verified measurements (the
/// requester must be running an admitted image — in production, registry
/// membership; see [`crate::admission`]). `network_id` is the responder's own
/// — verification recomputes the requester's binding from it, so a quote for a
/// different network fails the binding check.
pub async fn answer_root_key_request(
    request: &RootKeyRequest,
    network_id: &NetworkId,
    custodian: &mut CustodianClient,
    admission: &impl AdmissionPredicate<Admitted = AdmittedOn>,
    attestation_type: AttestationType,
) -> Result<RootKeyResponse, AnswerError> {
    // 1. Verify the requester's quote and appraise its measurements,
    //    recomputing the expected binding from *our* network_id + the
    //    request's claimed fields.
    let expected =
        root_key_request_binding(network_id, &request.nonce_b, &request.encapsulation_key);
    let (_, admitted_on) =
        verify_evidence_with_predicate(request.evidence.clone(), expected.binding64(), admission)
            .await
            .map_err(|source| AnswerError::VerifyRequester { source })?;

    // 2. Verification succeeded: authorize the custodian to wrap the root key.
    let wrap = wrap_for_admitted_requester(
        custodian,
        admitted_on,
        expected,
        request.encapsulation_key.to_vec(),
    )
    .await?;
    let kem_ciphertext: [u8; _] = wrap
        .kem_ciphertext
        .try_into()
        .map_err(|_| AnswerError::MalformedWrap)?;
    let wrapped: [u8; _] = wrap
        .wrapped
        .try_into()
        .map_err(|_| AnswerError::MalformedWrap)?;

    // 3. Commit to the verified request and both ciphertexts.
    let binding = root_key_response_binding(&expected, &kem_ciphertext, &wrapped);
    let evidence = generate_evidence(attestation_type, binding64_from_digest32(binding))
        .map_err(|source| AnswerError::GenerateResponderEvidence { source })?;

    Ok(RootKeyResponse {
        kem_ciphertext,
        wrapped,
        evidence,
    })
}

/// Have the custodian wrap the root key to an admitted requester's attested
/// ephemeral key, with the verified request binding as the AEAD AAD. Calling
/// `WrapRootKey` *is* the authorization assertion — the custodian's ACL
/// confines it to this service.
///
/// Which policy admitted the requester travels with the wrap, because the
/// custodian has the final say on the founding policy.
pub(crate) async fn wrap_for_admitted_requester(
    custodian: &mut CustodianClient,
    admitted_on: AdmittedOn,
    request_binding: RootKeyRequestBinding,
    encapsulation_key: Vec<u8>,
) -> Result<WrappedRootKeyBytes, AnswerError> {
    custodian
        .wrap_root_key(request_binding.into_bytes(), encapsulation_key, admitted_on)
        .await
        .map_err(|source| match source {
            IpcError::FoundingPolicyRetired => AnswerError::FoundingPolicyRetired,
            source => AnswerError::WrapRootKey { source },
        })
}

/// Requester step 2: verify the responder's evidence over the response
/// transcript.
///
/// `request` is the matching request (we re-derive bindings from it rather
/// than trusting the response to echo them). `admission` is the requester's
/// appraisal of the responder's verified measurements. Returns the
/// request-transcript binding, recomputed from our own copies of the request
/// fields — the AEAD AAD the custodian needs to open the wrapped key on
/// install. The wrapped key stays sealed through this function: only the
/// custodian, holding the attempt's ephemeral secret, can open it.
pub async fn verify_root_key_response(
    response: &RootKeyResponse,
    request: &RootKeyRequest,
    network_id: &NetworkId,
    admission: &impl AdmissionPredicate<Admitted = ()>,
) -> Result<RootKeyRequestBinding> {
    let request_binding =
        root_key_request_binding(network_id, &request.nonce_b, &request.encapsulation_key);
    let expected = root_key_response_binding(
        &request_binding,
        &response.kem_ciphertext,
        &response.wrapped,
    );
    verify_evidence_with_predicate(
        response.evidence.clone(),
        binding64_from_digest32(expected),
        admission,
    )
    .await
    .context("verifying responder attestation evidence")?;

    Ok(request_binding)
}
