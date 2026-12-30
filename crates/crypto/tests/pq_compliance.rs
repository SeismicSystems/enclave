//! FIPS 204 (ML-DSA-65) and FIPS 203 (ML-KEM-768) compliance, canonicality, and
//! cross-implementation differential tests for `seismic_crypto::pq`.
//!
//! Covers:
//! - NIST ACVP FIPS 204 ML-DSA-65 KeyGen vectors and empty-context domain separation.
//! - C2SP Wycheproof ML-DSA-65 isolating canonicality and norm-boundary vectors
//!   (non-canonical hints, hint padding/overread, and exact `gamma1 - beta` z-norm bounds).
//! - Cross-implementation interoperability with `@noble/post-quantum@0.7.1` (the TypeScript
//!   backend pinned in `seismic-viem`) for both ML-DSA-65 and ML-KEM-768.
//! - FIPS 203 §7.2 ML-KEM-768 encapsulation-key modulus boundary checks (`coeff >= 3329`).
//! - FIPS 203 §7.3 ML-KEM-768 exact implicit rejection (`J(z || c) = SHAKE256(z || c, 32)`),
//!   verifying that the AWS-LC deterministic keygen FFI preserves the `seed = d || z` layout.

use seismic_crypto::pq::{Kem, MlDsa65, MlKem768, SignatureScheme};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcvpVectors {
    key_gen: Vec<AcvpKeyGen>,
    sig_ver_non_empty_context: Vec<AcvpSigVer>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcvpKeyGen {
    tc_id: u64,
    seed_hex: String,
    expected_pk_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcvpSigVer {
    tc_id: u64,
    pk_hex: String,
    message_hex: String,
    ctx_hex: String,
    sig_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WycheproofFile {
    tests: Vec<WycheproofTest>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WycheproofTest {
    upstream_tc_id: u64,
    comment: String,
    public_key_hex: String,
    message_hex: String,
    ctx_hex: String,
    sig_hex: String,
    expected_valid: bool,
    flags: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CrossImplFixture {
    ml_dsa_65: CrossImplDsa,
    ml_kem_768: CrossImplKem,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CrossImplDsa {
    seed_hex: String,
    public_key_hex: String,
    message_hex: String,
    signature_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CrossImplKem {
    seed_hex: String,
    encapsulation_key_hex: String,
    ciphertext_hex: String,
    shared_secret_hex: String,
    implicit_rejections: Vec<ImplicitRejectionCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImplicitRejectionCase {
    flip_offset: usize,
    tampered_ciphertext_hex: String,
    expected_shared_secret_hex: String,
}

fn decode_hex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex in test vector")
}

#[test]
fn ml_dsa_65_matches_nist_acvp_keygen_vectors() {
    let acvp: AcvpVectors = serde_json::from_str(include_str!("pq_vectors/ml_dsa_65_acvp.json"))
        .expect("valid ACVP JSON");
    assert!(!acvp.key_gen.is_empty());

    for tc in &acvp.key_gen {
        let seed: [u8; 32] = decode_hex(&tc.seed_hex)
            .try_into()
            .expect("32-byte ML-DSA seed");
        let expected_pk = decode_hex(&tc.expected_pk_hex);
        let sk = MlDsa65::signing_key_from_seed(&seed);
        assert_eq!(
            MlDsa65::public_key(&sk),
            expected_pk,
            "NIST ACVP ML-DSA-65 KeyGen mismatch on tcId {}",
            tc.tc_id
        );
    }
}

#[test]
fn ml_dsa_65_rejects_non_empty_context_acvp_signatures() {
    let acvp: AcvpVectors = serde_json::from_str(include_str!("pq_vectors/ml_dsa_65_acvp.json"))
        .expect("valid ACVP JSON");
    assert!(!acvp.sig_ver_non_empty_context.is_empty());

    for tc in &acvp.sig_ver_non_empty_context {
        assert!(
            !tc.ctx_hex.is_empty(),
            "expected non-empty context on tcId {}",
            tc.tc_id
        );
        let pk = decode_hex(&tc.pk_hex);
        let msg = decode_hex(&tc.message_hex);
        let sig = decode_hex(&tc.sig_hex);
        assert!(
            !MlDsa65::verify(&pk, &msg, &sig),
            "empty-context MlDsa65::verify must reject non-empty-context ACVP tcId {}",
            tc.tc_id
        );
    }
}

#[test]
fn ml_dsa_65_wycheproof_canonicality_and_norm_bounds() {
    let wp: WycheproofFile =
        serde_json::from_str(include_str!("pq_vectors/ml_dsa_65_wycheproof.json"))
            .expect("valid Wycheproof JSON");
    assert_eq!(wp.tests.len(), 14);

    for tc in &wp.tests {
        assert!(
            tc.ctx_hex.is_empty(),
            "expected empty context on Wycheproof tcId {}",
            tc.upstream_tc_id
        );
        let pk = decode_hex(&tc.public_key_hex);
        let msg = decode_hex(&tc.message_hex);
        let sig = decode_hex(&tc.sig_hex);
        let valid = MlDsa65::verify(&pk, &msg, &sig);
        assert_eq!(
            valid, tc.expected_valid,
            "Wycheproof ML-DSA-65 mismatch on tcId {} ({}, flags: {:?})",
            tc.upstream_tc_id, tc.comment, tc.flags
        );
    }
}

#[test]
fn ml_dsa_65_cross_impl_matches_noble_post_quantum() {
    let fixture: CrossImplFixture =
        serde_json::from_str(include_str!("pq_vectors/cross_impl_noble_0_7_1.json"))
            .expect("valid cross-impl fixture");

    let seed: [u8; 32] = decode_hex(&fixture.ml_dsa_65.seed_hex)
        .try_into()
        .expect("32-byte seed");
    let expected_pk = decode_hex(&fixture.ml_dsa_65.public_key_hex);
    let msg = decode_hex(&fixture.ml_dsa_65.message_hex);
    let noble_sig = decode_hex(&fixture.ml_dsa_65.signature_hex);

    let sk = MlDsa65::signing_key_from_seed(&seed);
    let pk = MlDsa65::public_key(&sk);
    assert_eq!(
        pk, expected_pk,
        "ML-DSA-65 keygen diverged from @noble/post-quantum"
    );
    assert!(
        MlDsa65::verify(&pk, &msg, &noble_sig),
        "aws-lc-rs rejected valid @noble/post-quantum ML-DSA-65 signature"
    );

    // Reject all-zero and all-0xFF keys/signatures of exact wire width.
    let zero_pk = vec![0u8; MlDsa65::PUBLIC_KEY_LEN];
    let ff_pk = vec![0xffu8; MlDsa65::PUBLIC_KEY_LEN];
    let zero_sig = vec![0u8; MlDsa65::SIGNATURE_LEN];
    let ff_sig = vec![0xffu8; MlDsa65::SIGNATURE_LEN];
    assert!(!MlDsa65::verify(&zero_pk, &msg, &noble_sig));
    assert!(!MlDsa65::verify(&ff_pk, &msg, &noble_sig));
    assert!(!MlDsa65::verify(&pk, &msg, &zero_sig));
    assert!(!MlDsa65::verify(&pk, &msg, &ff_sig));
}

#[test]
fn ml_kem_768_cross_impl_and_exact_implicit_rejection() {
    let fixture: CrossImplFixture =
        serde_json::from_str(include_str!("pq_vectors/cross_impl_noble_0_7_1.json"))
            .expect("valid cross-impl fixture");

    let seed: [u8; 64] = decode_hex(&fixture.ml_kem_768.seed_hex)
        .try_into()
        .expect("64-byte ML-KEM seed");
    let expected_ek = decode_hex(&fixture.ml_kem_768.encapsulation_key_hex);
    let ct = decode_hex(&fixture.ml_kem_768.ciphertext_hex);
    let expected_ss: [u8; 32] = decode_hex(&fixture.ml_kem_768.shared_secret_hex)
        .try_into()
        .expect("32-byte shared secret");

    let (dk, ek) = MlKem768::keypair_from_seed(&seed);
    assert_eq!(
        ek, expected_ek,
        "deterministic ML-KEM-768 FFI keygen diverged from FIPS 203 / @noble/post-quantum"
    );

    let ss = MlKem768::decapsulate(&dk, &ct).expect("decapsulate @noble ciphertext");
    assert_eq!(ss.as_bytes(), &expected_ss);

    // FIPS 203 §7.3 implicit rejection: tampered ciphertexts must deterministically
    // yield J(z || c) = SHAKE256(z || c, 32), matching @noble/post-quantum byte-for-byte.
    let mut seen_secrets = Vec::new();
    for case in &fixture.ml_kem_768.implicit_rejections {
        let tampered_ct = decode_hex(&case.tampered_ciphertext_hex);
        let expected_ir: [u8; 32] = decode_hex(&case.expected_shared_secret_hex)
            .try_into()
            .expect("32-byte implicit rejection secret");

        let ir_first = MlKem768::decapsulate(&dk, &tampered_ct)
            .expect("implicit rejection returns Ok(SharedSecret)");
        let ir_second =
            MlKem768::decapsulate(&dk, &tampered_ct).expect("implicit rejection is deterministic");
        assert_eq!(ir_first, ir_second);
        assert_eq!(
            ir_first.as_bytes(),
            &expected_ir,
            "implicit rejection J(z || c) mismatch for bit flip at offset {}",
            case.flip_offset
        );
        assert_ne!(ir_first.as_bytes(), &expected_ss);
        assert!(
            !seen_secrets.contains(ir_first.as_bytes()),
            "distinct tampered ciphertexts must produce distinct implicit-rejection secrets"
        );
        seen_secrets.push(*ir_first.as_bytes());
    }
}

#[test]
fn ml_kem_768_rejects_non_canonical_encapsulation_key_coefficients() {
    // FIPS 203 §7.2: every 12-bit coefficient in t_hat (first 1152 bytes = 384 pairs)
    // must be strictly less than q = 3329.
    const Q: u16 = 3329;
    let (_, valid_ek) = MlKem768::keypair_from_seed(&[0x42u8; 64]);

    for &(pair_idx, bad_coeff) in &[
        (0usize, Q),
        (0, Q + 1),
        (0, 4095),
        (191, Q),
        (383, Q),
        (383, 4095),
    ] {
        for is_odd in [false, true] {
            let mut bad_ek = valid_ek.clone();
            let off = pair_idx * 3;
            let c0 = u16::from(bad_ek[off]) | (u16::from(bad_ek[off + 1] & 0x0f) << 8);
            let c1 = u16::from(bad_ek[off + 1] >> 4) | (u16::from(bad_ek[off + 2]) << 4);
            let (nc0, nc1) = if is_odd {
                (c0, bad_coeff)
            } else {
                (bad_coeff, c1)
            };
            bad_ek[off] = (nc0 & 0xff) as u8;
            bad_ek[off + 1] = ((nc0 >> 8) as u8 & 0x0f) | (((nc1 & 0x0f) as u8) << 4);
            bad_ek[off + 2] = (nc1 >> 4) as u8;

            assert!(
                MlKem768::encapsulate(&bad_ek).is_err(),
                "ML-KEM-768 must reject non-canonical ek coefficient {bad_coeff} at pair {pair_idx} (odd={is_odd})"
            );
        }
    }
}
