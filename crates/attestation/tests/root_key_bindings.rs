use seismic_attestation::{
    NetworkId,
    bindings::{BootstrapPublicKey, root_key_request_binding, root_key_response_binding},
};

#[test]
fn response_commits_to_the_full_request_and_ciphertext_boundaries() {
    let net = NetworkId::from_bytes([1; 32]);
    let nonce = [2; 32];
    let a = BootstrapPublicKey::from([3; BootstrapPublicKey::LEN]);
    let b = BootstrapPublicKey::from([4; BootstrapPublicKey::LEN]);
    let request = root_key_request_binding(&net, &nonce, &a);
    let response = root_key_response_binding(&request, b"abcd", b"ef");
    for other in [
        root_key_request_binding(&net, &nonce, &b),
        root_key_request_binding(&net, &[3; 32], &a),
        root_key_request_binding(&NetworkId::from_bytes([4; 32]), &nonce, &a),
    ] {
        assert_ne!(response, root_key_response_binding(&other, b"abcd", b"ef"));
    }
    assert_ne!(
        response,
        root_key_response_binding(&request, b"abc", b"def")
    );
}
