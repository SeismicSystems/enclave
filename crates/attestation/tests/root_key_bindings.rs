use seismic_attestation::{
    NetworkId,
    bindings::{root_key_request_binding, root_key_response_binding},
};

#[test]
fn response_commits_to_the_full_request_and_ciphertext_boundaries() {
    let net = NetworkId::from_bytes([1; 32]);
    let nonce = [2; 32];
    let request = root_key_request_binding(&net, &nonce, b"key A");
    let response = root_key_response_binding(&request, b"abcd", b"ef");
    for other in [
        root_key_request_binding(&net, &nonce, b"key B"),
        root_key_request_binding(&net, &[3; 32], b"key A"),
        root_key_request_binding(&NetworkId::from_bytes([4; 32]), &nonce, b"key A"),
    ] {
        assert_ne!(response, root_key_response_binding(&other, b"abcd", b"ef"));
    }
    assert_ne!(
        response,
        root_key_response_binding(&request, b"abc", b"def")
    );
}
