use super::*;

#[test]
fn moving_a_decapsulation_key_preserves_its_zeroizing_allocation() {
    let (key, _) = MlKem768::keypair_from_seed(&[7; 64]).unwrap();
    let allocation = key.0.as_ptr();
    let mut owner = Box::new(key);
    assert_eq!(allocation, owner.0.as_ptr());
    owner.zeroize();
    assert!(owner.0.iter().all(|byte| *byte == 0));
}
