fn ring_use(key: &[u8], alg: &'static digest::Algorithm) {
    // ruleid: rust-ring-algorithm
    let a = aead::UnboundKey::new(&aead::AES_256_GCM, key); // message: AES_256_GCM
    // ruleid: rust-ring-algorithm
    let b = ring::digest::digest(&ring::digest::SHA256, key); // message: SHA256
    // ruleid: rust-ring-algorithm
    let c = hmac::Key::new(hmac::HMAC_SHA384, key); // message: HMAC_SHA384
    // ruleid: rust-ring-algorithm
    let d = signature::EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, key, &rng); // message: ECDSA_P256_SHA256_ASN1_SIGNING
    // ruleid: rust-ring-algorithm
    let e = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng); // message: X25519
    // ruleid: rust-ring-algorithm
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, iterations, salt, key, &mut out); // message: PBKDF2_HMAC_SHA256
    // ruleid: rust-ring-ed25519
    let f = signature::Ed25519KeyPair::generate_pkcs8(&rng); // message: Ed25519
    // ruleid: rust-jwt-algorithm
    let g = Header::new(Algorithm::RS256); // message: RS256
    // ok: rust-ring-algorithm
    let h = digest::Context::new(alg);
}
