fn rsa_use(bits: usize, pem: &str) {
    // ruleid: rust-rsa-keygen-size
    let a = RsaPrivateKey::new(&mut rng, 2048); // message: RSA-2048
    // ruleid: rust-rsa-keygen-variable-size
    let b = rsa::RsaPrivateKey::new(&mut rng, bits); // message: RSA
    // ruleid: rust-rsa-keygen-size
    let c = Rsa::generate(4096); // message: RSA-4096
    // ruleid: rust-rsa-keygen-variable-size
    let d = openssl::rsa::Rsa::generate(bits as u32); // message: RSA
    // ruleid: rust-rsa
    let e = Rsa::private_key_from_pem(pem.as_bytes()); // message: RSA
    // ruleid: rust-rsa
    let f = RsaPublicKey::from_public_key_pem(pem); // message: RSA
    // ruleid: rust-rsa
    let g = signature::RsaKeyPair::from_pkcs8(pem.as_bytes()); // message: RSA
    // ruleid: rust-rsa
    let h = Oaep::new::<Sha256>(); // message: RSA
}
