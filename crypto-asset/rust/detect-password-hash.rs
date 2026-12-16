fn password_use<D: Digest>(pw: &[u8], salt: &[u8], params: Params, alg: Algorithm, mut out: [u8; 32]) {
    // ruleid: rust-pbkdf2-hash
    pbkdf2_hmac::<Sha256>(pw, salt, 600_000, &mut out); // message: PBKDF2-HMAC-Sha256
    // ruleid: rust-pbkdf2-hash
    pbkdf2::pbkdf2::<Hmac<Sha512>>(pw, salt, 210_000, &mut out); // message: PBKDF2-HMAC-Sha512
    // ruleid: rust-pbkdf2-variable-hash
    pbkdf2_hmac::<D>(pw, salt, 1000, &mut out); // message: PBKDF2
    // ruleid: rust-openssl-pbkdf2
    pbkdf2_hmac(pw, salt, 600_000, MessageDigest::sha256(), &mut out); // message: PBKDF2-HMAC-sha256
    // ruleid: rust-openssl-pbkdf2-variable-hash
    pbkdf2_hmac(pw, salt, 600_000, md, &mut out); // message: PBKDF2
    // ruleid: rust-hkdf
    let hk = Hkdf::<Sha256>::new(Some(salt), pw); // message: HKDF
    // ruleid: rust-hkdf
    hpke::single_shot_seal_with_rng::<hpke::aead::ChaCha20Poly1305, hpke::kdf::HkdfSha256, Kem>(); // message: HKDF
    // ruleid: rust-bcrypt
    let a = bcrypt::hash(pw, 12); // message: bcrypt
    // ruleid: rust-bcrypt
    let b = bcrypt::hash(pw, bcrypt::DEFAULT_COST); // message: bcrypt
    // ruleid: rust-argon2-variant
    let c = Argon2::new(Algorithm::Argon2id, Version::V0x13, params); // message: Argon2id
    // ruleid: rust-argon2-variant
    let g = Argon2::new(Argon2i, Version::V0x13, params); // message: Argon2i
    // ruleid: rust-argon2
    let d = Argon2::new(alg, Version::V0x13, params); // message: Argon2
    // ruleid: rust-argon2
    let e = Argon2::default(); // message: Argon2
    // ruleid: rust-scrypt
    scrypt::scrypt(pw, salt, &scrypt::Params::new(17, 8, 1, 32).unwrap(), &mut out); // message: scrypt
    // ruleid: rust-scrypt
    let f = Scrypt.hash_password(pw, &salt); // message: scrypt
}
