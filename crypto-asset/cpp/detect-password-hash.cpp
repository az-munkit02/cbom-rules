void kdf_use(Botan::RandomNumberGenerator &rng) {
    // ruleid: cpp-pbkdf2-template
    PKCS5_PBKDF2_HMAC<SHA256> pbkdf; // message: PBKDF2-HMAC-SHA256
    // ruleid: cpp-hkdf-template
    HKDF<SHA256> hkdf; // message: HKDF-SHA256
    // ruleid: cpp-botan-bcrypt
    std::string h = Botan::generate_bcrypt(pass, rng, 12); // message: bcrypt
    // ruleid: cpp-botan-argon2
    std::string a = Botan::argon2_generate_pwhash(pw, len, rng, 1, 65536, 3); // message: Argon2
}
