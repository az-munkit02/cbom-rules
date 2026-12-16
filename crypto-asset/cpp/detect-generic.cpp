void generic_use(Botan::RandomNumberGenerator &rng, int bits) {
    // ruleid: cpp-cryptopp-algorithm
    CryptoPP::AES::Encryption aesEnc(key, 32); // message: AES
    // ruleid: cpp-cryptopp-hash-declaration
    SHA256 hash; // message: SHA256
    // ruleid: cpp-cryptopp-mode
    CBC_Mode<AES>::Encryption cbc; // message: AES-CBC
    // ruleid: cpp-cryptopp-mode
    GCM<AES>::Encryption gcm; // message: AES-GCM
    // ruleid: cpp-botan-key
    Botan::ECDSA_PrivateKey ek(rng, group); // message: ECDSA
    // ruleid: cpp-botan-key
    Botan::RSA_PrivateKey rk(rng, bits); // message: RSA
    // ruleid: cpp-botan-spec-function
    auto mac = Botan::MessageAuthenticationCode::create("HMAC(SHA-256)"); // message: HMAC-SHA-256
    // ruleid: cpp-botan-spec-sha3
    auto h3 = Botan::HashFunction::create("SHA-3(256)"); // message: SHA3-256
    // ruleid: cpp-tink
    auto t = AeadKeyTemplates::Aes256Gcm(); // message: Aes256Gcm
    // ruleid: cpp-jwt-cpp
    auto tok = jwt::create().sign(jwt::algorithm::hs256{"secret"}); // message: hs256
    // ruleid: cpp-qt-crypto
    QCryptographicHash::hash(data, QCryptographicHash::Sha256); // message: Sha256
    // ruleid: cpp-boost-uuid-hash
    boost::uuids::detail::sha1 s; // message: sha1
}
