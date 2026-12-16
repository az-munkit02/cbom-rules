void rsa_use(Botan::RandomNumberGenerator &rng, int bits) {
    // ruleid: cpp-rsa-keygen-size
    Botan::RSA_PrivateKey key(rng, 3072); // message: RSA-3072
    // ruleid: cpp-rsa
    CryptoPP::RSA::PrivateKey priv; // message: RSA
    // ruleid: cpp-rsa-oaep
    RSAES_OAEP_SHA_Encryptor enc(pub); // message: RSA-OAEP
    // ruleid: cpp-rsa-oaep
    Botan::PK_Encryptor_EME enc2(pubkey, rng, "OAEP(SHA-256)"); // message: RSA-OAEP
    // ruleid: cpp-rsa-pss
    RSASS<PSS, SHA256>::Signer signer(priv); // message: RSA-PSS
    // ruleid: cpp-rsa-pkcs1v15
    RSAES_PKCS1v15_Encryptor e2(pub); // message: RSA-PKCS1v15
}
