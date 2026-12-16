void ecc_use(AutoSeededRandomPool &rng) {
    // ruleid: cpp-ecdsa
    ECDSA<ECP, SHA256>::PrivateKey k; // message: ECDSA
    // ruleid: cpp-ec-curve
    k.Initialize(rng, ASN1::secp256r1()); // message: EC-secp256r1
    // ruleid: cpp-ecdh, cpp-ec-curve
    ECDH<ECP>::Domain dh(ASN1::secp384r1()); // message: ECDH, EC-secp384r1
    // ruleid: cpp-ec-curve
    Botan::EC_Group group("secp521r1"); // message: EC-secp521r1
    // ruleid: cpp-ec-curve
    auto g2 = Botan::EC_Group::from_name("brainpool256r1"); // message: EC-brainpool256r1
    // ruleid: cpp-ed25519
    ed25519Signer signer(rng); // message: Ed25519
    // ruleid: cpp-x25519
    x25519 ecdh(rng); // message: X25519
}
