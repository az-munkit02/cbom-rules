class HashUse {
    void use(byte[] data) {
        // ruleid: crypto-digest-helper
        DigestUtils.sha256Hex(data); // message: DigestUtils.sha256Hex
        // ruleid: crypto-digest-helper
        Hashing.sha256(); // message: Hashing.sha256
    }
}
