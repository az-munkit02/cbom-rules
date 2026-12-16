class LiteralUse {
    void use() throws Exception {
        // ruleid: crypto-literal-algorithm
        Cipher.getInstance("AES/GCM/NoPadding"); // message: AES/GCM/NoPadding
        // ruleid: crypto-literal-algorithm
        Cipher.getInstance("AES_256/GCM/NoPadding"); // message: AES_256/GCM/NoPadding
        // ruleid: crypto-literal-algorithm
        Signature.getInstance("SHA256withECDSA"); // message: SHA256withECDSA
    }
}
