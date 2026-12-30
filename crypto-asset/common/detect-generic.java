class LiteralUse {
    void use() throws Exception {
        // ruleid: crypto-literal-algorithm
        Cipher.getInstance("AES/GCM/NoPadding"); // message: AES/GCM/NoPadding
        // ruleid: crypto-literal-algorithm
        Cipher.getInstance("AES_256/GCM/NoPadding"); // message: AES_256/GCM/NoPadding
        // ruleid: crypto-literal-algorithm
        Signature.getInstance("SHA256withECDSA"); // message: SHA256withECDSA
        // ruleid: crypto-literal-algorithm
        X9ECParameters curve = SECNamedCurves.getByName("secp256r1"); // message: secp256r1
        // ruleid: crypto-literal-algorithm
        ECNamedCurveParameterSpec parameterSpec = ECNamedCurveTable.getParameterSpec("prime256v1"); // message: prime256v1
        // ruleid: crypto-literal-algorithm
        String transformation = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"; // message: RSA/ECB/OAEPWithSHA-256AndMGF1Padding
        // ruleid: crypto-literal-algorithm
        Cipher.getInstance("Blowfish/CBC/NoPadding"); // message: Blowfish/CBC/NoPadding
        // ruleid: crypto-literal-algorithm
        String sm4Transformation = "SM4/GCM/NoPadding"; // message: SM4/GCM/NoPadding
        // ruleid: crypto-literal-algorithm
        this.random = SecureRandom.getInstance("SHA1PRNG"); // message: SHA1PRNG
    }
}
