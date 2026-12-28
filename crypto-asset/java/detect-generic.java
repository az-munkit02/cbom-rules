class GenericUse {
    void use(Key key, String secret) throws Exception {
        // ruleid: crypto-java-key-algorithm
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC"); // message: EC
        // ruleid: crypto-java-jwt-enum
        Jwts.builder().signWith(key, SignatureAlgorithm.HS256); // message: HS256
        // ruleid: crypto-java-jwt-enum
        Algorithm.HMAC256(secret); // message: HMAC256
        // ruleid: java-cipher-aes-default
        Cipher c = Cipher.getInstance("AES"); // message: AES
        // ok: java-cipher-aes-default
        Cipher g = Cipher.getInstance("AES/GCM/NoPadding");
        // ok: java-cipher-aes-default
        Cipher b = Cipher.getInstance("AES", "BC");
    }
}
