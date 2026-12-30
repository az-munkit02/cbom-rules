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
        // ruleid: crypto-java-key-spec
        RSAPublicKeySpec keySpec = new RSAPublicKeySpec(modulus, exponent); // message: RSA
        // ruleid: crypto-java-key-spec
        rsaPublic = factory.generatePublic(new RSAPublicKeySpec(rsaPrivate.getModulus(), rsaPrivate.getPublicExponent())); // message: RSA
        // ruleid: crypto-java-key-spec
        DSAPublicKeySpec dsaSpec = new DSAPublicKeySpec(y, p, q, g); // message: DSA
        // ruleid: crypto-java-key-spec
        DESKeySpec desSpec = new DESKeySpec(secretKey.getBytes(StandardCharsets.UTF_8)); // message: DES
        // ok: crypto-java-key-spec
        KeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 8192, 128);
        // ok: crypto-java-key-spec
        PKCS8EncodedKeySpec pkcs8 = new PKCS8EncodedKeySpec(keyInBytes);
        // ruleid: crypto-java-jwt-enum
        com.nimbusds.jose.jwk.RSAKey rsaKey = new com.nimbusds.jose.jwk.RSAKey.Builder(key).algorithm(JWSAlgorithm.RS256).build(); // message: RS256
        // ruleid: crypto-java-jwe-enum
        String jwe = Jwts.builder().content(data).encryptWith(key, Jwts.ENC.A256GCM).compact(); // message: A256GCM
        // ruleid: crypto-java-jwt-hmac-key
        this.key = Keys.hmacShaKeyFor(properties.getSecret().getBytes(StandardCharsets.UTF_8)); // message: HMAC-SHA (jjwt key length picks SHA-256/384/512)
        // todoruleid: crypto-java-jwt-enum
        String jws = Jwts.builder().setHeaderParam("kid", kid).setPayload(ljs).signWith(privateKey).compact();
    }
}
