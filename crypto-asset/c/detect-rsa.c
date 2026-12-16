void rsa_use(RSA *r, BIGNUM *e, EVP_PKEY_CTX *c, int bits, mbedtls_rsa_context *m, RsaKey *k, WC_RNG *rng) {
    // ruleid: c-rsa-keygen-size
    RSA_generate_key_ex(r, 3072, e, NULL); // message: RSA-3072
    // ruleid: c-rsa-keygen-variable-size
    RSA_generate_key_ex(r, bits, e, NULL); // message: RSA
    // ruleid: c-rsa-keygen-size
    EVP_RSA_gen(4096); // message: RSA-4096
    // ruleid: c-rsa-keygen-variable-size
    EVP_RSA_gen(bits); // message: RSA
    // ruleid: c-rsa-keygen-size
    EVP_PKEY_CTX_set_rsa_keygen_bits(c, 2048); // message: RSA-2048
    // ruleid: c-rsa-keygen-size
    mbedtls_rsa_gen_key(m, f_rng, p_rng, 2048, 65537); // message: RSA-2048
    // ruleid: c-rsa-keygen-size
    wc_MakeRsaKey(k, 2048, 65537, rng); // message: RSA-2048
    // ruleid: c-rsa, c-rsa-oaep
    RSA_public_encrypt(n, in, out, r, RSA_PKCS1_OAEP_PADDING); // message: RSA, RSA-OAEP
    // ruleid: c-rsa-pss
    EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PSS_PADDING); // message: RSA-PSS
    // ruleid: c-rsa-pkcs1v15
    mbedtls_rsa_pkcs1_sign(m, f_rng, p_rng, MBEDTLS_MD_SHA256, 32, hash, sig); // message: RSA-PKCS1v15
}
