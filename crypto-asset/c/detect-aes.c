void aes_use(mbedtls_gcm_context *g, mbedtls_ccm_context *c, Aes *a) {
    // ruleid: c-mbedtls-gcm
    mbedtls_gcm_setkey(g, MBEDTLS_CIPHER_ID_AES, key, 256); // message: AES-GCM
    // ruleid: c-mbedtls-ccm
    mbedtls_ccm_setkey(c, MBEDTLS_CIPHER_ID_AES, key, 128); // message: AES-CCM
    // ruleid: c-wolfssl-aes
    wc_AesSetKey(a, key, 32, iv, AES_ENCRYPTION); // message: AES
}
