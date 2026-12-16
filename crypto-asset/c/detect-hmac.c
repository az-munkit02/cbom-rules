void hmac_use(const mbedtls_md_info_t *info) {
    // ruleid: c-hmac
    HMAC(EVP_sha256(), key, 32, d, n, out, &len); // message: HMAC
    // ruleid: c-hmac
    mbedtls_md_hmac(info, key, 32, d, n, out); // message: HMAC
    // ruleid: c-libsodium-auth
    crypto_auth(out, d, n, key); // message: HMAC-SHA512-256
}
