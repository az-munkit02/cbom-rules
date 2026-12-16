void generic_use(void) {
    // ruleid: c-openssl-evp-algorithm
    EVP_aes_256_gcm(); // message: aes_256_gcm
    // ruleid: c-openssl-evp-algorithm
    EVP_sha256(); // message: sha256
    // ruleid: c-hash-call
    SHA256(d, n, out); // message: SHA256
    // ruleid: c-hash-call
    MD5_Init(&ctx); // message: MD5
    // ruleid: c-openssl-low-level-cipher
    AES_set_encrypt_key(key, 256, &ak); // message: AES
    // ruleid: c-openssl-low-level-cipher
    DES_ecb_encrypt(&in, &out, &ks, DES_ENCRYPT); // message: DES
    // ruleid: c-mbedtls-algorithm
    mbedtls_aes_setkey_enc(&actx, key, 256); // message: aes
    // ruleid: c-libsodium-algorithm
    crypto_aead_xchacha20poly1305_ietf_encrypt(c, &cl, m, ml, NULL, 0, NULL, npub, k); // message: xchacha20poly1305
    // ruleid: c-libsodium-xsalsa20
    crypto_secretbox_easy(c, m, ml, n, k); // message: XSalsa20-Poly1305
    // ruleid: c-libsodium-blake2b
    crypto_generichash(out, 32, in, n, NULL, 0); // message: BLAKE2b
    // ruleid: c-algorithm-constant
    gcry_cipher_open(&h, GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_GCM, 0); // message: AES256
    // ruleid: c-algorithm-constant
    EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL); // message: ED25519
    // ruleid: c-algorithm-constant
    EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); // message: X9_62_prime256v1
    // ruleid: c-mlkem-native
    uint8_t pk[MLKEM768_PUBLICKEYBYTES]; // message: ML-KEM-768
    // ruleid: c-wolfssl-algorithm
    wc_InitSha256(&sha); // message: Sha256
    // ruleid: c-wolfssl-sha1
    wc_ShaUpdate(&sha, d, n); // message: SHA1
    // ruleid: c-commoncrypto-hash
    CC_SHA256(d, n, out); // message: SHA256
    // ruleid: c-nettle-algorithm
    sha256_init(&nctx); // message: sha256
    // ruleid: c-platform-constant
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0); // message: AES
    // ruleid: c-commoncrypto-hmac
    CCHmac(kCCHmacAlgSHA256, key, 32, d, n, out); // message: HMAC-SHA256
    // ruleid: c-libsodium-poly1305
    crypto_onetimeauth(out, in, n, k); // message: Poly1305
}
