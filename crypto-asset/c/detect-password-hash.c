void kdf_use(const char *pw, struct crypt_data *data) {
    // ruleid: c-pbkdf2
    PKCS5_PBKDF2_HMAC(pw, n, salt, 16, 600000, EVP_sha256(), 32, out); // message: PBKDF2
    // ruleid: c-scrypt
    EVP_PBE_scrypt(pw, n, salt, 16, 32768, 8, 1, 0, out, 32); // message: scrypt
    // ruleid: c-argon2
    crypto_pwhash_str(out, pw, n, crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE); // message: Argon2id
    // ruleid: c-crypt-bcrypt
    crypt(pw, "$2b$12$abcdefghijklmnopqrstuu"); // message: bcrypt
    // ruleid: c-crypt-sha256-crypt
    crypt(pw, "$5$rounds=5000$salt"); // message: SHA256-crypt
    // ruleid: c-crypt-sha512-crypt
    crypt_r(pw, "$6$salt", data); // message: SHA512-crypt
    // ruleid: c-crypt-md5-crypt
    crypt_gensalt("$1$", 0, NULL, 0); // message: MD5-crypt
}
