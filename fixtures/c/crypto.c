#include <crypt.h>
#include <gcrypt.h>
#include <glib.h>
#include <jwt.h>
#include <mbedtls/gcm.h>
#include <openssl/evp.h>
#include <oqs/oqs.h>
#include <sodium.h>
#include <wolfssl/wolfcrypt/aes.h>

void openssl_evp(EVP_CIPHER_CTX *ctx, EVP_MD_CTX *md, unsigned char *k, unsigned char *iv, unsigned char *d, size_t n, unsigned char *o) {
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, k, iv); // expect AES
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, k, NULL); // expect AES
    EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, k, iv); // expect 3DES
    EVP_EncryptInit_ex(ctx, EVP_bf_cbc(), NULL, k, iv); // expect BLOWFISH
    EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, k, iv); // expect CHACHA20
    EVP_DigestInit_ex(md, EVP_sha3_256(), NULL); // expect SHA3
    EVP_DigestInit_ex(md, EVP_md5(), NULL); // expect MD5
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, "AES-256-CBC", NULL); // expect AES
    HMAC(EVP_sha512(), k, 32, d, n, o, NULL); // expect HMAC
    PKCS5_PBKDF2_HMAC("pw", 2, d, 16, 600000, EVP_sha256(), 32, o); // expect PBKDF2
    EVP_PBE_scrypt("pw", 2, d, 16, 16384, 8, 1, 0, o, 32); // expect SCRYPT
}

void openssl_low(unsigned char *d, size_t n, unsigned char *o, BIGNUM *e, EVP_PKEY_CTX *pctx) {
    SHA256(d, n, o); // expect SHA2
    SHA1_Init(NULL); // expect SHA1
    MD5_Update(NULL, d, n); // expect MD5
    RSA *r = RSA_new(); // expect RSA
    RSA_generate_key_ex(r, 1024, e, NULL); // expect RSA
    EVP_PKEY *p = EVP_RSA_gen(3072); // expect RSA
    EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 4096); // expect RSA
    EVP_PKEY_CTX *x = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL); // expect EDDSA
    EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); // expect ECDSA
    EC_KEY *ec2 = EC_KEY_new_by_curve_name(NID_secp384r1); // expect ECDSA
    EVP_PKEY *g = EVP_EC_gen("P-521"); // expect ECDSA
    DH_generate_parameters_ex(NULL, 2048, 2, NULL); // expect DH
    DSA_generate_parameters_ex(NULL, 2048, NULL, 0, NULL, NULL, NULL); // expect DSA
    DES_ecb_encrypt(NULL, NULL, NULL, 1); // expect DES
    RC4_set_key(NULL, 16, d); // expect RC4
    int pad = RSA_PKCS1_OAEP_PADDING; // expect RSA
    EVP_PKEY *pv = EVP_RSA_gen(n); // expect RSA
    DH_generate_parameters_ex(NULL, (int)n, 2, NULL); // expect DH
    EC_KEY *ev = EC_KEY_new_by_curve_name((int)n); // expect ECDSA
    EVP_PKEY *gv = EVP_EC_gen(d); // expect ECDSA
}

void others(unsigned char *k, unsigned char *d, size_t n, unsigned char *o, mbedtls_gcm_context *gcm, gcry_cipher_hd_t h, jwt_t *j) {
    crypto_secretbox_easy(o, d, n, k, k); // expect XSALSA20-POLY1305
    crypto_box_keypair(o, k); // expect ECDH
    crypto_sign_detached(o, NULL, d, n, k); // expect EDDSA
    crypto_generichash(o, 32, d, n, NULL, 0); // expect BLAKE2B
    crypto_pwhash_str((char *)o, "pw", 2, 3, 1 << 26); // expect ARGON2
    crypto_aead_xchacha20poly1305_ietf_encrypt(o, NULL, d, n, NULL, 0, NULL, k, k); // expect CHACHA20
    crypto_auth(o, d, n, k); // expect HMAC
    mbedtls_gcm_setkey(gcm, 0, k, 256); // expect AES
    mbedtls_sha256(d, n, o, 0); // expect SHA2
    int md = MBEDTLS_MD_SHA384; // expect SHA2
    int cv = MBEDTLS_ECP_DP_CURVE25519; // expect ECDH
    gcry_cipher_open(&h, GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_GCM, 0); // expect AES
    gcry_md_hash_buffer(GCRY_MD_SHA1, o, d, n); // expect SHA1
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768); // expect ML-KEM
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65); // expect ML-DSA
    GChecksum *cs = g_checksum_new(G_CHECKSUM_SHA256); // expect SHA2
    jwt_set_alg(j, JWT_ALG_RS256, k, 32); // expect RSA
    wc_AesGcmEncrypt(NULL, o, d, n, k, 12, o, 16, NULL, 0); // expect AES
    crypt("pw", crypt_gensalt("$2b$", 12, NULL, 0)); // expect BCRYPT
    crypt("pw", "$6$saltsalt$"); // expect SHA2
    wc_InitSha256(NULL); // expect SHA2
    wc_ShaUpdate(NULL, d, n); // expect SHA1
    wc_Des3_SetKey(NULL, k, iv, 0); // expect 3DES
    wc_MlKemKey_Init(NULL, 0, NULL, 0); // expect ML-KEM
    CC_MD5_Init(NULL); // expect MD5
    CCCrypt(0, kCCAlgorithmAES, 0, k, 16, iv, d, n, o, n, NULL); // expect AES
    CCHmac(kCCHmacAlgSHA1, k, 16, d, n, o); // expect HMAC
    CCKeyDerivationPBKDF(2, "pw", 2, d, 16, 3, 600000, o, 32); // expect PBKDF2
    md5_init(NULL); // expect MD5
    sha256_digest(NULL, 32, o); // expect SHA2
    aes256_set_encrypt_key(NULL, k); // expect AES
    CryptCreateHash(0, CALG_SHA1, 0, 0, NULL); // expect SHA1
    BCryptOpenAlgorithmProvider(NULL, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0); // expect ECDSA
}
