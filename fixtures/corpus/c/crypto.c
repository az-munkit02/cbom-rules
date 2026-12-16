#include <crypt.h>
#include <jwt.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

void demo(unsigned char *key, unsigned char *data, size_t n, const char *pw, unsigned char *out, EVP_CIPHER_CTX *ctx, jwt_t *j) {
    EVP_Digest(data, n, out, NULL, EVP_md5(), NULL); // expect MD5
    EVP_Digest(data, n, out, NULL, EVP_sha256(), NULL); // expect SHA2
    SHA1(data, n, out); // expect SHA1
    HMAC(EVP_sha256(), key, 32, data, n, out, NULL); // expect HMAC
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, out); // expect AES
    EVP_PKEY *f = EVP_RSA_gen(2048); // expect RSA
    EVP_PKEY *g = EVP_EC_gen("P-256"); // expect ECDSA
    jwt_set_alg(j, JWT_ALG_HS256, key, 32); // expect HMAC
    crypt(pw, crypt_gensalt("$2b$", 12, NULL, 0)); // expect BCRYPT
}
