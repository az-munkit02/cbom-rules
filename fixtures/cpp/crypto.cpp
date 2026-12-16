#include <QCryptographicHash>
#include <QMessageAuthenticationCode>
#include <boost/uuid/detail/sha1.hpp>
#include <botan/bcrypt.h>
#include <botan/pubkey.h>
#include <cryptopp/aes.h>
#include <jwt-cpp/jwt.h>
#include <openssl/evp.h>
#include "tink/aead/aead_key_templates.h"

using namespace CryptoPP;

void cryptopp_demo(AutoSeededRandomPool &rng, const byte *k) {
    CryptoPP::GCM<CryptoPP::AES>::Encryption e1; // expect AES
    CBC_Mode<DES_EDE3>::Encryption e2; // expect 3DES
    ECB_Mode<Blowfish>::Decryption e3; // expect BLOWFISH
    SHA256 h1; // expect SHA2
    CryptoPP::Weak::MD5 h2; // expect MD5
    byte d[SHA1::DIGESTSIZE]; // expect SHA1
    HMAC<SHA512> mac(k, 32); // expect HMAC
    PKCS5_PBKDF2_HMAC<SHA256> kdf; // expect PBKDF2
    RSA::PrivateKey priv; // expect RSA
    RSAES_OAEP_SHA_Encryptor enc(priv); // expect RSA
    RSASS<PSS, SHA256>::Signer signer(priv); // expect RSA
    ECDSA<ECP, SHA256>::PrivateKey ek; // expect ECDSA
    ek.Initialize(rng, ASN1::secp256r1()); // expect ECDSA
    ECDH<ECP>::Domain dh(ASN1::secp384r1()); // expect ECDH
    ed25519Signer es; // expect EDDSA
    x25519 xk(rng); // expect ECDH
    ChaCha20Poly1305::Encryption c20; // expect CHACHA20
}

void botan_demo(Botan::RandomNumberGenerator &rng, const std::string &pw) {
    auto a = Botan::HashFunction::create("SHA-3(256)"); // expect SHA3
    auto b = Botan::MessageAuthenticationCode::create("HMAC(SHA-256)"); // expect HMAC
    auto c = Botan::PasswordHashFamily::create("PBKDF2(SHA-512)"); // expect PBKDF2
    Botan::RSA_PrivateKey r(rng, 3072); // expect RSA
    Botan::PK_Signer s(r, rng, "EMSA4(SHA-256)"); // expect RSA
    Botan::PK_Encryptor_EME pe(r, rng, "OAEP(SHA-256)"); // expect RSA
    Botan::ECDSA_PrivateKey k(rng, Botan::EC_Group::from_name("secp521r1")); // expect ECDSA
    Botan::Ed25519_PrivateKey ed(rng); // expect EDDSA
    Botan::ML_KEM_PrivateKey kem(rng, Botan::ML_KEM_Mode::ML_KEM_768); // expect ML-KEM
    Botan::Dilithium_PrivateKey dil(rng, Botan::DilithiumMode::Dilithium6x5); // expect ML-DSA
    auto bc = Botan::generate_bcrypt(pw, rng, 12); // expect BCRYPT
    auto ar = Botan::argon2_generate_pwhash(pw.data(), pw.size(), rng, 1, 65536, 3); // expect ARGON2
}

void tink_demo() {
    auto t1 = crypto::tink::AeadKeyTemplates::Aes256Gcm(); // expect AES
    auto t2 = crypto::tink::SignatureKeyTemplates::EcdsaP256(); // expect ECDSA
    auto t3 = crypto::tink::HybridKeyTemplates::EciesP256HkdfHmacSha256Aes128Gcm(); // expect ECDH
    auto t4 = crypto::tink::MacKeyTemplates::HmacSha256(); // expect HMAC
    auto t5 = crypto::tink::SignatureKeyTemplates::Ed25519(); // expect EDDSA
}

void other_demo(const QByteArray &d, const QByteArray &k) {
    auto q1 = QCryptographicHash::hash(d, QCryptographicHash::Md5); // expect MD5
    auto q2 = QCryptographicHash::hash(d, QCryptographicHash::Sha3_256); // expect SHA3
    QMessageAuthenticationCode qm(QCryptographicHash::Sha1, k); // expect HMAC
    QSslKey sk(d, QSsl::Rsa); // expect RSA
    boost::uuids::detail::sha1 bs; // expect SHA1
    auto t = jwt::create().sign(jwt::algorithm::es256{"", "key"}); // expect ECDSA
    EVP_DigestInit_ex(nullptr, EVP_sha384(), nullptr); // expect SHA2
}
