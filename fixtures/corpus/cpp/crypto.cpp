#include <botan/auto_rng.h>
#include <botan/bcrypt.h>
#include <botan/cipher_mode.h>
#include <botan/ecdsa.h>
#include <botan/hash.h>
#include <botan/mac.h>
#include <botan/rsa.h>
#include <jwt-cpp/jwt.h>

void demo(const std::string &pw) {
    Botan::AutoSeeded_RNG rng;
    auto a = Botan::HashFunction::create("MD5"); // expect MD5
    auto b = Botan::HashFunction::create("SHA-256"); // expect SHA2
    auto c = Botan::HashFunction::create("SHA-1"); // expect SHA1
    auto d = Botan::MessageAuthenticationCode::create("HMAC(SHA-256)"); // expect HMAC
    auto e = Botan::Cipher_Mode::create("AES-256/GCM", Botan::Cipher_Dir::Encryption); // expect AES
    Botan::RSA_PrivateKey f(rng, 2048); // expect RSA
    Botan::ECDSA_PrivateKey g(rng, Botan::EC_Group::from_name("secp256r1")); // expect ECDSA
    auto h = jwt::create().sign(jwt::algorithm::hs256{"secret"}); // expect HMAC
    auto i = Botan::generate_bcrypt(pw, rng, 12); // expect BCRYPT
}
