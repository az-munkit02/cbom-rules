use aes_gcm::{Aes256Gcm, KeyInit};
use hmac::{Hmac, Mac};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use md5::Md5;
use p256::ecdsa::SigningKey;
use rsa::RsaPrivateKey;
use sha1::Sha1;
use sha2::{Digest, Sha256};

fn demo(key: &[u8], data: &[u8], pw: &str) {
    let a = Md5::digest(data); // expect MD5
    let b = Sha256::digest(data); // expect SHA2
    let c = Sha1::digest(data); // expect SHA1
    let d = Hmac::<Sha256>::new_from_slice(key).unwrap(); // expect HMAC
    let e = Aes256Gcm::new_from_slice(key).unwrap(); // expect AES
    let f = RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap(); // expect RSA
    let g = SigningKey::random(&mut rand::thread_rng()); // expect ECDSA
    let h = encode(&Header::new(Algorithm::HS256), &(), &EncodingKey::from_secret(key)); // expect HMAC
    let i = bcrypt::hash(pw, 10).unwrap(); // expect BCRYPT
}
