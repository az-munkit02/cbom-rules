// ruleid: rust-rustcrypto-ec
use p256::ecdsa::{SigningKey, Signature}; // message: ecdsa-p256
// ruleid: rust-rustcrypto-ec
use p384::{ecdh::EphemeralSecret, PublicKey}; // message: ecdh-p384
// ruleid: rust-rustcrypto-k256
use k256::ecdsa::SigningKey as K; // message: ecdsa-secp256k1
// ruleid: rust-dalek
use ed25519_dalek::SigningKey as EdKey; // message: ed25519
// ruleid: rust-dalek
use x25519_dalek::{EphemeralSecret as X, PublicKey as XPub}; // message: x25519

fn ecc_use(nid: Nid) {
    // ruleid: rust-rustcrypto-ec
    let a = p521::ecdsa::SigningKey::random(&mut OsRng); // message: ecdsa-p521
    // ruleid: rust-rustcrypto-ec-key
    let b = p256::SecretKey::random(&mut OsRng); // message: EC-p256
    // ruleid: rust-rustcrypto-ec-imported
    let e = SigningKey::random(&mut OsRng); // message: ecdsa-p256
    // ruleid: rust-rustcrypto-ec-imported
    let f = EphemeralSecret::random(&mut OsRng); // message: ecdh-p384
    // ruleid: rust-openssl-ec-curve
    let c = EcGroup::from_curve_name(Nid::SECP384R1); // message: SECP384R1
    // ruleid: rust-openssl-ec-variable-curve
    let d = EcGroup::from_curve_name(nid); // message: EC
}
