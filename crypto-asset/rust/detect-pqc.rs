// ruleid: rust-pqcrypto
use pqcrypto_kyber::kyber768; // message: kyber768
// ruleid: rust-pqcrypto
use pqcrypto_mldsa::mldsa65::*; // message: mldsa65
// ruleid: rust-pqcrypto
use pqcrypto_falcon::falcon512; // message: falcon512

fn pqc_use() {
    // ruleid: rust-pqcrypto
    let (pk, sk) = pqcrypto_dilithium::dilithium3::keypair(); // message: dilithium3
    // ruleid: rust-oqs
    let kem = oqs::kem::Kem::new(oqs::kem::Algorithm::Kyber512); // message: Kyber512
    // ruleid: rust-oqs
    let sig = Sig::new(sig::Algorithm::Dilithium2); // message: Dilithium2
    // ruleid: rust-rustcrypto-pqc
    let (dk, ek) = MlKem768::generate(&mut rng); // message: MlKem768
    // ruleid: rust-rustcrypto-pqc
    let kp = ml_dsa::MlDsa65::key_gen(&mut rng); // message: MlDsa65
}
