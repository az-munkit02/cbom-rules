// ruleid: rust-rustcrypto-block-mode, rust-rustcrypto-cipher
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>; // message: AES-256-cbc, Aes256

fn cipher_use(key: &[u8], iv: &[u8]) {
    // ruleid: rust-rustcrypto-aead
    let a = Aes256Gcm::new_from_slice(key); // message: AES-256-Gcm
    // ruleid: rust-rustcrypto-aead
    let b = aes_gcm_siv::Aes128GcmSiv::generate_key(&mut OsRng); // message: AES-128-GcmSiv
    // ruleid: rust-rustcrypto-cipher
    let c = ChaCha20Poly1305::new(key.into()); // message: ChaCha20Poly1305
    // ruleid: rust-rustcrypto-cipher
    let d = aes::Aes128::new(key.into()); // message: Aes128
    // ruleid: rust-rustcrypto-block-mode, rust-rustcrypto-cipher
    let e = ecb::Encryptor::<aes::Aes192>::new(key.into()); // message: AES-192-ecb, Aes192
    // ruleid: rust-rustcrypto-aead
    let h = decrypt::aes_gcm::<Aes256Gcm>(kdf, p, ct); // message: AES-256-Gcm
    // ruleid: rust-rustcrypto-cipher
    let n = <ChaCha20Poly1305 as AeadCore>::TagSize::USIZE; // message: ChaCha20Poly1305
    // ruleid: rust-rustcrypto-cipher
    assert_eq!(XChaCha20Poly1305::new(key.into()).encrypt(nonce, data), ct); // message: XChaCha20Poly1305
    // ok: rust-rustcrypto-cipher
    let o = OpenSshCipher::Aes256Gcm;
    // ruleid: rust-openssl-cipher
    let f = Cipher::aes_256_gcm(); // message: aes_256_gcm
    // ruleid: rust-openssl-cipher
    let g = symm::Cipher::des_ede3_cbc(); // message: des_ede3_cbc
}
