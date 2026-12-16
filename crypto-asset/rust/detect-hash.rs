fn hash_use(data: &[u8]) {
    // ruleid: rust-rustcrypto-hash
    let a = Sha256::digest(data); // message: Sha256
    // ruleid: rust-rustcrypto-hash
    let mut b = sha2::Sha512_256::new(); // message: Sha512_256
    // ruleid: rust-rustcrypto-hash
    let c = Sha3_256::new_with_prefix(data); // message: Sha3_256
    // ruleid: rust-rustcrypto-hash
    let d = Md5::digest(data); // message: Md5
    // ruleid: rust-rustcrypto-hash
    let e = blake2::Blake2b512::new(); // message: Blake2b512
    // ruleid: rust-md5-crate
    let f = md5::compute(data); // message: MD5
    // ruleid: rust-blake3
    let g = blake3::hash(data); // message: BLAKE3
    // ruleid: rust-blake3
    let mut h = blake3::Hasher::new(); // message: BLAKE3
    // ruleid: rust-openssl-hash
    let i = MessageDigest::sha256(); // message: sha256
    // ruleid: rust-openssl-hash
    let j = openssl::sha::sha1(data); // message: sha1
    // ruleid: rust-rustcrypto-hash
    let l = format!("{:x}", sha2::Sha256::digest(data)); // message: Sha256
    // ruleid: rust-rustcrypto-hash
    let m = <Sha384 as Digest>::digest(data); // message: Sha384
    // ok: rust-rustcrypto-hash
    let k = Vec::new();
}
