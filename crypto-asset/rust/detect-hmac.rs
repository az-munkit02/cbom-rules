// ruleid: rust-hmac-hash
type HmacSha256 = Hmac<Sha256>; // message: HMAC-Sha256

fn hmac_use<D: Digest>(key: &[u8]) {
    // ruleid: rust-hmac-hash
    let a = Hmac::<Sha512>::new_from_slice(key); // message: HMAC-Sha512
    // ruleid: rust-hmac-hash
    let b = <Hmac<sha1::Sha1> as Mac>::new_from_slice(key); // message: HMAC-Sha1
    // ruleid: rust-hmac-variable-hash
    let c = Hmac::<D>::new_from_slice(key); // message: HMAC
    // ruleid: rust-openssl-hmac
    let d = PKey::hmac(key); // message: HMAC
}
