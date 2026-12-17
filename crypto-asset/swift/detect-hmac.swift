import CryptoKit
import CommonCrypto
import CryptoSwift
import Sodium

func cryptoKitMacs(data: Data, key: SymmetricKey, mac: Data) {
    // ruleid: swift-cryptokit-hmac
    let a = HMAC<SHA256>.authenticationCode(for: data, using: key) // message: HMAC-SHA256
    // ruleid: swift-cryptokit-hmac
    let b = HMAC<SHA384>.isValidAuthenticationCode(mac, authenticating: data, using: key) // message: HMAC-SHA384
    // ruleid: swift-cryptokit-hmac
    var c = HMAC<SHA512>(key: key) // message: HMAC-SHA512
    // ruleid: swift-cryptokit-hmac
    let d = HMAC<Insecure.SHA1>.authenticationCode(for: data, using: key) // message: HMAC-SHA1
}

func commonCryptoMacs(key: [UInt8], data: [UInt8], out: inout [UInt8]) {
    // ruleid: swift-commoncrypto-hmac
    CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA256), key, key.count, data, data.count, &out) // message: HMAC-SHA256
    // ruleid: swift-commoncrypto-hmac
    hmacSHA(algorithm: CCHmacAlgorithm(kCCHmacAlgSHA1), data: data, key: key, out: out) // message: HMAC-SHA1
    // ruleid: swift-commoncrypto-hmac
    CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA224), key, key.count, data, data.count, &out) // message: HMAC-SHA224
    // ruleid: swift-commoncrypto-hmac
    CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA384), key, key.count, data, data.count, &out) // message: HMAC-SHA384
    // ruleid: swift-commoncrypto-hmac
    let alg = CCHmacAlgorithm(kCCHmacAlgSHA512) // message: HMAC-SHA512
    // ruleid: swift-commoncrypto-hmac
    CCHmac(CCHmacAlgorithm(kCCHmacAlgMD5), key, key.count, data, data.count, &out) // message: HMAC-MD5
    // ok: swift-commoncrypto-hmac
    CCHmac(alg, key, key.count, data, data.count, &out)
}

func cryptoSwiftMacs(key: [UInt8], bytes: [UInt8]) throws {
    // ruleid: swift-cryptoswift-hmac
    let a = try HMAC(key: key, variant: .sha2(.sha256)).authenticate(bytes) // message: HMAC-sha256
    // ruleid: swift-cryptoswift-hmac
    let b = try HMAC(key: key, variant: .sha1).authenticate(bytes) // message: HMAC-sha1
    // ruleid: swift-cryptoswift-hmac
    let c = try HMAC(key: key, variant: .md5).authenticate(bytes) // message: HMAC-md5
    // ruleid: swift-cryptoswift-hmac
    let d = try HMAC(key: key, variant: .sha2(.sha224)).authenticate(bytes) // message: HMAC-sha224
    // ruleid: swift-cryptoswift-hmac
    let e = try HMAC(key: key, variant: .sha2(.sha384)).authenticate(bytes) // message: HMAC-sha384
    // ruleid: swift-cryptoswift-hmac
    let f = try HMAC(key: key, variant: .sha512).authenticate(bytes) // message: HMAC-sha512
    // ruleid: swift-cryptoswift-hmac-sha3
    let g = try HMAC(key: key, variant: .sha3(.sha256)).authenticate(bytes) // message: HMAC-SHA3-256
    // ruleid: swift-cryptoswift-poly1305
    let h = try Poly1305(key: key).authenticate(bytes) // message: Poly1305
}

func sodiumMacs(sodium: Sodium, input: [UInt8], key: [UInt8], tag: [UInt8]) {
    // ruleid: swift-sodium-auth
    let t = sodium.auth.tag(message: input, secretKey: key) // message: HMAC-SHA512-256
    // ruleid: swift-sodium-auth
    let ok = sodium.auth.verify(message: input, secretKey: key, tag: tag) // message: HMAC-SHA512-256
    // ok: swift-sodium-auth
    let user = session.auth.verify(token)
}
