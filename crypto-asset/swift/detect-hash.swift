import CryptoKit
import CommonCrypto
import CryptoSwift
import Sodium

func cryptoKitDigests(data: Data, fileHandle: FileHandle) {
    // ruleid: swift-hash-struct
    let a = SHA256.hash(data: data) // message: SHA256
    // ruleid: swift-hash-struct
    let b = SHA384.hash(data: data) // message: SHA384
    // ruleid: swift-hash-struct
    let c = CryptoKit.SHA512.hash(data: data) // message: SHA512
    // ruleid: swift-hash-struct
    let d = Insecure.SHA1.hash(data: data) // message: SHA1
    // ruleid: swift-hash-struct
    let e = Insecure.MD5.hash(data: data) // message: MD5
    // ruleid: swift-hash-struct
    var hasher = SHA256() // message: SHA256
    hasher.update(data: data)
    // ok: swift-hash-struct
    let size = SHA256.byteCount
}

func commonCryptoDigests(buffer: [UInt8]) {
    var hash = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
    // ruleid: swift-commoncrypto-hash
    CC_SHA256(buffer, CC_LONG(buffer.count), &hash) // message: SHA256
    // ruleid: swift-commoncrypto-hash
    CC_SHA512(buffer, CC_LONG(buffer.count), &hash) // message: SHA512
    // ruleid: swift-commoncrypto-hash
    CC_SHA384(buffer, CC_LONG(buffer.count), &hash) // message: SHA384
    // ruleid: swift-commoncrypto-hash
    CC_SHA224(buffer, CC_LONG(buffer.count), &hash) // message: SHA224
    // ruleid: swift-commoncrypto-hash
    CC_SHA1(buffer, CC_LONG(buffer.count), &hash) // message: SHA1
    // ruleid: swift-commoncrypto-hash
    _ = CC_MD5(buffer, CC_LONG(buffer.count), &hash) // message: MD5
    var ctx = CC_SHA256_CTX()
    // ruleid: swift-commoncrypto-hash
    CC_SHA256_Init(&ctx) // message: SHA256
}

func cryptoSwiftDigests(bytes: [UInt8], text: String) {
    // ruleid: swift-cryptoswift-sha2
    let a = SHA2(variant: .sha256).calculate(for: bytes) // message: sha256
    // ruleid: swift-cryptoswift-sha2
    let b = SHA2(variant: .sha224).calculate(for: bytes) // message: sha224
    // ruleid: swift-cryptoswift-sha2
    let c = bytes.sha2(.sha384) // message: sha384
    // ruleid: swift-cryptoswift-sha2
    let c2 = SHA2(variant: .sha384).calculate(for: bytes) // message: sha384
    // ruleid: swift-cryptoswift-sha2
    let c3 = SHA2(variant: .sha512).calculate(for: bytes) // message: sha512
    // ruleid: swift-cryptoswift-sha3
    let d = SHA3(variant: .sha256).calculate(for: bytes) // message: SHA3-256
    // ruleid: swift-cryptoswift-sha3
    let e = SHA3(variant: .sha224).calculate(for: bytes) // message: SHA3-224
    // ruleid: swift-cryptoswift-sha3
    let f = SHA3(variant: .sha384).calculate(for: bytes) // message: SHA3-384
    // ruleid: swift-cryptoswift-sha3
    let g = bytes.sha3(.sha512) // message: SHA3-512
    // ruleid: swift-cryptoswift-sha3
    let g2 = SHA3(variant: .sha512).calculate(for: bytes) // message: SHA3-512
    // ruleid: swift-cryptoswift-keccak
    let h = SHA3(variant: .keccak256).calculate(for: bytes) // message: keccak256
    // ruleid: swift-hash-struct
    let i = SHA1().calculate(for: bytes) // message: SHA1
    // ruleid: swift-cryptoswift-digest
    let j = text.md5() // message: md5
    // ruleid: swift-cryptoswift-digest
    let k = bytes.sha256() // message: sha256
    // ruleid: swift-cryptoswift-digest
    let l = Digest.sha512(bytes) // message: sha512
    // ok: swift-cryptoswift-digest
    let m = text.lowercased()
}

func sodiumDigests(sodium: Sodium, message: [UInt8], key: [UInt8]) {
    // ruleid: swift-sodium-generic-hash
    let a = sodium.genericHash.hash(message: message) // message: BLAKE2b
    // ruleid: swift-sodium-generic-hash
    let stream = sodium.genericHash.initStream(key: key, outputLength: 32) // message: BLAKE2b
    // ruleid: swift-sodium-short-hash
    let b = sodium.shortHash.hash(message: message, key: key) // message: SipHash-2-4
}
