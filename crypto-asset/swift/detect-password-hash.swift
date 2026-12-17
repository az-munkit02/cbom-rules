import CryptoKit
import CommonCrypto
import CryptoSwift
import Sodium

func cryptoKitKdfs(ikm: SymmetricKey, salt: Data, info: Data, priv: P256.KeyAgreement.PrivateKey, pub: P256.KeyAgreement.PublicKey) throws {
    // ruleid: swift-cryptokit-hkdf
    let a = HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: salt, info: info, outputByteCount: 32) // message: HKDF-SHA256
    // ruleid: swift-cryptokit-hkdf
    let b = HKDF<SHA512>.extract(inputKeyMaterial: ikm, salt: salt) // message: HKDF-SHA512
    // ruleid: swift-cryptokit-hkdf
    let b2 = HKDF<SHA384>.expand(pseudoRandomKey: b, info: info, outputByteCount: 48) // message: HKDF-SHA384
    let secret = try priv.sharedSecretFromKeyAgreement(with: pub)
    // ruleid: swift-cryptokit-hkdf
    let c = secret.hkdfDerivedSymmetricKey(using: SHA384.self, salt: salt, sharedInfo: info, outputByteCount: 32) // message: HKDF-SHA384
}

func commonCryptoKdfs(password: String, salt: [UInt8], out: inout [UInt8]) {
    // ruleid: swift-commoncrypto-pbkdf2
    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), password, password.utf8.count, salt, salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 600000, &out, out.count) // message: PBKDF2-SHA256
    // ruleid: swift-commoncrypto-pbkdf2
    let prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1) // message: PBKDF2-SHA1
}

func cryptoSwiftKdfs(password: [UInt8], salt: [UInt8]) throws {
    // ruleid: swift-cryptoswift-pbkdf2
    let a = try PKCS5.PBKDF2(password: password, salt: salt, iterations: 600000, keyLength: 32, variant: .sha2(.sha256)).calculate() // message: PBKDF2-sha256
    // ruleid: swift-cryptoswift-pbkdf2
    let b = try PKCS5.PBKDF2(password: password, salt: salt, iterations: 4096, keyLength: 32, variant: .sha1).calculate() // message: PBKDF2-sha1
    // ruleid: swift-cryptoswift-pbkdf2-default-hash
    let c = try PKCS5.PBKDF2(password: password, salt: salt, iterations: 4096, keyLength: 32).calculate() // message: PBKDF2
    // ruleid: swift-cryptoswift-scrypt
    let d = try Scrypt(password: password, salt: salt, dkLen: 64, N: 16384, r: 8, p: 1).calculate() // message: scrypt
}

func sodiumKdfs(sodium: Sodium, password: [UInt8], salt: [UInt8]) {
    // ruleid: swift-sodium-pwhash
    let a = sodium.pwHash.hash(outputLength: 32, passwd: password, salt: salt, opsLimit: sodium.pwHash.OpsLimitInteractive, memLimit: sodium.pwHash.MemLimitInteractive, alg: .Argon2ID13) // message: Argon2ID13
    // ruleid: swift-sodium-pwhash
    let b = sodium.pwHash.hash(outputLength: 32, passwd: password, salt: salt, opsLimit: 4, memLimit: 33554432, alg: .Argon2I13) // message: Argon2I13
    // ruleid: swift-sodium-pwhash-default
    let c = sodium.pwHash.str(passwd: password, opsLimit: sodium.pwHash.OpsLimitInteractive, memLimit: sodium.pwHash.MemLimitInteractive) // message: Argon2
}
