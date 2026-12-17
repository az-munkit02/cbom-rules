import CryptoKit
import Sodium

func cryptoKitCurves(pem: String, raw: Data, signature: Data) throws {
    // ruleid: swift-cryptokit-ecdsa
    let a = P256.Signing.PrivateKey() // message: ECDSA-P256
    // ruleid: swift-cryptokit-ecdsa
    let b = try P384.Signing.PrivateKey(pemRepresentation: pem) // message: ECDSA-P384
    // ruleid: swift-cryptokit-ecdsa
    let c = try P521.Signing.PublicKey(rawRepresentation: raw) // message: ECDSA-P521
    // ruleid: swift-cryptokit-ecdsa
    let d = try SecureEnclave.P256.Signing.PrivateKey() // message: ECDSA-P256
    // ruleid: swift-cryptokit-ecdsa
    let e = try P256.Signing.ECDSASignature(rawRepresentation: signature) // message: ECDSA-P256
    // ruleid: swift-cryptokit-ecdh
    let f = P256.KeyAgreement.PrivateKey() // message: ECDH-P256
    // ruleid: swift-cryptokit-ecdh
    let g = P384.KeyAgreement.PrivateKey() // message: ECDH-P384
    // ruleid: swift-cryptokit-ecdh
    let h = try P521.KeyAgreement.PublicKey(rawRepresentation: raw) // message: ECDH-P521
    // ruleid: swift-cryptokit-ed25519
    let i = Curve25519.Signing.PrivateKey() // message: Ed25519
    // ruleid: swift-cryptokit-x25519
    let j = Curve25519.KeyAgreement.PrivateKey() // message: X25519
    // ok: swift-cryptokit-ecdsa
    let size = P256.CurveDetails.self
}

// ruleid: swift-cryptokit-ecdsa
extension P256.Signing.PrivateKey { // message: ECDSA-P256
    var pemText: String { pemRepresentation }
}

// ruleid: swift-cryptokit-ed25519
extension Curve25519.Signing.PrivateKey { // message: Ed25519
    var hex: String { rawRepresentation.map { String(format: "%02x", $0) }.joined() }
}

func sodiumCurves(sodium: Sodium, message: [UInt8], keys: Sign.KeyPair, peer: [UInt8], mine: [UInt8], signed: [UInt8], sig: [UInt8]) {
    // ruleid: swift-sodium-ed25519
    let a = sodium.sign.keyPair() // message: Ed25519
    // ruleid: swift-sodium-ed25519
    let b = sodium.sign.signature(message: message, secretKey: keys.secretKey) // message: Ed25519
    // ruleid: swift-sodium-ed25519
    let c = sodium.sign.verify(message: message, publicKey: keys.publicKey, signature: sig) // message: Ed25519
    // ruleid: swift-sodium-x25519
    let d = sodium.keyExchange.keyPair() // message: X25519
    // ruleid: swift-sodium-x25519
    let e = sodium.keyExchange.sessionKeyPair(publicKey: mine, secretKey: mine, otherPublicKey: peer, side: .CLIENT) // message: X25519
    // ruleid: swift-sodium-x25519
    let f = sodium.box.keyPair() // message: X25519
    // ruleid: swift-sodium-x25519
    let g: [UInt8]? = sodium.box.seal(message: message, recipientPublicKey: peer, senderSecretKey: mine) // message: X25519
}
