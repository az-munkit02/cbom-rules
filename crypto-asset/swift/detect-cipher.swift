import CryptoKit
import CommonCrypto
import CryptoSwift
import Sodium

func cryptoKitCiphers(data: Data, key: SymmetricKey, combined: Data, kek: SymmetricKey) throws {
    // ruleid: swift-cryptokit-aes-gcm
    let box = try AES.GCM.seal(data, using: key) // message: AES-GCM
    // ruleid: swift-cryptokit-aes-gcm
    let sealed = try AES.GCM.SealedBox(combined: combined) // message: AES-GCM
    // ruleid: swift-cryptokit-aes-gcm
    let plain = try CryptoKit.AES.GCM.open(sealed, using: key) // message: AES-GCM
    // ruleid: swift-cryptokit-chachapoly
    let box2 = try ChaChaPoly.seal(data, using: key) // message: ChaCha20-Poly1305
    // ruleid: swift-cryptokit-aes-kw
    let wrapped = try AES.KeyWrap.wrap(key, using: kek) // message: AES-KW
    // ok: swift-cryptokit-aes-gcm
    let nonce = AES.GCM.Nonce()
}

func commonCryptoCiphers(key: [UInt8], data: [UInt8], out: inout [UInt8], moved: inout Int) {
    // ruleid: swift-commoncrypto-cipher
    let algorithm: CCAlgorithm = UInt32(kCCAlgorithmAES) // message: AES
    let status = CCCrypt(
        CCOperation(kCCEncrypt),
        // ruleid: swift-commoncrypto-cipher
        CCAlgorithm(kCCAlgorithmAES128), // message: AES128
        CCOptions(kCCOptionPKCS7Padding),
        key, key.count, nil, data, data.count, &out, out.count, &moved)
    // ruleid: swift-commoncrypto-cipher
    CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmDES), 0, key, 8, nil, data, data.count, &out, out.count, &moved) // message: DES
    // ruleid: swift-commoncrypto-cipher
    CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithm3DES), 0, key, 24, nil, data, data.count, &out, out.count, &moved) // message: 3DES
    // ruleid: swift-commoncrypto-cipher
    CCCrypt(CCOperation(kCCDecrypt), CCAlgorithm(kCCAlgorithmBlowfish), 0, key, 16, nil, data, data.count, &out, out.count, &moved) // message: Blowfish
    // ruleid: swift-commoncrypto-cast
    CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmCAST), 0, key, 16, nil, data, data.count, &out, out.count, &moved) // message: CAST5
    // ruleid: swift-commoncrypto-cipher
    CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmRC4), 0, key, 16, nil, data, data.count, &out, out.count, &moved) // message: RC4
    // ruleid: swift-commoncrypto-cipher
    CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmRC2), 0, key, 16, nil, data, data.count, &out, out.count, &moved) // message: RC2
    // ruleid: swift-commoncrypto-cipher, swift-commoncrypto-ecb
    CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode | kCCOptionPKCS7Padding), key, 16, nil, data, data.count, &out, out.count, &moved) // message: AES, AES-ECB
    // ruleid: swift-commoncrypto-cipher
    CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding), key, 16, nil, data, data.count, &out, out.count, &moved) // message: AES
}

func cryptoSwiftCiphers(key: [UInt8], iv: [UInt8], bytes: [UInt8], mode: BlockMode) throws {
    // ruleid: swift-cryptoswift-aes-mode
    let gcm = try AES(key: key, blockMode: GCM(iv: iv, mode: .combined), padding: .noPadding) // message: AES-GCM
    // ruleid: swift-cryptoswift-aes-mode
    let cbc = try AES(key: key, blockMode: CBC(iv: iv), padding: .pkcs7) // message: AES-CBC
    // ruleid: swift-cryptoswift-aes-mode
    let ecb = try AES(key: key, blockMode: ECB(), padding: .pkcs7) // message: AES-ECB
    // ruleid: swift-cryptoswift-aes
    let plain = try AES(key: key, iv: iv) // message: AES
    // ruleid: swift-cryptoswift-aes
    let chosen = try AES(key: key, blockMode: mode, padding: .pkcs7) // message: AES
    // ruleid: swift-cryptoswift-stream
    let chacha = try ChaCha20(key: key, iv: iv) // message: ChaCha20
    // ruleid: swift-cryptoswift-stream
    let xchacha = try XChaCha20(key: key, iv: iv) // message: XChaCha20
    // ruleid: swift-cryptoswift-stream
    let blowfish = try Blowfish(key: key, blockMode: CBC(iv: iv), padding: .pkcs7) // message: Blowfish
    // ruleid: swift-cryptoswift-stream
    let rabbit = try Rabbit(key: key, iv: iv) // message: Rabbit
    // ruleid: swift-cryptoswift-aead
    let sealed = try AEADChaCha20Poly1305.encrypt(bytes, key: key, iv: iv, authenticationHeader: []) // message: ChaCha20Poly1305
    // ruleid: swift-cryptoswift-aead
    let sealed2 = try AEADXChaCha20Poly1305.encrypt(bytes, key: key, iv: iv, authenticationHeader: []) // message: XChaCha20Poly1305
}

func sodiumCiphers(sodium: Sodium, message: [UInt8], key: [UInt8], peer: [UInt8], mine: [UInt8], sealed: [UInt8]) {
    // ruleid: swift-sodium-secretbox
    let a: [UInt8]? = sodium.secretBox.seal(message: message, secretKey: key) // message: XSalsa20-Poly1305
    // ruleid: swift-sodium-secretbox
    let b = sodium.secretBox.open(nonceAndAuthenticatedCipherText: sealed, secretKey: key) // message: XSalsa20-Poly1305
    // ruleid: swift-sodium-secretbox
    let c: [UInt8]? = sodium.box.seal(message: message, recipientPublicKey: peer, senderSecretKey: mine) // message: XSalsa20-Poly1305
    // ruleid: swift-sodium-aead
    let d = sodium.aead.xchacha20poly1305ietf.encrypt(message: message, secretKey: key) // message: xchacha20poly1305ietf
    // ruleid: swift-sodium-aead
    let e = sodium.aead.aes256gcm.encrypt(message: message, secretKey: key) // message: aes256gcm
    // ruleid: swift-sodium-aead
    let f = sodium.aead.aegis128l.encrypt(message: message, secretKey: key) // message: aegis128l
    // ruleid: swift-sodium-aead
    let g = sodium.aead.aegis256.encrypt(message: message, secretKey: key) // message: aegis256
    // ruleid: swift-sodium-aead
    let stream = sodium.secretStream.xchacha20poly1305.initPush(secretKey: key) // message: xchacha20poly1305
}
