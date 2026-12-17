import Foundation
import Security

func keyTypes(tag: Data, derData: Data, bits: Int, data: Data, privateKey: SecKey, publicKey: SecKey) {
    let rsaQuery: [String: Any] = [
        // ruleid: swift-security-key-type
        kSecAttrKeyType as String: kSecAttrKeyTypeRSA, // message: RSA
        kSecAttrKeySizeInBits as String: bits,
    ]
    let rsaAttributes: [String: Any] = [
        // ruleid: swift-security-key-type, swift-security-rsa-size
        kSecAttrKeyType as String: kSecAttrKeyTypeRSA, // message: RSA, RSA-2048
        kSecAttrKeySizeInBits as String: 2048,
    ]
    let rsaFirst: [CFString: Any] = [
        // ruleid: swift-security-rsa-size
        kSecAttrKeySizeInBits: 1024, // message: RSA-1024
        // ruleid: swift-security-key-type
        kSecAttrKeyType: kSecAttrKeyTypeRSA, // message: RSA
    ]
    let ecQuery: [String: Any] = [
        kSecClass as String: kSecClassKey,
        // ruleid: swift-security-key-type
        kSecAttrKeyType as String: kSecAttrKeyTypeEC, // message: EC
        kSecReturnRef as String: false,
    ]
    let ecAttributes: [String: Any] = [
        // ruleid: swift-security-key-type, swift-security-ec-size
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, // message: ECSECPrimeRandom, EC-P-256
        kSecAttrKeySizeInBits as String: 256,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
    ]
    // ok: swift-security-key-type
    let tagKey = kSecAttrApplicationTag
}

func algorithms(privateKey: SecKey, publicKey: SecKey, data: Data) {
    var error: Unmanaged<CFError>?
    // ruleid: swift-security-algorithm
    let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM // message: eciesEncryptionCofactorVariableIVX963SHA256AESGCM
    let signature = SecKeyCreateSignature(
        privateKey,
        // ruleid: swift-security-algorithm
        .rsaSignatureMessagePKCS1v15SHA256, // message: rsaSignatureMessagePKCS1v15SHA256
        data as CFData,
        &error)
    // ruleid: swift-security-algorithm
    let ok = SecKeyVerifySignature(publicKey, .ecdsaSignatureMessageX962SHA256, data as CFData, signature!, &error) // message: ecdsaSignatureMessageX962SHA256
    // ruleid: swift-security-algorithm
    let legacy = SecKeyCreateSignature(privateKey, .rsaSignatureMessagePKCS1v15SHA1, data as CFData, &error) // message: rsaSignatureMessagePKCS1v15SHA1
    // ruleid: swift-security-algorithm
    let sealed = SecKeyCreateEncryptedData(publicKey, .rsaEncryptionOAEPSHA256, data as CFData, &error) // message: rsaEncryptionOAEPSHA256
    // ruleid: swift-security-algorithm
    let shared = SecKeyCopyKeyExchangeResult(privateKey, .ecdhKeyExchangeStandard, publicKey, [:] as CFDictionary, &error) // message: ecdhKeyExchangeStandard
    // ok: swift-security-algorithm
    let format = Format.rsaStyle
}
