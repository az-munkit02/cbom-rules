import korlibs.crypto.AES
import korlibs.crypto.CipherMode
import korlibs.crypto.CipherPadding

fun kryptoCiphers(data: ByteArray, key: ByteArray, iv: ByteArray) {
    // ruleid: kotlin-krypto-aes-mode
    val a = AES.encryptAesCbc(data, key, iv, CipherPadding.PKCS7Padding) // message: AES-Cbc
    // ruleid: kotlin-krypto-aes-mode
    val b = AES.decryptAesEcb(data, key, CipherPadding.PKCS7Padding) // message: AES-Ecb
    // ruleid: kotlin-krypto-aes-mode
    val c = AES.encryptAesCtr(data, key, iv, CipherPadding.NoPadding) // message: AES-Ctr
    // ruleid: kotlin-krypto-aes-cipher-mode
    val d = AES(key)[CipherMode.CBC, CipherPadding.PKCS7Padding, iv].encrypt(data) // message: AES-CBC
    // ruleid: kotlin-krypto-aes-cipher-mode
    val e = AES(key)[CipherMode.ECB, CipherPadding.PKCS7Padding].decrypt(data) // message: AES-ECB
    // ruleid: kotlin-krypto-aes
    val cipher = AES(key) // message: AES
    // ok: kotlin-krypto-aes
    val mode = CipherMode.CBC
}
