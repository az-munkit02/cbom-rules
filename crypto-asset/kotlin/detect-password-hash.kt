import korlibs.crypto.PBKDF2
import korlibs.crypto.SHA256

fun kryptoKdfs(password: ByteArray, salt: ByteArray, hasher: korlibs.crypto.Hasher) {
    // ruleid: kotlin-krypto-pbkdf2
    val a = PBKDF2.pbkdf2WithHmacSHA256(password, salt, 600000, 256) // message: PBKDF2-SHA256
    // ruleid: kotlin-krypto-pbkdf2
    val b = PBKDF2.pbkdf2WithHmacSHA1(password, salt, 4096, 160) // message: PBKDF2-SHA1
    // ruleid: kotlin-krypto-pbkdf2
    val c = PBKDF2.pbkdf2WithHmacSHA512(password, salt, 210000, 512) // message: PBKDF2-SHA512
    // ruleid: kotlin-krypto-pbkdf2-hasher
    val d = PBKDF2.pbkdf2(password, salt, 600000, 256, SHA256()) // message: PBKDF2-SHA256
    // ruleid: kotlin-krypto-pbkdf2-variable-hash
    val e = PBKDF2.pbkdf2(password, salt, 600000, 256, hasher) // message: PBKDF2
    // ruleid: kotlin-krypto-pbkdf2-hasher
    val f = PBKDF2.pbkdf2(password = password, salt = salt, iterationCount = 4096, keySizeInBits = 256, hasher = SHA256()) // message: PBKDF2-SHA256
    // ruleid: kotlin-krypto-pbkdf2-variable-hash
    val g = PBKDF2.pbkdf2(password = password, salt = salt, iterationCount = 4096, keySizeInBits = 256, hasher = hasher) // message: PBKDF2
    // ruleid: kotlin-krypto-pbkdf2
    val h = PBKDF2.pbkdf2WithHmacSHA1(password = password, salt = salt, iterationCount = 4096, 160) // message: PBKDF2-SHA1
}
