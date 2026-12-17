import korlibs.crypto.MD4
import korlibs.crypto.MD5
import korlibs.crypto.SHA1
import korlibs.crypto.SHA256
import korlibs.crypto.SHA3_224
import korlibs.crypto.SHA3_256
import korlibs.crypto.SHA512
import korlibs.crypto.hash
import korlibs.crypto.sha256

fun kryptoDigests(data: ByteArray) {
    // ruleid: kotlin-krypto-hash
    val a = SHA256.digest(data) // message: SHA256
    // ruleid: kotlin-krypto-hash
    val a2 = SHA512.digest(data = data) // message: SHA512
    // ruleid: kotlin-krypto-hash
    val b = SHA1.digest(data) // message: SHA1
    // ruleid: kotlin-krypto-hash
    val c = data.hash(SHA512) // message: SHA512
    // ruleid: kotlin-krypto-hash
    val d = SHA3_256.digest(data) // message: SHA3_256
    // ruleid: kotlin-krypto-hash
    val e = MD5.digest(data) // message: MD5
    // ruleid: kotlin-krypto-hash
    val f = MD4.digest(data) // message: MD4
    // ruleid: kotlin-krypto-hash
    val hasher = SHA256() // message: SHA256
    hasher.update(data)
    // ruleid: kotlin-krypto-hash
    val sha1 = SHA1().update(data).digest() // message: SHA1
    // ruleid: kotlin-krypto-hash
    val sha512 = SHA512() // message: SHA512
    // ruleid: kotlin-krypto-hash
    val sha3 = SHA3_256() // message: SHA3_256
    // ruleid: kotlin-krypto-hash
    val sha3small = SHA3_224.digest(data) // message: SHA3_224
    // ruleid: kotlin-krypto-hash
    val md5 = MD5() // message: MD5
    // ruleid: kotlin-krypto-hash
    val md4 = MD4() // message: MD4
    // ruleid: kotlin-krypto-hash-extension
    val g = data.sha256() // message: sha256
    // ruleid: kotlin-krypto-hash-extension
    val h = data.sha3_512() // message: sha3_512
    // ruleid: kotlin-krypto-hash-extension
    val i = data.md5() // message: md5
    // ok: kotlin-krypto-hash
    val size = SHA256.name
}
