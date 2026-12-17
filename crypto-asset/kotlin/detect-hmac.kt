import korlibs.crypto.HMAC

fun kryptoMacs(key: ByteArray, data: ByteArray) {
    // ruleid: kotlin-krypto-hmac
    val a = HMAC.hmacSHA256(key, data) // message: HMAC-SHA256
    // ruleid: kotlin-krypto-hmac
    val b = HMAC.hmacSHA1(key, data) // message: HMAC-SHA1
    // ruleid: kotlin-krypto-hmac
    val c = HMAC.hmacSHA512(key, data) // message: HMAC-SHA512
    // ruleid: kotlin-krypto-hmac
    val d = HMAC.hmacMD5(key, data) // message: HMAC-MD5
    // ruleid: kotlin-krypto-hmac
    val e = HMAC.hmacSHA512(key = key, data) // message: HMAC-SHA512
    // ruleid: kotlin-krypto-hmac
    val f = HMAC.hmacSHA1(key = key, data = data) // message: HMAC-SHA1
}
