import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac

class JcaUse {
    fun jca(data: ByteArray) {
        // ruleid: crypto-literal-algorithm
        val cipher = Cipher.getInstance("AES/GCM/NoPadding") // message: AES/GCM/NoPadding
        // ruleid: crypto-literal-algorithm
        val keyGen = KeyGenerator.getInstance("AES") // message: AES
        // ruleid: crypto-literal-algorithm
        val digest = MessageDigest.getInstance("SHA-256").digest(data) // message: SHA-256
        // ruleid: crypto-literal-algorithm
        val mac = Mac.getInstance("HmacSHA256") // message: HmacSHA256
        // ruleid: crypto-literal-algorithm
        val signer = Signature.getInstance("SHA256withECDSA") // message: SHA256withECDSA
        // ruleid: crypto-literal-algorithm
        val rsa = KeyPairGenerator.getInstance("RSA").apply { initialize(3072) } // message: RSA
    }

    fun bouncyCastle(data: ByteArray) {
        // ruleid: crypto-literal-algorithm
        val cipher = Cipher.getInstance("AES/CBC/PKCS7Padding", "BC") // message: AES/CBC/PKCS7Padding
        // ruleid: crypto-literal-algorithm
        val keyGen = KeyGenerator.getInstance("AES", "BC") // message: AES
        // ruleid: crypto-literal-algorithm
        val digest = MessageDigest.getInstance("SHA-256", "BC") // message: SHA-256
        // ruleid: crypto-literal-algorithm
        val mac = Mac.getInstance("HMac-SHA256", "BC") // message: HMac-SHA256
        // ruleid: crypto-literal-algorithm
        val signer = Signature.getInstance("ECDSA", "BC") // message: ECDSA
        // ruleid: crypto-literal-algorithm
        val rsa = KeyPairGenerator.getInstance("RSA", "BC") // message: RSA
        // ok: crypto-literal-algorithm
        val provider = "BC"
    }
}
