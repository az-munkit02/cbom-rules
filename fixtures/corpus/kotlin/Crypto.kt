import java.security.KeyPairGenerator
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.Mac
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.SignatureAlgorithm
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder

fun demo(key: java.security.Key) {
    val a = MessageDigest.getInstance("MD5") // expect MD5
    val b = MessageDigest.getInstance("SHA-256") // expect SHA2
    val c = MessageDigest.getInstance("SHA-1") // expect SHA1
    val d = Mac.getInstance("HmacSHA256") // expect HMAC
    val e = Cipher.getInstance("AES/GCM/NoPadding") // expect AES
    val f = KeyPairGenerator.getInstance("RSA") // expect RSA
    val g = KeyPairGenerator.getInstance("EC") // expect ECDSA
    val h = Jwts.builder().signWith(key, SignatureAlgorithm.HS256) // expect HMAC
    val i = BCryptPasswordEncoder() // expect BCRYPT
}
