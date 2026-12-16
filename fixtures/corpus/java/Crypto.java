import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

public class Crypto {
    void demo(java.security.Key key) throws Exception {
        var a = MessageDigest.getInstance("MD5"); // expect MD5
        var b = MessageDigest.getInstance("SHA-256"); // expect SHA2
        var c = MessageDigest.getInstance("SHA-1"); // expect SHA1
        var d = Mac.getInstance("HmacSHA256"); // expect HMAC
        var e = Cipher.getInstance("AES/GCM/NoPadding"); // expect AES
        var f = KeyPairGenerator.getInstance("RSA"); // expect RSA
        var g = KeyPairGenerator.getInstance("EC"); // expect ECDSA
        var h = Jwts.builder().signWith(key, SignatureAlgorithm.HS256); // expect HMAC
        var i = new BCryptPasswordEncoder(); // expect BCRYPT
    }
}
