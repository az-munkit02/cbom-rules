import com.auth0.jwt.algorithms.Algorithm
import io.jsonwebtoken.SignatureAlgorithm
import java.security.KeyPairGenerator
import javax.crypto.KeyAgreement

class GenericUse {
    fun use(secret: String) {
        // ruleid: crypto-java-key-algorithm
        val kpg = KeyPairGenerator.getInstance("EC") // message: EC
        // ruleid: crypto-java-key-algorithm
        val bc = KeyPairGenerator.getInstance("EC", "BC") // message: EC
        // ruleid: crypto-java-key-algorithm
        val agreement = KeyAgreement.getInstance("ECDH") // message: ECDH
        // ruleid: crypto-java-jwt-enum
        val alg = SignatureAlgorithm.HS256 // message: HS256
        // ruleid: crypto-java-jwt-enum
        val jwt = Algorithm.HMAC256(secret) // message: HMAC256
    }
}
