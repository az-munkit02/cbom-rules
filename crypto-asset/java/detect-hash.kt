import com.google.common.hash.Hashing
import org.apache.commons.codec.digest.DigestUtils

fun hashUse(data: ByteArray) {
    // ruleid: crypto-digest-helper
    val hex = DigestUtils.sha256Hex(data) // message: DigestUtils.sha256Hex
    // ruleid: crypto-digest-helper
    val fn = Hashing.sha256() // message: Hashing.sha256
}
