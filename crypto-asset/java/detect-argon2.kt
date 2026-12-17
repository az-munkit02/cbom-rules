import org.bouncycastle.crypto.params.Argon2Parameters

fun argon2Use() {
    // ruleid: crypto-java-argon2
    val builder = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id) // message: ARGON2_id
}
