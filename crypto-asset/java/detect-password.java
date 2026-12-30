class PasswordUse {
    // ruleid: spring-delegating-password-encoder-default
    private static final PasswordEncoder ENCODER = PasswordEncoderFactories.createDelegatingPasswordEncoder(); // message: bcrypt
    // ruleid: spring-argon2-encoder-default
    private final PasswordEncoder passwordEncoder = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(); // message: Argon2
    // ruleid: spring-bcrypt
    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder(BCRYPT_STRENGTH); // message: bcrypt

    PasswordEncoder use(String password, String storedPassword) {
        // ruleid: spring-bcrypt
        BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(); // message: bcrypt
        // ruleid: spring-bcrypt
        pass = BCrypt.hashpw(password, BCrypt.gensalt(_workload)); // message: bcrypt
        // ruleid: spring-bcrypt
        if (BCrypt.checkpw(password, storedPassword)) result = true; // message: bcrypt
        // ruleid: spring-argon2-encoder-default
        return new Argon2PasswordEncoder(ARGON2_SALT_LENGTH, ARGON2_HASH_LENGTH, ARGON2_PARALLELISM, ARGON2_MEMORY, ARGON2_ITERATIONS); // message: Argon2
        // ruleid: spring-pbkdf2-algorithm-enum
        return new Pbkdf2PasswordEncoder("", GLFTPD_SHA_SALT_LEN, GLFTPD_ITERATIONS, Pbkdf2PasswordEncoder.SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA1); // message: PBKDF2WithHmacSHA1
    }
}
