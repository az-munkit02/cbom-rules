void ecc_use(EC_KEY *k, const char *curve, mbedtls_ecp_group *g) {
    // ruleid: c-ecdsa
    EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); // message: ECDSA
    // ruleid: c-ecdsa, c-ec-gen-curve
    EVP_EC_gen("P-384"); // message: ECDSA, EC-P-384
    // ruleid: c-ecdsa
    EVP_EC_gen(curve); // message: ECDSA
    // ruleid: c-ecdh
    ECDH_compute_key(out, 32, pub, k, NULL); // message: ECDH
    // ruleid: c-ed25519
    crypto_sign_keypair(pk, sk); // message: Ed25519
    // ruleid: c-x25519
    crypto_scalarmult(q, n, p); // message: X25519
    // ruleid: c-x25519-constant
    mbedtls_ecp_group_load(g, MBEDTLS_ECP_DP_CURVE25519); // message: X25519
    // ruleid: c-x448
    mbedtls_ecp_group_load(g, MBEDTLS_ECP_DP_CURVE448); // message: X448
}
