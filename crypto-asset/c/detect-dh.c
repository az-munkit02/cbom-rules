void dh_use(DH *dh, EVP_PKEY_CTX *c, int bits) {
    // ruleid: c-dh-size
    DH_generate_parameters_ex(dh, 2048, 2, NULL); // message: DH-2048
    // ruleid: c-dh-variable-size
    DH_generate_parameters_ex(dh, bits, 2, NULL); // message: DH
    // ruleid: c-dh-size
    EVP_PKEY_CTX_set_dh_paramgen_prime_len(c, 3072); // message: DH-3072
    // ruleid: c-dh-variable-size
    EVP_PKEY_CTX_set_dh_paramgen_prime_len(c, bits); // message: DH
    // ruleid: c-dh
    DH_generate_key(dh); // message: DH
}
