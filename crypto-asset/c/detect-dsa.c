void dsa_use(DSA *d, int bits) {
    // ruleid: c-dsa-size
    DSA_generate_parameters_ex(d, 2048, NULL, 0, NULL, NULL, NULL); // message: DSA-2048
    // ruleid: c-dsa-variable-size
    DSA_generate_parameters_ex(d, bits, NULL, 0, NULL, NULL, NULL); // message: DSA
    // ruleid: c-dsa
    DSA_generate_key(d); // message: DSA
}
