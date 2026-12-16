from cryptography.hazmat.primitives.asymmetric import dh


def dh_use(bits):
    # ruleid: python-dh
    dh.generate_parameters(generator=2, key_size=2048)  # message: DH-2048
    # ruleid: python-dh-variable-size
    dh.generate_parameters(generator=2, key_size=bits)  # message: DH
