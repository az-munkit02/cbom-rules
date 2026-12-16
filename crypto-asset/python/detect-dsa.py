from cryptography.hazmat.primitives.asymmetric import dsa
from Crypto.PublicKey import DSA


def dsa_use(bits):
    # ruleid: python-dsa
    dsa.generate_private_key(key_size=2048)  # message: DSA-2048
    # ruleid: python-dsa-variable-size
    dsa.generate_private_key(key_size=bits)  # message: DSA
    # ruleid: python-dsa
    DSA.generate(3072)  # message: DSA-3072
