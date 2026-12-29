from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from Crypto.PublicKey import RSA
from Crypto.Signature import pss


def rsa_use(bits, key, h):
    # ruleid: python-rsa-keygen-size
    rsa.generate_private_key(public_exponent=65537, key_size=3072)  # message: RSA-3072
    # ruleid: python-rsa-keygen-variable-size
    rsa.generate_private_key(public_exponent=65537, key_size=bits)  # message: RSA
    # ruleid: python-rsa-keygen-size
    RSA.generate(2048)  # message: RSA-2048
    # ruleid: python-rsa-keygen-variable-size
    RSA.generate(bits)  # message: RSA
    # ruleid: python-rsa
    RSA.import_key(key)  # message: RSA
    # ruleid: python-rsa-oaep
    padding.OAEP(mgf=padding.MGF1(algorithm=h), algorithm=h, label=None)  # message: RSA-OAEP
    # ruleid: python-rsa-pss
    pss.new(key)  # message: RSA-PSS
    # ruleid: python-rsa-pkcs1v15
    padding.PKCS1v15()  # message: RSA-PKCS1v15
    # ruleid: python-rsa-pss
    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)  # message: RSA-PSS
