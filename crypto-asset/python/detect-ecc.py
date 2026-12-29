import nacl.public
import nacl.signing
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, x448, x25519
from Crypto.PublicKey import ECC


def ecc_use(curve, curve_name, peer):
    # ruleid: python-ec-curve
    k = ec.generate_private_key(ec.SECP384R1())  # message: SECP384R1
    # ruleid: python-ec-keygen-variable-curve
    ec.generate_private_key(curve)  # message: EC
    # ruleid: python-ecdsa
    k.sign(b"d", ec.ECDSA(hashes.SHA256()))  # message: ECDSA
    # ruleid: python-ecdh
    k.exchange(ec.ECDH(), peer)  # message: ECDH
    # ruleid: python-ecc-curve-name
    ECC.generate(curve="P-256")  # message: ECC-P-256
    # ruleid: python-ec-keygen-variable-curve
    ECC.generate(curve=curve_name)  # message: EC
    # ruleid: python-ed25519
    ed25519.Ed25519PrivateKey.generate()  # message: Ed25519
    # ruleid: python-ed25519
    nacl.signing.SigningKey.generate()  # message: Ed25519
    # ruleid: python-ed448
    ed448.Ed448PrivateKey.generate()  # message: Ed448
    # ruleid: python-x25519
    x25519.X25519PrivateKey.generate()  # message: X25519
    # ruleid: python-x448
    x448.X448PrivateKey.generate()  # message: X448

    # ruleid: python-x25519
    nacl.public.PrivateKey.generate()  # message: X25519
    # ruleid: python-x25519
    nacl.public.PublicKey(peer)  # message: X25519
