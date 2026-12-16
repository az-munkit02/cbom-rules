import hashlib
from Crypto.Cipher import AES, ARC4
from Crypto.Hash import SHA256
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generic_use(key, iv, d, nonce):
    # ruleid: python-algorithm-named-call
    hashlib.sha256(d)  # message: sha256
    # ruleid: python-pycryptodome-new-mode
    AES.new(key, AES.MODE_GCM, nonce=nonce)  # message: AES-MODE_GCM
    # ruleid: python-pycryptodome-new
    ARC4.new(key)  # message: ARC4
    # ruleid: python-pycryptodome-new
    SHA256.new(d)  # message: SHA256
    # ruleid: python-pyca-cipher-mode
    Cipher(algorithms.AES(key), modes.CBC(iv))  # message: AES-CBC
    # ruleid: python-pyca-cipher
    algorithms.ChaCha20(key, nonce)  # message: ChaCha20
    # ruleid: python-pyca-aead
    AESGCM(AESGCM.generate_key(bit_length=256))  # message: AESGCM
