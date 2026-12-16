import hashlib
import hmac
from hashlib import sha384

import argon2
import bcrypt
import itsdangerous
import jwt
import paramiko
import rsa as rsa_lib
from argon2 import PasswordHasher
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from Crypto.Cipher import AES, DES3, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC, RSA
from Crypto.Signature import pss
from django.contrib.auth.hashers import make_password
from nacl.public import PrivateKey
from nacl.signing import SigningKey
from OpenSSL import crypto


def stdlib(key, data, pw, salt):
    a = hashlib.md5(data)  # expect MD5
    b = hashlib.sha3_256(data)  # expect SHA3
    c = sha384(data)  # expect SHA2
    d = hmac.new(key, data, hashlib.sha256)  # expect HMAC
    e = hmac.new(key, data, digestmod="sha512")  # expect HMAC
    f = hashlib.pbkdf2_hmac("sha256", pw, salt, 600000)  # expect PBKDF2
    g = hashlib.scrypt(pw, salt=salt, n=16384, r=8, p=1)  # expect SCRYPT
    return a, b, c, d, e, f, g


def pyca(key, data):
    k1 = rsa.generate_private_key(public_exponent=65537, key_size=3072)  # expect RSA
    k2 = ec.generate_private_key(ec.SECP384R1())  # expect ECDSA
    k3 = Ed25519PrivateKey.generate()  # expect EDDSA
    k4 = X25519PrivateKey.generate()  # expect ECDH
    k5 = dsa.generate_private_key(key_size=2048)  # expect DSA
    k6 = dh.generate_parameters(generator=2, key_size=2048)  # expect DH
    s = k1.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())  # expect RSA
    c1 = Cipher(algorithms.AES(key), modes.GCM(b"0" * 12))  # expect AES
    c2 = Cipher(algorithms.TripleDES(key), modes.CBC(b"0" * 8))  # expect 3DES
    c3 = AESGCM(key)  # expect AES
    c4 = ChaCha20Poly1305(key)  # expect CHACHA20
    h = hashes.Hash(hashes.SHA1())  # expect SHA1
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"s", iterations=600000)  # expect PBKDF2
    kdf2 = Scrypt(salt=b"s", length=32, n=2**14, r=8, p=1)  # expect SCRYPT
    f = Fernet(key)  # expect AES
    return k1, k2, k3, k4, k5, k6, s, c1, c2, c3, c4, h, kdf, kdf2, f


def pycryptodome(key, data):
    a = AES.new(key, AES.MODE_ECB)  # expect AES
    b = DES3.new(key, DES3.MODE_CBC)  # expect 3DES
    h = SHA256.new(data)  # expect SHA2
    k = RSA.generate(1024)  # expect RSA
    e = ECC.generate(curve="P-256")  # expect ECDSA
    o = PKCS1_OAEP.new(k)  # expect RSA
    s = pss.new(k)  # expect RSA
    return a, b, h, k, e, o, s


def other_libs(payload, secret, pw):
    t = jwt.encode(payload, secret)  # expect HMAC
    u = itsdangerous.URLSafeTimedSerializer(secret)  # expect HMAC
    p = bcrypt.hashpw(pw, bcrypt.gensalt())  # expect BCRYPT
    a = PasswordHasher()  # expect ARGON2
    a2 = argon2.PasswordHasher(type=argon2.Type.I)  # expect ARGON2
    r = rsa_lib.newkeys(2048)  # expect RSA
    n1 = SigningKey.generate()  # expect EDDSA
    n2 = PrivateKey.generate()  # expect ECDH
    pk = crypto.PKey()
    pk.generate_key(crypto.TYPE_RSA, 2048)  # expect RSA
    sk = paramiko.RSAKey.generate(bits=4096)  # expect RSA
    d = make_password(pw)  # expect ARGON2
    return t, u, p, a, a2, r, n1, n2, pk, sk, d


JWE_HEADER = {"alg": "RSA-OAEP-256", "enc": "A256GCM"}  # expect RSA
JWE_ENC = "A128CBC-HS256"  # expect AES
