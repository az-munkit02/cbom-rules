from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.hazmat.primitives.kdf.kbkdf import KBKDFCMAC, KBKDFHMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF
import hashlib

import bcrypt
from argon2 import PasswordHasher, Type
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from django.contrib.auth.hashers import make_password


def kdf_use(pw, salt, name):
    # ruleid: python-pbkdf2
    hashlib.pbkdf2_hmac("sha256", pw, salt, 600000)  # message: PBKDF2-HMAC-sha256
    # ruleid: python-pbkdf2-variable-hash
    hashlib.pbkdf2_hmac(name, pw, salt, 600000)  # message: PBKDF2
    # ruleid: python-pyca-kdf
    PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600000)  # message: PBKDF2HMAC
    # ruleid: python-bcrypt
    bcrypt.hashpw(pw, bcrypt.gensalt(rounds=12))  # message: bcrypt
    # ruleid: python-argon2-default
    PasswordHasher()  # message: Argon2
    # ruleid: python-argon2-type
    PasswordHasher(type=Type.I)  # message: Argon2I
    # ruleid: django-make-password
    make_password(pw)  # message: PBKDF2-SHA256 (Django default)


# ruleid: django-password-hashers
PASSWORD_HASHERS = ["django.contrib.auth.hashers.Argon2PasswordHasher", "x"]  # message: django.contrib.auth.hashers.Argon2PasswordHasher


def pyca_kdf_use(salt, info, ctx):
    # ruleid: python-pyca-kdf
    Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)  # message: Scrypt
    # ruleid: python-pyca-kdf
    HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info)  # message: HKDF
    # ruleid: python-pyca-kdf
    HKDFExpand(algorithm=hashes.SHA256(), length=32, info=info)  # message: HKDFExpand
    # ruleid: python-pyca-kdf
    KBKDFHMAC(algorithm=hashes.SHA256(), mode=ctx.mode, length=32, rlen=4, llen=4, location=ctx.location, label=b"l", context=b"c", fixed=None)  # message: KBKDFHMAC
    # ruleid: python-pyca-kdf
    KBKDFCMAC(algorithm=algorithms.AES, mode=ctx.mode, length=32, rlen=4, llen=4, location=ctx.location, label=b"l", context=b"c", fixed=None)  # message: KBKDFCMAC
    # ruleid: python-pyca-kdf
    X963KDF(algorithm=hashes.SHA256(), length=32, sharedinfo=info)  # message: X963KDF
    # ruleid: python-pyca-kdf
    ConcatKDFHash(algorithm=hashes.SHA256(), length=32, otherinfo=info)  # message: ConcatKDFHash
