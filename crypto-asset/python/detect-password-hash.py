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
    PasswordHasher()  # message: Argon2id
    # ruleid: python-argon2-type
    PasswordHasher(type=Type.I)  # message: Argon2I
    # ruleid: django-make-password
    make_password(pw)  # message: PBKDF2-SHA256 (Django default)


# ruleid: django-password-hashers
PASSWORD_HASHERS = ["django.contrib.auth.hashers.Argon2PasswordHasher", "x"]  # message: django.contrib.auth.hashers.Argon2PasswordHasher
