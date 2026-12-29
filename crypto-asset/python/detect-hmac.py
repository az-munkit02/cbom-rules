from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import hmac as pyca_hmac
import hashlib
import hmac

import itsdangerous
import jwt
from itsdangerous import URLSafeTimedSerializer


def hmac_use(key, msg, payload, h):
    # ruleid: python-hmac
    hmac.new(key, msg, hashlib.sha256)  # message: HMAC-sha256
    # ruleid: python-hmac
    hmac.new(key, msg, digestmod="sha512")  # message: HMAC-sha512
    # ruleid: python-hmac-variable-hash
    hmac.new(key, msg, h)  # message: HMAC
    # ruleid: python-pyjwt-default
    jwt.encode(payload, key)  # message: HMAC
    # ok: python-pyjwt-default
    jwt.encode(payload, key, algorithm="RS256")
    # ruleid: python-itsdangerous-default
    itsdangerous.URLSafeTimedSerializer(key)  # message: HMAC
    # ruleid: python-itsdangerous-default
    URLSafeTimedSerializer(app.config["SECRET_KEY"])  # message: HMAC
    # ok: python-itsdangerous-default
    URLSafeTimedSerializer(key, signer_kwargs={"digest_method": hashlib.sha256})


def hmac_class_use(key, msg, algo):
    # ruleid: python-hmac
    hmac.HMAC(key, msg, hashlib.sha256)  # message: HMAC-sha256
    # ruleid: python-hmac
    hmac.HMAC(key, msg, digestmod="sha1")  # message: HMAC-sha1
    # ruleid: python-hmac-variable-hash
    hmac.HMAC(key, msg, algo)  # message: HMAC
    # ruleid: python-pyca-hmac
    pyca_hmac.HMAC(key, hashes.SHA256())  # message: HMAC-SHA256
    # ruleid: python-pyca-hmac-variable-hash
    pyca_hmac.HMAC(key, algo)  # message: HMAC
