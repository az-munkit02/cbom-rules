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
