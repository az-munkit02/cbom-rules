import hashlib
import hmac
import jwt
import bcrypt
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import rsa, ec

def demo(key, data, pw):
    a = hashlib.md5(data)  # expect MD5
    b = hashlib.sha256(data)  # expect SHA2
    c = hashlib.new("sha1", data)  # expect SHA1
    d = hmac.new(key, data, hashlib.sha256)  # expect HMAC
    e = Cipher(algorithms.AES(key), modes.ECB())  # expect AES
    f = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # expect RSA
    g = ec.generate_private_key(ec.SECP256R1())  # expect ECDSA
    h = jwt.encode({"a": 1}, key, algorithm="HS256")  # expect HMAC
    i = bcrypt.hashpw(pw, bcrypt.gensalt())  # expect BCRYPT
    return a, b, c, d, e, f, g, h, i
