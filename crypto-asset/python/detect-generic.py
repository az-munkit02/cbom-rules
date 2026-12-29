from nacl import bindings
from nacl.bindings import (
    crypto_secretstream_xchacha20poly1305_state as Stream,
    crypto_secretstream_xchacha20poly1305_init_push as stream_writer,
    crypto_secretstream_xchacha20poly1305_init_pull as stream_reader,
    crypto_secretstream_xchacha20poly1305_push as push,
    crypto_secretstream_xchacha20poly1305_pull as pull,
    crypto_secretstream_xchacha20poly1305_HEADERBYTES as HEADER,
)
from cryptography.hazmat.primitives.keywrap import aes_key_wrap, aes_key_unwrap
from cryptography.hazmat.primitives import keywrap
from hashlib import sha512
from cryptography.hazmat.decrepit.ciphers import algorithms as decrepit_algorithms
from cryptography.hazmat.primitives.ciphers import Cipher as _Cipher, algorithms as _algorithms, modes as _modes
import tink
import nacl.hash
import nacl.public
import nacl.secret
import oqs
from Crypto.Cipher import ARC2, CAST, DES, DES3, Blowfish, ChaCha20, Salsa20
from Crypto.Hash import HMAC, SHA1, SHA224, SHA384, SHA512
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCMSIV, AESOCB3, ChaCha20Poly1305
from oqs import Signature
from tink import aead, mac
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


def pycryptodome_use(key, iv, d):
    # ruleid: python-pycryptodome-new
    DES.new(key)  # message: DES
    # ruleid: python-pycryptodome-new-mode
    DES3.new(key, DES3.MODE_CBC, iv)  # message: DES3-MODE_CBC
    # ruleid: python-pycryptodome-new
    Blowfish.new(key)  # message: Blowfish
    # ruleid: python-pycryptodome-new-mode
    ARC2.new(key, ARC2.MODE_ECB)  # message: ARC2-MODE_ECB
    # ruleid: python-pycryptodome-cast-mode
    CAST.new(key, CAST.MODE_CBC, iv)  # message: CAST5-MODE_CBC
    # ruleid: python-pycryptodome-cast
    CAST.new(key)  # message: CAST5
    # ruleid: python-pycryptodome-new
    ChaCha20.new(key=key)  # message: ChaCha20
    # ruleid: python-pycryptodome-new
    Salsa20.new(key=key)  # message: Salsa20
    # ruleid: python-pycryptodome-new
    SHA1.new(d)  # message: SHA1
    # ruleid: python-pycryptodome-new
    SHA224.new(d)  # message: SHA224
    # ruleid: python-pycryptodome-new
    SHA384.new(d)  # message: SHA384
    # ruleid: python-pycryptodome-new
    SHA512.new(d)  # message: SHA512
    # ruleid: python-pycryptodome-new
    HMAC.new(key, digestmod=SHA512)  # message: HMAC


def hash_use(d, pw, salt):
    # ruleid: python-algorithm-named-call
    hashlib.sha1(d)  # message: sha1
    # ruleid: python-algorithm-named-call
    hashlib.sha224(d)  # message: sha224
    # ruleid: python-algorithm-named-call
    hashlib.sha384(d)  # message: sha384
    # ruleid: python-algorithm-named-call
    hashlib.sha512(d)  # message: sha512
    # ruleid: python-algorithm-named-call
    hashlib.md5(d)  # message: md5
    # ruleid: python-algorithm-named-call
    hashlib.blake2b(d)  # message: blake2b
    # ruleid: python-algorithm-named-call
    hashlib.blake2s(d)  # message: blake2s
    # ruleid: python-algorithm-named-call
    hashlib.scrypt(pw, salt=salt, n=16384, r=8, p=1)  # message: scrypt
    # ruleid: python-algorithm-named-call
    hashes.SHA1()  # message: SHA1
    # ruleid: python-algorithm-named-call
    hashes.SHA224()  # message: SHA224
    # ruleid: python-algorithm-named-call
    hashes.SHA256()  # message: SHA256
    # ruleid: python-algorithm-named-call
    hashes.SHA384()  # message: SHA384
    # ruleid: python-algorithm-named-call
    hashes.SHA512()  # message: SHA512
    # ruleid: python-algorithm-named-call
    hashes.SHA3_224()  # message: SHA3_224
    # ruleid: python-algorithm-named-call
    hashes.SHA3_256()  # message: SHA3_256
    # ruleid: python-algorithm-named-call
    hashes.SHA3_384()  # message: SHA3_384
    # ruleid: python-algorithm-named-call
    hashes.SHA3_512()  # message: SHA3_512
    # ruleid: python-algorithm-named-call
    hashes.BLAKE2b(64)  # message: BLAKE2b
    # ruleid: python-algorithm-named-call
    hashes.BLAKE2s(32)  # message: BLAKE2s
    # ruleid: python-algorithm-named-call
    hashes.MD5()  # message: MD5
    # ruleid: python-algorithm-named-call
    hashes.SM3()  # message: SM3


def pyca_cipher_use(key, nonce):
    # ruleid: python-pyca-cipher
    algorithms.TripleDES(key)  # message: TripleDES
    # ruleid: python-pyca-cipher
    algorithms.Camellia(key)  # message: Camellia
    # ruleid: python-pyca-cipher
    algorithms.CAST5(key)  # message: CAST5
    # ruleid: python-pyca-cipher
    algorithms.IDEA(key)  # message: IDEA
    # ruleid: python-pyca-cipher
    algorithms.SEED(key)  # message: SEED
    # ruleid: python-pyca-cipher
    algorithms.SM4(key)  # message: SM4
    # ruleid: python-pyca-aead
    AESOCB3(key)  # message: AESOCB3
    # ruleid: python-pyca-aead
    AESCCM(key)  # message: AESCCM
    # ruleid: python-pyca-aead
    AESGCMSIV(key)  # message: AESGCMSIV
    # ruleid: python-pyca-aead
    ChaCha20Poly1305(key)  # message: ChaCha20Poly1305


def pynacl_use(key, sk, pk, msg):
    # ruleid: python-pynacl-xsalsa20
    nacl.secret.SecretBox(key)  # message: XSalsa20-Poly1305
    # ruleid: python-pynacl-xsalsa20
    nacl.public.Box(sk, pk)  # message: XSalsa20-Poly1305
    # ruleid: python-pynacl-xsalsa20
    nacl.public.SealedBox(pk)  # message: XSalsa20-Poly1305
    # ruleid: python-pynacl-aead
    nacl.secret.Aead(key)  # message: XChaCha20-Poly1305
    # ruleid: python-algorithm-named-call
    nacl.hash.sha256(msg)  # message: sha256
    # ruleid: python-algorithm-named-call
    nacl.hash.blake2b(msg)  # message: blake2b


def tink_use():
    # ruleid: python-tink-key-template
    tink.new_keyset_handle(aead.aead_key_templates.AES256_GCM)  # message: AES256_GCM
    # ruleid: python-tink-key-template
    aead.aead_key_templates.AES128_CTR_HMAC_SHA256  # message: AES128_CTR_HMAC_SHA256
    # ruleid: python-tink-key-template
    aead.aead_key_templates.AES256_EAX  # message: AES256_EAX
    # ruleid: python-tink-key-template
    aead.aead_key_templates.AES256_GCM_SIV  # message: AES256_GCM_SIV
    # ruleid: python-tink-key-template
    aead.aead_key_templates.XCHACHA20_POLY1305  # message: XCHACHA20_POLY1305
    # ruleid: python-tink-key-template
    mac.mac_key_templates.HMAC_SHA256  # message: HMAC_SHA256
    # ruleid: python-tink-key-template
    tink.signature.signature_key_templates.ECDSA_P256  # message: ECDSA_P256
    # ok: python-tink-key-template
    aead.aead_key_templates.create_aes_gcm_key_template(16)


def oqs_use(alg):
    # ruleid: python-oqs
    oqs.KeyEncapsulation("Kyber512")  # message: Kyber512
    # ruleid: python-oqs
    oqs.KeyEncapsulation("Kyber768")  # message: Kyber768
    # ruleid: python-oqs
    oqs.KeyEncapsulation("Kyber1024")  # message: Kyber1024
    # ruleid: python-oqs
    oqs.KeyEncapsulation("ML-KEM-512")  # message: ML-KEM-512
    # ruleid: python-oqs
    oqs.KeyEncapsulation("ML-KEM-768")  # message: ML-KEM-768
    # ruleid: python-oqs
    oqs.KeyEncapsulation("ML-KEM-1024", secret_key=None)  # message: ML-KEM-1024
    # ruleid: python-oqs
    Signature("ML-DSA-44")  # message: ML-DSA-44
    # ruleid: python-oqs
    oqs.Signature("ML-DSA-65")  # message: ML-DSA-65
    # ruleid: python-oqs
    oqs.Signature("ML-DSA-87")  # message: ML-DSA-87
    # ruleid: python-oqs
    oqs.Signature("Falcon-512")  # message: Falcon-512
    # ruleid: python-oqs
    oqs.Signature("Falcon-1024")  # message: Falcon-1024
    # ruleid: python-oqs
    oqs.Signature("SPHINCS+-SHA2-128f-simple")  # message: SPHINCS+-SHA2-128f-simple
    # ruleid: python-oqs
    oqs.Signature("SPHINCS+-SHA2-192f-simple")  # message: SPHINCS+-SHA2-192f-simple
    # ruleid: python-oqs
    oqs.Signature("SPHINCS+-SHAKE-256s-simple")  # message: SPHINCS+-SHAKE-256s-simple
    # ok: python-oqs
    oqs.KeyEncapsulation(alg)


def pyca_alias_use(key, iv):
    # ruleid: python-pyca-cipher-mode
    _Cipher(_algorithms.TripleDES(key), _modes.ECB())  # message: TripleDES-ECB
    # ruleid: python-pyca-cipher
    _algorithms.AES(key)  # message: AES
    # ruleid: python-pyca-cipher-mode
    Cipher(decrepit_algorithms.TripleDES(key), modes.CBC(iv))  # message: TripleDES-CBC
    # ruleid: python-pyca-cipher
    decrepit_algorithms.Blowfish(key)  # message: Blowfish


def nacl_bindings_use(self, key, source, out, encoded, ciphertext, header, full_nonce, nonce, pk, sk, msg, cipher_b64, nonce_b64):
    # ruleid: python-nacl-bindings-xchacha20poly1305
    state = Stream()  # message: XChaCha20-Poly1305
    # ruleid: python-nacl-bindings-xchacha20poly1305
    out.write(STREAM + stream_writer(state, self._key(key)))  # message: XChaCha20-Poly1305
    # ruleid: python-nacl-bindings-xchacha20poly1305
    header = push(state, encoded, STREAM)  # message: XChaCha20-Poly1305
    # ruleid: python-nacl-bindings-xchacha20poly1305
    stream_reader(state, source.read(HEADER), self._key(key))  # message: XChaCha20-Poly1305
    # ruleid: python-nacl-bindings-xchacha20poly1305
    raw, tag = pull(state, source.read(size), STREAM)  # message: XChaCha20-Poly1305
    # ruleid: python-nacl-bindings-xchacha20poly1305
    return bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(ciphertext, header, full_nonce, self.key)  # message: XChaCha20-Poly1305
    # ruleid: python-nacl-bindings-chacha20poly1305
    bindings.crypto_aead_chacha20poly1305_ietf_encrypt(msg, header, nonce, key)  # message: ChaCha20-Poly1305
    # ruleid: python-nacl-bindings-aes256gcm
    bindings.crypto_aead_aes256gcm_encrypt(msg, header, nonce, key)  # message: AES-256-GCM
    # ruleid: python-nacl-bindings-aegis128l
    bindings.crypto_aead_aegis128l_encrypt(msg, header, nonce, key)  # message: AEGIS-128L
    # ruleid: python-nacl-bindings-aegis256
    bindings.crypto_aead_aegis256_decrypt(msg, header, nonce, key)  # message: AEGIS-256
    # ruleid: python-nacl-bindings-xsalsa20
    bindings.crypto_secretbox_easy(msg, nonce, key)  # message: XSalsa20-Poly1305
    # ruleid: python-nacl-bindings-xsalsa20
    bindings.crypto_box_seal(msg, pk)  # message: XSalsa20-Poly1305
    # ruleid: python-nacl-bindings-x25519
    pk, sk = bindings.crypto_box_keypair()  # message: X25519
    # ruleid: python-nacl-bindings-x25519
    bindings.crypto_scalarmult_base(sk)  # message: X25519
    # ruleid: python-nacl-bindings-ed25519
    bindings.crypto_sign_keypair()  # message: Ed25519
    # ruleid: python-nacl-bindings-ed25519
    bindings.crypto_scalarmult_ed25519_base(sk)  # message: Ed25519
    # ruleid: python-nacl-bindings-blake2b
    bindings.crypto_generichash_blake2b_salt_personal(msg)  # message: BLAKE2b
    # ruleid: python-nacl-bindings-sha
    bindings.crypto_hash_sha256(msg)  # message: SHA-256
    # ok: python-nacl-bindings-xchacha20poly1305
    bindings.crypto_secretstream_xchacha20poly1305_ABYTES


def nacl_bindings_local_import(cipher_b64, nonce_b64, key):
    from nacl.bindings import crypto_secretbox_open
    # ruleid: python-nacl-bindings-xsalsa20
    return crypto_secretbox_open(b64decode(cipher_b64), b64decode(nonce_b64), key)  # message: XSalsa20-Poly1305


def pyca_keywrap_use(kek_bytes, dek, wrapped_key):
    # ruleid: python-pyca-keywrap
    wrapped_key = aes_key_wrap(kek_bytes, dek)  # message: AES-KW
    # ruleid: python-pyca-keywrap
    return aes_key_unwrap(kek_bytes, wrapped_key)  # message: AES-KW
    # ruleid: python-pyca-keywrap-padding
    keywrap.aes_key_wrap_with_padding(kek_bytes, dek)  # message: AES-KWP


def pyca_aead_generate_key():
    # ruleid: python-pyca-aead
    dek = AESGCM.generate_key(bit_length=256)  # message: AESGCM


async def hashlib_reference_use(data, key, name):
    # ruleid: python-hashlib-reference
    if (await asyncio.to_thread(hashlib.sha256, data)).hexdigest() == key:  # message: sha256
        pass
    if name == "sha384":
        # ruleid: python-hashlib-reference
        return hashlib.sha384  # message: sha384
    # ruleid: python-hashlib-reference
    return sha512  # message: sha512
    # ok: python-hashlib-reference
    hashlib.new(name)


class ReviewContract(BaseModel):
    # ok: python-hashlib-reference
    sha512: str = Field(pattern="^[0-9a-f]{64}$")


def hashlib_reference_assign(compute):
    # ok: python-hashlib-reference
    sha512 = compute()
    # ruleid: python-hashlib-reference
    HASH: Callable = hashlib.sha384  # message: sha384
