from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey


def pyca_pqc_use(mlkem_pub, public, sig, data, ks):
    # ruleid: python-pyca-mlkem
    kem = MLKEM768PrivateKey.generate()  # message: ML-KEM-768
    # ruleid: python-pyca-mlkem
    pqc_secret, pqc_ciphertext = MLKEM768PublicKey.from_public_bytes(  # message: ML-KEM-768
        mlkem_pub
    ).encapsulate()
    # ruleid: python-pyca-mldsa
    pq = mldsa.MLDSA44PrivateKey.generate()  # message: ML-DSA-44
    # ruleid: python-pyca-mldsa
    mldsa.MLDSA44PublicKey.from_public_bytes(public[:1312]).verify(sig, data)  # message: ML-DSA-44
    # ok: python-pyca-mldsa
    if not ks or not all(isinstance(k, MLDSA65PublicKey) for k in ks): raise SystemExit("refused")
