import boto3
import hvac
from google.cloud import kms as gkms

kms = boto3.client("kms")
kms.create_key(KeySpec="RSA_3072", KeyUsage="SIGN_VERIFY")  # expect RSA
kms.sign(KeyId="k", Message=b"m", SigningAlgorithm="ECDSA_SHA_384")  # expect ECDSA
kms.generate_mac(KeyId="k", Message=b"m", MacAlgorithm="HMAC_SHA_256")  # expect HMAC
kms.create_key(KeySpec="ML_KEM_768", KeyUsage="KEY_AGREEMENT")  # expect ML-KEM
alg = gkms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.PQ_SIGN_ML_DSA_65  # expect ML-DSA
hvac.Client().secrets.transit.create_key(name="k", key_type="ecdsa-p384")  # expect ECDSA
