# ruleid: crypto-aws-kms
kms.create_key(KeySpec="RSA_3072", KeyUsage="SIGN_VERIFY")  # message: RSA_3072
# ruleid: crypto-vault-transit
hvac.Client().secrets.transit.create_key(name="k", key_type="ecdsa-p384")  # message: ecdsa-p384
