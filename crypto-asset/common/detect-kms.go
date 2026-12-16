package main

func kmsUse() {
	// ruleid: crypto-aws-kms
	_ = &kms.CreateKeyInput{KeySpec: types.KeySpecEccNistP256} // message: EccNistP256
	// ruleid: crypto-aws-kms-symmetric-default
	_ = &kms.EncryptInput{EncryptionAlgorithm: types.EncryptionAlgorithmSpecSymmetricDefault} // message: AES-256-GCM (AWS KMS SYMMETRIC_DEFAULT)
	// ruleid: crypto-gcp-kms
	_ = kmspb.CryptoKeyVersion_EC_SIGN_P384_SHA384 // message: EC_SIGN_P384_SHA384
	// ruleid: crypto-gcp-kms
	_ = kmspb.CryptoKeyVersion_AES_256_GCM // message: AES_256_GCM
	// ruleid: crypto-azure-key-vault
	_ = azkeys.SignatureAlgorithmES256 // message: ES256
	// ruleid: crypto-vault-transit
	_ = map[string]any{"type": "aes256-gcm96"} // message: aes256-gcm96
}
