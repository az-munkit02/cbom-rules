package main

import (
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

func kmsUsage() {
	_ = &kms.CreateKeyInput{KeySpec: types.KeySpecEccNistP256} // expect ECDSA
	_ = &kms.SignInput{SigningAlgorithm: types.SigningAlgorithmSpecRsassaPssSha256} // expect RSA
	_ = &kms.CreateKeyInput{KeySpec: types.KeySpecMlDsa65} // expect ML-DSA
	_ = &kms.EncryptInput{EncryptionAlgorithm: types.EncryptionAlgorithmSpecSymmetricDefault} // expect AES
	_ = kmspb.CryptoKeyVersion_EC_SIGN_P384_SHA384 // expect ECDSA
	_ = kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256 // expect RSA
	_ = kmspb.CryptoKeyVersion_EC_SIGN_ED25519 // expect EDDSA
	_ = kmspb.CryptoKeyVersion_AES_256_GCM // expect AES
	_ = azkeys.SignatureAlgorithmES256 // expect ECDSA
	_ = azkeys.EncryptionAlgorithmRSAOAEP256 // expect RSA
	_ = azkeys.EncryptionAlgorithmA256GCM // expect AES
	_ = map[string]any{"type": "aes256-gcm96"} // expect AES
}
