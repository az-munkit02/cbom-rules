package main

func rsaUse(r *rsa.PrivateKey, d []byte, bits int) {
	// ruleid: go-rsa-keygen-size
	_, _ = rsa.GenerateKey(rand.Reader, 3072) // message: RSA-3072
	// ruleid: go-rsa-keygen-variable-size
	_, _ = rsa.GenerateKey(rand.Reader, bits) // message: RSA
	// ruleid: go-rsa-keygen-size
	_, _ = rsa.GenerateMultiPrimeKey(rand.Reader, 3, 4096) // message: RSA-4096
	// ruleid: go-rsa
	_, _ = x509.ParsePKCS1PrivateKey(d) // message: RSA
	// ruleid: go-rsa-oaep
	_, _ = rsa.EncryptOAEP(sha256.New(), rand.Reader, &r.PublicKey, d, nil) // message: RSA-OAEP
	// ruleid: go-rsa-pss
	_, _ = rsa.SignPSS(rand.Reader, r, crypto.SHA256, d, nil) // message: RSA-PSS
	// ruleid: go-rsa-pkcs1v15
	_, _ = rsa.SignPKCS1v15(rand.Reader, r, crypto.SHA256, d) // message: RSA-PKCS1v15
}
