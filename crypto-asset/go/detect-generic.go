package main

func constantUse(k []byte) {
	// ruleid: go-jwt-signing-method
	_ = jwt.SigningMethodES256 // message: ES256
	// ruleid: go-jose-algorithm
	_ = jose.RS256 // message: RS256
	// ruleid: go-tls-cipher-suite
	_ = tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 // message: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	// ruleid: go-tls-curve
	_ = tls.X25519MLKEM768 // message: X25519MLKEM768
	// ruleid: go-tls-curve-nist
	_ = tls.CurveP384 // message: ECDH-P384
	// ruleid: go-x509-algorithm
	_ = x509.ECDSAWithSHA384 // message: ECDSAWithSHA384
	// ruleid: go-ssh-algorithm
	_ = ssh.KeyAlgoED25519 // message: ED25519
	// ruleid: go-tink-template
	_ = aead.AES256GCMKeyTemplate() // message: AES256GCM
	// ruleid: go-tink-subtle
	_, _ = subtle.NewAESGCMSIV(k) // message: AESGCMSIV
}
