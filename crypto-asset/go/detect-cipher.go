package main

func cipherUse(k, iv, d []byte, block cipher.Block) {
	// ruleid: go-aes
	b, _ := aes.NewCipher(k) // message: AES
	// ruleid: go-aes-mode
	_, _ = cipher.NewGCM(b) // message: AES-GCM
	// ruleid: go-aes
	_, _ = aes.NewCipher(make([]byte, 32)) // message: AES
	// ruleid: go-des
	db, _ := des.NewCipher(k) // message: DES
	// ruleid: go-des-mode
	_ = cipher.NewCBCEncrypter(db, iv) // message: DES-CBC
	// ruleid: go-3des
	tb, _ := des.NewTripleDESCipher(k) // message: 3DES
	// ruleid: go-3des-mode
	_ = cipher.NewCTR(tb, iv) // message: 3DES-CTR
	// ruleid: go-cipher-mode-unknown-block
	_ = cipher.NewOFB(block, iv) // message: OFB
	// ruleid: go-rc4
	_, _ = rc4.NewCipher(k) // message: RC4
	// ruleid: go-xcrypto-block-cipher
	_, _ = blowfish.NewCipher(k) // message: blowfish
	// ruleid: go-xcrypto-block-cipher
	_, _ = tea.NewCipherWithRounds(k, 64) // message: tea
	// ruleid: go-chacha20
	_, _ = chacha20.NewUnauthenticatedCipher(k, iv) // message: ChaCha20
	// ruleid: go-chacha20poly1305
	_, _ = chacha20poly1305.New(k) // message: ChaCha20-Poly1305
	// ruleid: go-xchacha20poly1305
	_, _ = chacha20poly1305.NewX(k) // message: XChaCha20-Poly1305
	// ruleid: go-salsa20
	salsa20.XORKeyStream(d, d, iv, &key) // message: Salsa20
	// ruleid: go-nacl-secretbox
	_ = secretbox.Seal(nil, d, &nonce, &key) // message: XSalsa20-Poly1305
	// ruleid: go-poly1305
	poly1305.Sum(&tag, d, &key) // message: Poly1305
	// ruleid: go-xts-aes
	_, _ = xts.NewCipher(aes.NewCipher, k) // message: AES-XTS
}
