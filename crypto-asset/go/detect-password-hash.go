package main

func kdfUse(pw, salt, k []byte, h func() hash.Hash) {
	// ruleid: go-pbkdf2-hash
	_ = pbkdf2.Key(pw, salt, 600000, 32, sha256.New) // message: PBKDF2-HMAC-sha256
	// ruleid: go-pbkdf2-hash
	_, _ = pbkdf2.Key(sha512.New, "pw", salt, 600000, 64) // message: PBKDF2-HMAC-sha512
	// ruleid: go-pbkdf2
	_ = pbkdf2.Key(pw, salt, 600000, 32, h) // message: PBKDF2
	// ruleid: go-hkdf-hash
	_, _ = hkdf.Key(sha256.New, k, salt, "info", 32) // message: HKDF-sha256
	// ruleid: go-hkdf
	_ = hkdf.New(h, k, salt, nil) // message: HKDF
	// ruleid: go-scrypt
	_, _ = scrypt.Key(pw, salt, 32768, 8, 1, 32) // message: scrypt
	// ruleid: go-argon2id
	_ = argon2.IDKey(pw, salt, 1, 64*1024, 4, 32) // message: Argon2id
	// ruleid: go-argon2i
	_ = argon2.Key(pw, salt, 3, 32*1024, 4, 32) // message: Argon2i
	// ruleid: go-bcrypt
	_, _ = bcrypt.GenerateFromPassword(pw, 12) // message: bcrypt
}
