package main

func hashUse(d, k []byte) {
	// ruleid: go-sha256
	_ = sha256.Sum256(d) // message: SHA-256
	// ruleid: go-sha224
	_ = sha256.New224() // message: SHA-224
	// ruleid: go-sha512
	_ = sha512.Sum512(d) // message: SHA-512
	// ruleid: go-sha384
	_ = sha512.New384() // message: SHA-384
	// ruleid: go-sha512-truncated
	_ = sha512.Sum512_256(d) // message: SHA-512/256
	// ruleid: go-sha1
	_ = sha1.New() // message: SHA-1
	// ruleid: go-md5
	_ = md5.Sum(d) // message: MD5
	// ruleid: go-md4
	_ = md4.New() // message: MD4
	// ruleid: go-ripemd160
	_ = ripemd160.New() // message: RIPEMD160
	// ruleid: go-sha3
	_ = sha3.Sum256(d) // message: SHA3-256
	// ruleid: go-shake
	_ = sha3.NewShake256() // message: SHAKE256
	// ruleid: go-keccak
	_ = sha3.NewLegacyKeccak256() // message: Keccak-256
	// ruleid: go-blake2b-size
	_ = blake2b.Sum256(d) // message: BLAKE2b-256
	// ruleid: go-blake2b
	_, _ = blake2b.New(64, k) // message: BLAKE2b
	// ruleid: go-blake2s-size
	_ = blake2s.Sum256(d) // message: BLAKE2s-256
	// ruleid: go-blake2s
	_, _ = blake2s.NewXOF(32, k) // message: BLAKE2s
	// ruleid: go-blake3
	_ = blake3.Sum256(d) // message: BLAKE3
	// ruleid: go-crypto-hash-constant
	_ = crypto.SHA3_256 // message: SHA3_256
	// ruleid: go-sha256
	_ = hmac.New(sha256.New, k) // message: SHA-256
}
