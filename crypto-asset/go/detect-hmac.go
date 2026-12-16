package main

func hmacUse(k []byte, h func() hash.Hash) {
	// ruleid: go-hmac-hash
	_ = hmac.New(sha256.New, k) // message: HMAC-sha256
	// ruleid: go-hmac-sha384
	_ = hmac.New(sha512.New384, k) // message: HMAC-SHA-384
	// ruleid: go-hmac-sha224
	_ = hmac.New(sha256.New224, k) // message: HMAC-SHA-224
	// ruleid: go-hmac
	_ = hmac.New(h, k) // message: HMAC
}
