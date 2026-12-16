package main

func eccUse(curve elliptic.Curve, pk any) {
	// ruleid: go-ecdsa, go-elliptic-curve
	_, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader) // message: ECDSA, P-384
	// ruleid: go-ecdsa
	_, _ = ecdsa.GenerateKey(curve, rand.Reader) // message: ECDSA
	// ruleid: go-ecdh-curve
	_, _ = ecdh.P256().GenerateKey(rand.Reader) // message: ECDH-P256
	// ruleid: go-x25519
	_, _ = ecdh.X25519().GenerateKey(rand.Reader) // message: X25519
	// ruleid: go-ed25519
	_, _, _ = ed25519.GenerateKey(rand.Reader) // message: Ed25519
	// ruleid: go-curve448
	x448.KeyGen(&pub, &priv) // message: x448
	// ruleid: go-nistec
	_ = nistec.NewP256Point() // message: P-256
	// ruleid: go-bn256
	_ = bn256.Pair(g1, g2) // message: BN256
	// ruleid: go-key-type-assertion
	_, _ = pk.(*rsa.PublicKey) // message: rsa
	// ruleid: go-edwards25519
	_ = edwards25519.NewIdentityPoint() // message: edwards25519
}
