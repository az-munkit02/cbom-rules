package main

func pqcUse(params *mldsa.Parameters) {
	// ruleid: go-mlkem-std
	_, _ = mlkem.GenerateKey768() // message: ML-KEM-768
	// ruleid: go-mlkem-mldsa-generic
	_, _ = mldsa.GenerateKey(params) // message: mldsa
	// ruleid: go-circl-kem-sign
	_, _, _ = mldsa65.GenerateKey(rand.Reader) // message: mldsa-65
	// ruleid: go-circl-kem-sign
	_, _ = mlkem768.GenerateKeyPair(rand.Reader) // message: mlkem-768
	// ruleid: go-circl-dilithium
	_, _, _ = mode3.GenerateKey(rand.Reader) // message: Dilithium3
	// ruleid: go-circl-slhdsa
	_ = slhdsa.SHA2_128s // message: SLH-DSA-SHA2-128s
	// ruleid: go-hpke
	_, _ = hpke.MLKEM768X25519().GenerateKey() // message: MLKEM768X25519
}
