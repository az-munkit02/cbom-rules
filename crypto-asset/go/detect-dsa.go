package main

func dsaUse(p *dsa.Parameters, size dsa.ParameterSizes) {
	// ruleid: go-dsa, go-dsa-size
	_ = dsa.GenerateParameters(p, rand.Reader, dsa.L2048N256) // message: DSA, DSA-2048
	// ruleid: go-dsa
	_ = dsa.GenerateParameters(p, rand.Reader, size) // message: DSA
}
