def literal_use(p, k):
    # ruleid: crypto-literal-algorithm
    jwt.encode(p, k, algorithm="RS256")  # message: RS256
    # ruleid: crypto-literal-algorithm
    kem = "ML-KEM-768"  # message: ML-KEM-768
