package main

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/sha3"
	"golang.org/x/crypto/ssh"
)

func hashes(d []byte) {
	_ = md5.Sum(d) // expect MD5
	_ = sha1.New() // expect SHA1
	_ = sha256.Sum256(d) // expect SHA2
	_ = sha256.Sum224(d) // expect SHA224
	_ = sha512.New384() // expect SHA2
	_ = sha3.Sum256(d) // expect SHA3
	h := crypto.SHA512 // expect SHA2
	_ = h
}

func ciphers(k, iv, d []byte) {
	b, _ := aes.NewCipher(k) // expect AES
	g, _ := cipher.NewGCM(b) // expect AES
	_ = cipher.NewCBCEncrypter(b, iv) // expect AES
	_, _ = des.NewCipher(k) // expect DES
	t, _ := des.NewTripleDESCipher(k) // expect 3DES
	_ = cipher.NewCBCDecrypter(t, iv) // expect 3DES
	_, _ = rc4.NewCipher(k) // expect RC4
	_, _ = blowfish.NewCipher(k) // expect BLOWFISH
	_, _ = chacha20poly1305.NewX(k) // expect CHACHA20
	var key [32]byte
	var nonce [24]byte
	_ = secretbox.Seal(nil, d, &nonce, &key) // expect XSALSA20-POLY1305
	_ = g
}

func asymmetric(d []byte) {
	r, _ := rsa.GenerateKey(rand.Reader, 3072) // expect RSA
	bits := 2048
	_, _ = rsa.GenerateKey(rand.Reader, bits) // expect RSA
	_, _ = rsa.EncryptOAEP(sha256.New(), rand.Reader, &r.PublicKey, d, nil) // expect RSA
	_, _ = rsa.SignPKCS1v15(rand.Reader, r, crypto.SHA256, d) // expect RSA
	_, _ = x509.ParsePKCS1PrivateKey(d) // expect RSA
	e, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader) // expect ECDSA
	_, _ = ecdsa.SignASN1(rand.Reader, e, d) // expect ECDSA
	_, _ = ecdh.P256().GenerateKey(rand.Reader) // expect ECDH
	_, _ = ecdh.X25519().GenerateKey(rand.Reader) // expect ECDH
	_, _, _ = ed25519.GenerateKey(rand.Reader) // expect EDDSA
	_, _ = curve25519.X25519(d, curve25519.Basepoint) // expect ECDH
	var p dsa.Parameters
	_ = dsa.GenerateParameters(&p, rand.Reader, dsa.L2048N256) // expect DSA
	_, _ = mlkem.GenerateKey768() // expect ML-KEM
	_, _, _ = mldsa65.GenerateKey(rand.Reader) // expect ML-DSA
}

func kdfs(pw, salt, k []byte) {
	_ = hmac.New(sha256.New, k) // expect HMAC
	_ = hmac.New(md5.New, k) // expect MD5
	_ = pbkdf2.Key(pw, salt, 600000, 32, sha256.New) // expect PBKDF2
	_, _ = hkdf.Key(sha256.New, k, salt, "info", 32) // expect SHA2
	_, _ = scrypt.Key(pw, salt, 32768, 8, 1, 32) // expect SCRYPT
	_ = argon2.IDKey(pw, salt, 1, 64*1024, 4, 32) // expect ARGON2
	_, _ = bcrypt.GenerateFromPassword(pw, 12) // expect BCRYPT
}

func keyTypes(pk any) {
	_, _ = pk.(*rsa.PublicKey) // expect RSA
	_, _ = pk.(ed25519.PublicKey) // expect EDDSA
	_, _ = hpke.MLKEM768X25519().GenerateKey() // expect ML-KEM
}

func constants() {
	_ = jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{}) // expect ECDSA
	_ = jose.SigningKey{Algorithm: jose.RS256} // expect RSA
	_ = jose.Recipient{Algorithm: jose.ECDH_ES_A256KW} // expect ECDH
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}} // expect ML-KEM
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384}} // expect ECDH
	_ = &tls.Config{CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}} // expect RSA
	_ = &x509.Certificate{SignatureAlgorithm: x509.ECDSAWithSHA384} // expect ECDSA
	_ = ssh.KeyAlgoED25519 // expect EDDSA
}
