package main

import (
	"crypto/aes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

func demo(key, data, pw []byte) {
	_ = md5.Sum(data) // expect MD5
	_ = sha256.Sum256(data) // expect SHA2
	_ = sha1.Sum(data) // expect SHA1
	_ = hmac.New(sha256.New, key) // expect HMAC
	_, _ = aes.NewCipher(key) // expect AES
	_, _ = rsa.GenerateKey(rand.Reader, 2048) // expect RSA
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // expect ECDSA
	_ = jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{}) // expect HMAC
	_, _ = bcrypt.GenerateFromPassword(pw, 10) // expect BCRYPT
}
