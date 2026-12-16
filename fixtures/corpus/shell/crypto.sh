#!/bin/sh
openssl dgst -md5 data.bin # expect MD5
openssl dgst -sha256 data.bin # expect SHA2
sha1sum data.bin # expect SHA1
openssl dgst -sha256 -hmac "$KEY" data.bin # expect HMAC
openssl enc -aes-256-cbc -in data.bin -out data.enc -pass env:PW # expect AES
openssl genrsa -out key.pem 2048 # expect RSA
openssl ecparam -name prime256v1 -genkey -out ec.pem # expect ECDSA
htpasswd -bnBC 10 user "$PW" # expect BCRYPT
