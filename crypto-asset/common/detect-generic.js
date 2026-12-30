const crypto = require("crypto");

async function nodeCrypto(data, key, iv) {
  // ruleid: crypto-literal-algorithm
  crypto.createHash("sha256").update(data); // message: sha256
  // ruleid: crypto-literal-algorithm
  crypto.createHash("sha512").update(data); // message: sha512
  // ruleid: crypto-literal-algorithm
  crypto.createHash("sha384").update(data); // message: sha384
  // ruleid: crypto-literal-algorithm
  crypto.createHash("sha1").update(data); // message: sha1
  // ruleid: crypto-literal-algorithm
  crypto.createHash("md5").update(data); // message: md5
  // ruleid: crypto-literal-algorithm
  crypto.createCipheriv("aes-256-gcm", key, iv); // message: aes-256-gcm
  // ruleid: crypto-literal-algorithm
  crypto.createDecipheriv("aes-128-cbc", key, iv); // message: aes-128-cbc
  // ruleid: crypto-literal-algorithm
  crypto.createCipheriv("aes-192-ctr", key, iv); // message: aes-192-ctr
  // ruleid: crypto-literal-algorithm
  crypto.createCipheriv("chacha20-poly1305", key, iv, { authTagLength: 16 }); // message: chacha20-poly1305
  // ruleid: crypto-literal-algorithm
  crypto.generateKeyPairSync("ed25519"); // message: ed25519
  // ruleid: crypto-literal-algorithm
  crypto.generateKeyPair("x25519", {}, (err, publicKey, privateKey) => {}); // message: x25519
  // ok: crypto-literal-algorithm
  const name = "sha256sum.txt";
}

async function webCrypto(data, key, wrappingKey, base, ikm, salt, info, iv, counter) {
  // ruleid: crypto-literal-algorithm
  await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data); // message: AES-GCM
  // ruleid: crypto-literal-algorithm
  await crypto.subtle.decrypt({ name: "AES-CBC", iv }, key, data); // message: AES-CBC
  // ruleid: crypto-literal-algorithm
  await crypto.subtle.encrypt({ name: "AES-CTR", counter, length: 64 }, key, data); // message: AES-CTR
  // ruleid: crypto-literal-algorithm
  await crypto.subtle.wrapKey("raw", key, wrappingKey, { name: "AES-KW" }); // message: AES-KW
  // ruleid: crypto-literal-algorithm
  await crypto.subtle.generateKey({ name: "RSA-OAEP", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["encrypt"]); // message: RSA-OAEP, SHA-256
  // ruleid: crypto-literal-algorithm
  await crypto.subtle.importKey("spki", data, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-384" }, false, ["verify"]); // message: RSASSA-PKCS1-v1_5, SHA-384
  // ruleid: crypto-literal-algorithm
  await crypto.subtle.sign({ name: "RSA-PSS", saltLength: 32 }, key, data); // message: RSA-PSS
  // ruleid: crypto-literal-algorithm
  await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-512" }, key, data); // message: ECDSA, SHA-512
  // ruleid: crypto-literal-algorithm
  await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-384" }, true, ["deriveBits"]); // message: ECDH, P-384
  // ruleid: crypto-literal-algorithm
  await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]); // message: Ed25519
  // ruleid: crypto-literal-algorithm
  await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]); // message: X25519
  // ruleid: crypto-literal-algorithm
  await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]); // message: HMAC, SHA-1
  // ruleid: crypto-literal-algorithm
  await crypto.subtle.digest("SHA-256", data); // message: SHA-256
  // ruleid: crypto-literal-algorithm
  await crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: 600000, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]); // message: PBKDF2, SHA-256, AES-GCM
  // ruleid: crypto-literal-algorithm
  await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, ikm, 256); // message: HKDF, SHA-256
}
