const crypto = require("crypto");
const CryptoJS = require("crypto-js");
const jwt = require("jsonwebtoken");

// ruleid: jsonwebtoken-sign-default
jwt.sign(payload, secret); // message: HMAC
// ruleid: jsonwebtoken-sign-default
jwt.sign({ key, type: "upload" }, secret, { expiresIn: 3600 }); // message: HMAC
// ok: jsonwebtoken-sign-default
jwt.sign(payload, privateKey, { expiresIn: "6h", algorithm: "RS256" });
// ok: jsonwebtoken-sign-default
jwt.sign(payload, secret, options);
// ok: jsonwebtoken-sign-default
signer.sign(payload, secret);

// ruleid: node-crypto-hmac
crypto.createHmac("sha256", key); // message: HMAC-sha256
// ruleid: node-crypto-hmac-variable-hash
crypto.createHmac(alg, key); // message: HMAC
// ruleid: crypto-js-hmac
CryptoJS.HmacSHA256(message, secret).toString(); // message: HMAC-SHA256
// ruleid: crypto-js-hmac
CryptoJS.HmacMD5(message, secret); // message: HMAC-MD5
// ruleid: crypto-js-hmac
CryptoJS.HmacSHA1(message, secret); // message: HMAC-SHA1
// ruleid: crypto-js-hmac
CryptoJS.HmacSHA512(message, secret); // message: HMAC-SHA512
// ruleid: crypto-js-hmac-create
const hmac = CryptoJS.algo.HMAC.create(CryptoJS.algo.SHA384, secret); // message: HMAC-SHA384
// ok: crypto-js-hmac
CryptoJS.enc.Hex.stringify(words);
