const crypto = require("crypto");
const CryptoJS = require("crypto-js");

function kdfs(password, salt, ikm, info, digest, iterations, keylen, done) {
  // ruleid: node-crypto-pbkdf2
  crypto.pbkdf2Sync(password, salt, 600000, 32, "sha256"); // message: PBKDF2-sha256
  // ruleid: node-crypto-pbkdf2
  crypto.pbkdf2(password, salt, 100000, 64, "sha512", done); // message: PBKDF2-sha512
  // ruleid: node-crypto-pbkdf2-variable-hash
  pbkdf2Sync(password, salt, iterations, keylen, digest); // message: PBKDF2
  // ruleid: node-crypto-scrypt
  crypto.scryptSync(password, salt, 64); // message: scrypt
  // ruleid: node-crypto-scrypt
  crypto.scrypt(password, salt, 32, { N: 16384 }, done); // message: scrypt
  // ruleid: node-crypto-hkdf
  crypto.hkdfSync("sha256", ikm, salt, info, 32); // message: HKDF-sha256
  // ruleid: node-crypto-hkdf-variable-hash
  crypto.hkdf(digest, ikm, salt, info, 64, done); // message: HKDF
  // ruleid: crypto-js-pbkdf2
  CryptoJS.PBKDF2(password, salt, { keySize: 256 / 32, iterations: 250000, hasher: CryptoJS.algo.SHA256 }); // message: PBKDF2-SHA256
  // ruleid: crypto-js-pbkdf2-default-hash
  CryptoJS.PBKDF2(password, salt, { keySize: 8 }); // message: PBKDF2
  // ruleid: crypto-js-pbkdf2-default-hash
  cryptoJs.PBKDF2(pass, salt, { keySize: 256 / 32, iterations: 4096 }); // message: PBKDF2
  // ruleid: crypto-js-pbkdf2
  cryptoJs.PBKDF2(pass, salt, { hasher: cryptoJs.algo.SHA512 }); // message: PBKDF2-SHA512
  // ruleid: crypto-js-pbkdf2-variable-hash
  CryptoJS.PBKDF2(input, salt, { keySize, hasher, iterations }); // message: PBKDF2
}
