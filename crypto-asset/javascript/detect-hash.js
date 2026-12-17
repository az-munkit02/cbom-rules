const CryptoJS = require("crypto-js");
const CJS = require("crypto-js");

function digests(message, words) {
  // ruleid: crypto-js-hash
  CryptoJS.MD5(message).toString(); // message: MD5
  // ruleid: crypto-js-hash
  CryptoJS.SHA1(message); // message: SHA1
  // ruleid: crypto-js-hash
  CryptoJS.SHA224(message); // message: SHA224
  // ruleid: crypto-js-hash
  CryptoJS.SHA256(message).toString(CryptoJS.enc.Hex); // message: SHA256
  // ruleid: crypto-js-hash
  CryptoJS.SHA384(message); // message: SHA384
  // ruleid: crypto-js-hash
  CryptoJS.SHA512(message); // message: SHA512
  // ruleid: crypto-js-hash
  CryptoJS.SHA3(message); // message: SHA3
  // ruleid: crypto-js-sha3-size
  CryptoJS.SHA3(message, { outputLength: 256 }); // message: SHA3-256
  // ruleid: crypto-js-hash
  CryptoJS.RIPEMD160(message); // message: RIPEMD160
  // ruleid: crypto-js-hash-create
  const hasher = CryptoJS.algo.SHA256.create(); // message: SHA256
  // todoruleid: crypto-js-hash
  CJS.SHA256(message);
  // todoruleid: crypto-js-sha3-size
  CryptoJS.SHA3(message, { outputLength: words.length * 32 });
  // ok: crypto-js-hash
  CryptoJS.enc.Base64.stringify(words);
}
