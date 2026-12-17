const CryptoJS = require("crypto-js");

function ciphers(message, key, iv, ciphertext, selectedMode) {
  // ruleid: crypto-js-cipher
  CryptoJS.AES.encrypt(message, key).toString(); // message: AES
  // ruleid: crypto-js-cipher
  CryptoJS.AES.decrypt(ciphertext, key).toString(CryptoJS.enc.Utf8); // message: AES
  // ruleid: crypto-js-cipher
  CryptoJS.AES.encrypt(message, key, { mode: selectedMode }); // message: AES
  // ruleid: crypto-js-cipher-mode
  CryptoJS.AES.encrypt(message, key, { iv: iv, mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7 }); // message: AES-CBC
  // ruleid: crypto-js-cipher-mode
  CryptoJS.AES.encrypt(message, key, { mode: CryptoJS.mode.ECB }); // message: AES-ECB
  // ruleid: crypto-js-cipher
  CryptoJS.DES.encrypt(message, key); // message: DES
  // ruleid: crypto-js-cipher
  CryptoJS.TripleDES.decrypt(ciphertext, key); // message: TripleDES
  // ruleid: crypto-js-cipher
  CryptoJS.RC4.encrypt(message, key); // message: RC4
  // ruleid: crypto-js-cipher
  CryptoJS.RC4Drop.encrypt(message, key, { drop: 3072 / 4 }); // message: RC4Drop
  // ruleid: crypto-js-cipher
  CryptoJS.Rabbit.encrypt(message, key); // message: Rabbit
  // ok: crypto-js-cipher
  CryptoJS.AES.toString();
}
