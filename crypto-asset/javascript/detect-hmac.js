const crypto = require("crypto");

// ruleid: crypto-js-hmac
crypto.createHmac("sha256", key); // message: HMAC-sha256
// ruleid: crypto-js-hmac-variable-hash
crypto.createHmac(alg, key); // message: HMAC
