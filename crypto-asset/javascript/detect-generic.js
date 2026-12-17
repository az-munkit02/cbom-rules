const crypto = require("crypto");
const sha256 = require("crypto-js/sha256");
const hmacSHA512 = require("crypto-js/hmac-sha512");
import tripledes from "crypto-js/tripledes";

function keypairs(curve, bits, cb) {
  // ruleid: crypto-node-keypair-type
  crypto.generateKeyPairSync("ec", { namedCurve: curve }); // message: ec
  // ruleid: crypto-node-keypair-type
  generateKeyPair("dsa", { modulusLength: bits }, cb); // message: dsa
  // ruleid: crypto-node-keypair-type
  crypto.generateKeyPairSync("dh", { group: "modp14" }); // message: dh
  // ruleid: crypto-node-keypair-curve
  crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }); // message: EC-P-256
  // ruleid: crypto-node-keypair-curve
  generateKeyPair("ec", { namedCurve: "secp256k1" }, cb); // message: EC-secp256k1
  // ruleid: crypto-node-keypair-size
  crypto.generateKeyPairSync("rsa", { modulusLength: 3072, publicExponent: 0x10001 }); // message: rsa-3072
  // ruleid: crypto-node-keypair-size
  generateKeyPair("rsa-pss", { modulusLength: 1024 }, cb); // message: rsa-pss-1024
  // ruleid: crypto-node-keypair-type
  crypto.generateKeyPairSync("dsa", { modulusLength: 2048, divisorLength: 256 }); // message: dsa
  // ok: crypto-node-keypair-size
  crypto.generateKeyPairSync("rsa", { modulusLength: bits });
}

function cryptoJsModules(message, secret, key) {
  // ruleid: crypto-js-module
  sha256(message).toString(); // message: sha256
  // ruleid: crypto-js-module
  hmacSHA512(message, secret); // message: hmac-sha512
  // ruleid: crypto-js-module
  tripledes.encrypt(message, key); // message: tripledes
}
