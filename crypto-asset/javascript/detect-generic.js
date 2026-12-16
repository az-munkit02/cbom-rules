const crypto = require("crypto");

// ruleid: crypto-node-keypair-type
crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }); // message: ec
// ruleid: crypto-node-keypair-type
generateKeyPair("dsa", { modulusLength: bits }, cb); // message: dsa
