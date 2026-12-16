const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');

function demo(key, data, pw) {
  const a = crypto.createHash('md5').update(data).digest('hex'); // expect MD5
  const b = crypto.createHash('sha256').update(data).digest('hex'); // expect SHA2
  const c = crypto.createHash('sha1').update(data).digest('hex'); // expect SHA1
  const d = crypto.createHmac('sha256', key).update(data).digest('hex'); // expect HMAC
  const e = crypto.createCipheriv('aes-256-gcm', key, Buffer.alloc(12)); // expect AES
  const f = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); // expect RSA
  const g = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); // expect ECDSA
  const h = jwt.sign({ a: 1 }, key, { algorithm: 'HS256' }); // expect HMAC
  const i = bcrypt.hashSync(pw, 10); // expect BCRYPT
  return [a, b, c, d, e, f, g, h, i];
}
module.exports = demo;
