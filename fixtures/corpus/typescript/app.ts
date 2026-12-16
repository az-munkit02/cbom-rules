import { createHash, createHmac, createCipheriv, generateKeyPairSync } from 'node:crypto';
import * as jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';

export function demo(key: Buffer, data: Buffer, pw: string) {
  const a = createHash('md5').update(data).digest('hex'); // expect MD5
  const b = createHash('sha256').update(data).digest('hex'); // expect SHA2
  const c = createHash('sha1').update(data).digest('hex'); // expect SHA1
  const d = createHmac('sha256', key).update(data).digest('hex'); // expect HMAC
  const e = createCipheriv('aes-256-gcm', key, Buffer.alloc(12)); // expect AES
  const f = generateKeyPairSync('rsa', { modulusLength: 2048 }); // expect RSA
  const g = generateKeyPairSync('ec', { namedCurve: 'P-256' }); // expect ECDSA
  const h = jwt.sign({ a: 1 }, key, { algorithm: 'HS256' }); // expect HMAC
  const i = bcrypt.hashSync(pw, 10); // expect BCRYPT
  return [a, b, c, d, e, f, g, h, i];
}
