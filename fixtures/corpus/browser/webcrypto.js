export async function demo(data, key) {
  const a = await crypto.subtle.digest('SHA-256', data); // expect SHA2
  const b = await crypto.subtle.digest('SHA-1', data); // expect SHA1
  const c = await crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, true, ['sign']); // expect HMAC
  const d = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']); // expect AES
  const e = await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt']); // expect RSA
  const f = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']); // expect ECDSA
  const g = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: data, iterations: 100000, hash: 'SHA-256' }, key, { name: 'AES-GCM', length: 256 }, true, ['encrypt']); // expect PBKDF2
  return [a, b, c, d, e, f, g];
}
