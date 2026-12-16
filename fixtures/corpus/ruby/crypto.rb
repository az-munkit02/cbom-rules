require 'digest'
require 'openssl'
require 'jwt'
require 'bcrypt'

def demo(key, data, pw)
  a = Digest::MD5.hexdigest(data) # expect MD5
  b = Digest::SHA256.hexdigest(data) # expect SHA2
  c = OpenSSL::Digest.new('SHA1') # expect SHA1
  d = OpenSSL::HMAC.hexdigest('SHA256', key, data) # expect HMAC
  e = OpenSSL::Cipher.new('aes-256-cbc') # expect AES
  f = OpenSSL::PKey::RSA.new(2048) # expect RSA
  g = OpenSSL::PKey::EC.generate('prime256v1') # expect ECDSA
  h = JWT.encode({ a: 1 }, key, 'HS256') # expect HMAC
  i = BCrypt::Password.create(pw) # expect BCRYPT
  [a, b, c, d, e, f, g, h, i]
end
