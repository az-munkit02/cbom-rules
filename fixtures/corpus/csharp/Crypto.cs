using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

public class Demo
{
    public void Run(byte[] key, SecurityKey sk)
    {
        var a = MD5.Create(); // expect MD5
        var b = SHA256.Create(); // expect SHA2
        var c = HashAlgorithm.Create("SHA1"); // expect SHA1
        var d = new HMACSHA256(key); // expect HMAC
        var e = Aes.Create(); // expect AES
        var f = RSA.Create(2048); // expect RSA
        var g = ECDsa.Create(ECCurve.NamedCurves.nistP256); // expect ECDSA
        var h = new SigningCredentials(sk, SecurityAlgorithms.HmacSha256); // expect HMAC
        var i = BCrypt.Net.BCrypt.HashPassword("pw"); // expect BCRYPT
    }
}
