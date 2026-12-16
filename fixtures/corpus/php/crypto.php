<?php
function demo($key, $data, $pw, $iv) {
    $a = md5($data); // expect MD5
    $b = hash('sha256', $data); // expect SHA2
    $c = sha1($data); // expect SHA1
    $d = hash_hmac('sha256', $data, $key); // expect HMAC
    $e = openssl_encrypt($data, 'aes-256-cbc', $key, 0, $iv); // expect AES
    $f = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]); // expect RSA
    $g = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']); // expect ECDSA
    $h = \Firebase\JWT\JWT::encode(['a' => 1], $key, 'HS256'); // expect HMAC
    $i = password_hash($pw, PASSWORD_BCRYPT); // expect BCRYPT
    return [$a, $b, $c, $d, $e, $f, $g, $h, $i];
}
