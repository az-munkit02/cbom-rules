void hmac_use(SecByteBlock &key) {
    // ruleid: cpp-hmac-template
    HMAC<SHA256> hmac(key, key.size()); // message: HMAC-SHA256
    // ruleid: cpp-qt-hmac
    QMessageAuthenticationCode::hash(msg, key, QCryptographicHash::Sha256); // message: HMAC
}
