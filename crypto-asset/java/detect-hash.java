import static org.apache.commons.codec.digest.DigestUtils.sha256Hex;
import org.apache.commons.codec.digest.DigestUtils;

class HashUse {
    void use(byte[] data) {
        // ruleid: crypto-digest-helper, commons-codec-digest
        DigestUtils.sha256Hex(data); // message: DigestUtils.sha256Hex
        // ruleid: crypto-digest-helper
        Hashing.sha256(); // message: Hashing.sha256
        // ruleid: commons-codec-digest
        String mapKey = String.format("value_%s", sha256Hex(valueNode.getContent())); // message: DigestUtils.sha256Hex
        // ruleid: commons-codec-digest
        String md5 = org.apache.commons.codec.digest.DigestUtils.md5Hex(data); // message: DigestUtils.md5Hex
        // ruleid: crypto-digest-helper, commons-codec-digest
        MessageDigest digest = DigestUtils.getMd5Digest(); // message: DigestUtils.getMd5Digest
        // ruleid: crypto-digest-helper
        final Mac mac = HmacUtils.getHmacSha1(proctorioSecret.getBytes()); // message: HmacUtils.getHmacSha1
        // ruleid: commons-codec-hmac-enum
        String hex = getHmacHex(HmacAlgorithms.HMAC_SHA_256, key, valueToDigest); // message: HMAC_SHA_256
        // ruleid: java-messagedigest-sha
        shatemplate = MessageDigest.getInstance("SHA"); // message: SHA-1
        // ruleid: bouncycastle-digest
        digest = new SHA1Digest(); // message: SHA1
        // ruleid: bouncycastle-ocsp-sha1
        CertificateID id = new CertificateID(util.get(CertificateID.HASH_SHA1), issuerCert, serialNumber); // message: SHA-1
    }
}
