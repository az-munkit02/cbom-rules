import JWT from "jsonwebtoken";

export function presign(key: string, secret: string) {
  // ruleid: jsonwebtoken-sign-default
  return JWT.sign({ key, type: "attachment-upload" }, secret, { // message: HMAC
    expiresIn: 3600,
  });
}
