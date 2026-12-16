/** base64url without padding (RFC 4648 section 5), as required by 18013-7 C.2. */
export function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}
