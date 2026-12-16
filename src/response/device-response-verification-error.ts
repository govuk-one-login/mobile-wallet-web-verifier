/**
 * Why a DeviceResponse was rejected. Each code belongs to one check.
 *
 *  malformed                 the bytes are not a DeviceResponse of the shape we understand
 *  status                    the wallet reported a non-zero status (18013-5 8.3.2.1.2.3)
 *  certificate_malformed     the certificate chain is missing or cannot be read
 *  certificate_untrusted     no trust anchor issued the document's DS certificate
 *  certificate_invalid       the chain is trusted but fails a rule (dates, CA flag, names)
 *  issuer_signature_invalid  the IssuerAuth signature is wrong, or its algorithm is not supported
 *  mso_invalid               the MSO is unreadable, is for another docType, or is outside its dates
 *  digest_mismatch           a returned element does not match the digest the issuer signed
 *  device_auth_invalid       the device signature is missing, wrong, or of a kind we do not support
 *  policy_violation          the response is genuine but not acceptable for this request
 */
export type DeviceResponseVerificationErrorCode =
  | "malformed"
  | "status"
  | "certificate_malformed"
  | "certificate_untrusted"
  | "certificate_invalid"
  | "issuer_signature_invalid"
  | "mso_invalid"
  | "digest_mismatch"
  | "device_auth_invalid"
  | "policy_violation";

export class DeviceResponseVerificationError extends Error {
  constructor(
    readonly code: DeviceResponseVerificationErrorCode,
    message: string,
    options?: { cause: unknown },
  ) {
    super(message, options);
    this.name = "DeviceResponseVerificationError";
  }
}
