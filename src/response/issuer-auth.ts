import { CoseFormatError, parseCoseSign1, type CoseSign1 } from "../encoding/cose-sign1.js";
import { DeviceResponseVerificationError } from "./device-response-verification-error.js";

/** COSE header label for x5chain (RFC 9360). */
const X5CHAIN = 33;

export interface IssuerAuth {
  coseSign1: CoseSign1;
  /** DER certificates from the x5chain header, leaf (the DS certificate) first. */
  certificateChain: Uint8Array[];
}

/**
 * Read IssuerAuth (18013-5 9.1.2.4) from a document's issuerSigned map: the COSE_Sign1
 * and the certificate chain in its unprotected header.
 *
 * The x5chain is a single byte string (one certificate) or a non-empty array of them.
 * Only the unprotected header is read. A chain in the protected header is not looked at.
 * The signature is not checked here.
 */
export function readIssuerAuth(issuerSigned: Map<unknown, unknown>): IssuerAuth {
  const raw = issuerSigned.get("issuerAuth");
  if (raw === undefined) {
    throw new DeviceResponseVerificationError("malformed", "Malformed DeviceResponse: issuerAuth is missing");
  }

  let coseSign1: CoseSign1;
  try {
    coseSign1 = parseCoseSign1(raw);
  } catch (error) {
    if (error instanceof CoseFormatError) {
      throw new DeviceResponseVerificationError("malformed", `Malformed IssuerAuth: ${error.message}`, {
        cause: error,
      });
    }
    throw error;
  }

  const header = coseSign1.unprotectedHeader.get(X5CHAIN);
  const certificates = header instanceof Uint8Array ? [header] : header;
  if (
    !Array.isArray(certificates) ||
    certificates.length === 0 ||
    !certificates.every((certificate) => certificate instanceof Uint8Array)
  ) {
    throw new DeviceResponseVerificationError(
      "certificate_malformed",
      "IssuerAuth has no x5chain, or it is not a certificate or a list of certificates",
    );
  }

  return { coseSign1, certificateChain: certificates as Uint8Array[] };
}
