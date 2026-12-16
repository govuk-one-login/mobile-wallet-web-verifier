import { CoseVerificationError, verifyCoseSign1 } from "../encoding/cose-verify.js";
import { subjectAttributes, validateCertificateChain } from "../trust/certificate-chain-validator.js";
import { verifyDeviceAuth } from "./device-auth.js";
import { DeviceResponseVerificationError } from "./device-response-verification-error.js";
import { parseDeviceResponse, type ParsedDocument } from "./device-response-parser.js";
import { readIssuerAuth } from "./issuer-auth.js";
import { verifyIssuerSignedItems, type IssuerSignedElement } from "./issuer-signed-items.js";
import { checkMso, readMso } from "./mso.js";
import type { IssuerInfo } from "./verification-result.js";

export interface VerificationContext {
  /** The SessionTranscript rebuilt from OUR stored values: [null, null, ["dcapi", hash]]. */
  sessionTranscript: unknown;
  /** DER certificates from the TrustAnchorProvider. */
  trustAnchors: readonly Uint8Array[];
  now: Date;
}

/** A document whose issuer signature, digests and device signature all checked out. */
export interface AuthenticatedDocument {
  docType: string;
  elements: IssuerSignedElement[];
  issuer: IssuerInfo;
}

/**
 * DeviceResponseVerifier (Step 7): the ISO 18013-5 checks on a decrypted DeviceResponse.
 *
 * For every document, in this order (the first failure rejects the whole response):
 *   a. the response parses, status is 0                      -> malformed, status
 *   b. the DS certificate chains to a trusted IACA           -> certificate_*
 *   c. the IssuerAuth signature verifies with the DS key     -> issuer_signature_invalid
 *   e. the MSO is for this docType                           -> mso_invalid
 *   f. the MSO and certificate dates include `now`           -> mso_invalid, certificate_invalid
 *   d. each returned element hashes to the MSO's digest      -> digest_mismatch
 *   g. the device signed this transaction                    -> device_auth_invalid
 *   h. device-signed elements are rejected (not supported)   -> device_auth_invalid
 *
 * The MSO is only read after its signature has been checked. Whether the response is
 * acceptable for the request that was sent is step 8 (PolicyChecker), not here.
 */
export class DeviceResponseVerifier {
  verify(deviceResponse: Uint8Array, context: VerificationContext): AuthenticatedDocument[] {
    const parsed = parseDeviceResponse(deviceResponse);
    return parsed.documents.map((document) => this.verifyDocument(document, context));
  }

  private verifyDocument(document: ParsedDocument, context: VerificationContext): AuthenticatedDocument {
    const { certificateChain, coseSign1 } = readIssuerAuth(document.issuerSigned);
    const { leaf, anchor } = validateCertificateChain(certificateChain, context.trustAnchors, context.now);

    try {
      verifyCoseSign1(coseSign1, leaf.publicKey);
    } catch (error) {
      if (error instanceof CoseVerificationError) {
        throw new DeviceResponseVerificationError("issuer_signature_invalid", `IssuerAuth: ${error.message}`, {
          cause: error,
        });
      }
      throw error;
    }

    const mso = readMso(coseSign1.payload);
    checkMso(mso, document.docType, context.now);

    const elements = verifyIssuerSignedItems(document.issuerSigned, mso);

    verifyDeviceAuth({
      deviceSigned: document.deviceSigned,
      docType: document.docType,
      deviceKey: mso.deviceKey,
      sessionTranscript: context.sessionTranscript,
    });

    return {
      docType: document.docType,
      elements,
      issuer: {
        documentSigner: leaf.subject.replace(/\n/g, ", "),
        trustAnchor: anchor.subject.replace(/\n/g, ", "),
        country: subjectAttributes(leaf, "C")[0],
        state: subjectAttributes(leaf, "ST")[0],
        signed: mso.signed,
        validFrom: mso.validFrom,
        validUntil: mso.validUntil,
      },
    };
  }
}
