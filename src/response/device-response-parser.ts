import { decodeCbor } from "../encoding/cbor.js";
import { DeviceResponseVerificationError } from "./device-response-verification-error.js";

/** One document from the response. The inner structures are read by the check that uses them. */
export interface ParsedDocument {
  docType: string;
  /** { "issuerAuth": COSE_Sign1, "nameSpaces": ... } read by the IssuerAuth and digest checks. */
  issuerSigned: Map<unknown, unknown>;
  /** { "nameSpaces": ..., "deviceAuth": ... } read by the DeviceAuth check. */
  deviceSigned: Map<unknown, unknown>;
}

export interface ParsedDeviceResponse {
  version: string;
  documents: ParsedDocument[];
}

function malformed(message: string, cause?: unknown): DeviceResponseVerificationError {
  return new DeviceResponseVerificationError(
    "malformed",
    `Malformed DeviceResponse: ${message}`,
    cause === undefined ? undefined : { cause },
  );
}

/**
 * Step 7 check a: decode the DeviceResponse and check its top level (18013-5 8.3.2.1.2.2).
 *
 *   DeviceResponse = { "version": tstr, ? "documents": [+ Document], "status": uint, ... }
 *
 * - status must be 0 ("If the mdoc returns a status code different from 0, it shall not
 *   return any documents", 18013-5 8.3.2.1.2.3). Anything else is rejected.
 * - there must be at least one document, and each must have a text docType and
 *   issuerSigned and deviceSigned maps.
 * - the value of `version` is not checked, only that it is text.
 *
 * Nothing here is cryptographic. The documents are still unverified.
 * Unknown members, such as documentErrors, are ignored.
 */
export function parseDeviceResponse(bytes: Uint8Array): ParsedDeviceResponse {
  let decoded: unknown;
  try {
    decoded = decodeCbor(bytes);
  } catch (cause) {
    throw malformed("not valid CBOR", cause);
  }
  if (!(decoded instanceof Map)) {
    throw malformed("the top level is not a map");
  }

  const version = decoded.get("version");
  if (typeof version !== "string") {
    throw malformed("version is missing or not a text string");
  }

  const status = decoded.get("status");
  if (typeof status !== "number" || !Number.isInteger(status) || status < 0) {
    throw malformed("status is missing or not an unsigned integer");
  }
  if (status !== 0) {
    throw new DeviceResponseVerificationError("status", `The wallet returned status ${status}`);
  }

  const documents = decoded.get("documents");
  if (!Array.isArray(documents) || documents.length === 0) {
    throw malformed("documents is missing or empty");
  }

  return { version, documents: documents.map(parseDocument) };
}

function parseDocument(document: unknown, index: number): ParsedDocument {
  if (!(document instanceof Map)) {
    throw malformed(`document ${index} is not a map`);
  }
  const docType = document.get("docType");
  if (typeof docType !== "string" || docType === "") {
    throw malformed(`document ${index} has no docType`);
  }
  const issuerSigned = document.get("issuerSigned");
  if (!(issuerSigned instanceof Map)) {
    throw malformed(`document ${index} has no issuerSigned map`);
  }
  const deviceSigned = document.get("deviceSigned");
  if (!(deviceSigned instanceof Map)) {
    throw malformed(`document ${index} has no deviceSigned map`);
  }
  return { docType, issuerSigned, deviceSigned };
}
