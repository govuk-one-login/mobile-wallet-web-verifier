import { decodeCbor, EmbeddedCbor } from "../encoding/cbor.js";
import { DeviceResponseVerificationError } from "./device-response-verification-error.js";

export type DigestAlgorithm = "SHA-256" | "SHA-384" | "SHA-512";
const DIGEST_ALGORITHMS: ReadonlySet<string> = new Set(["SHA-256", "SHA-384", "SHA-512"]);

/** The parts of the MobileSecurityObject (18013-5 9.1.2.4) that verification needs. */
export interface MobileSecurityObject {
  version: string;
  digestAlgorithm: DigestAlgorithm;
  docType: string;
  /** namespace -> digestID -> digest */
  valueDigests: Map<string, Map<number, Uint8Array>>;
  /** The holder's device key, still as a COSE_Key map. Used to check DeviceAuth. */
  deviceKey: Map<unknown, unknown>;
  signed: Date;
  validFrom: Date;
  validUntil: Date;
}

function invalid(message: string, cause?: unknown): DeviceResponseVerificationError {
  return new DeviceResponseVerificationError(
    "mso_invalid",
    `Invalid MSO: ${message}`,
    cause === undefined ? undefined : { cause },
  );
}

// A strict RFC 3339 date-time. Date.parse alone accepts many looser forms.
const DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

function readDate(source: Map<unknown, unknown>, key: string): Date {
  const value = source.get(key);
  if (typeof value !== "string" || !DATE_TIME.test(value)) {
    throw invalid(`validityInfo.${key} is not a date-time`);
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw invalid(`validityInfo.${key} is not a real date`);
  }
  return date;
}

/**
 * Read the MSO from the IssuerAuth payload, which is MobileSecurityObjectBytes:
 * `#6.24(bstr .cbor MobileSecurityObject)` (18013-5 9.1.2.4).
 * The signature must already have been checked: nothing here is trusted until it has.
 */
export function readMso(payload: Uint8Array | null): MobileSecurityObject {
  if (payload === null) {
    throw invalid("IssuerAuth has no payload");
  }

  let outer: unknown;
  try {
    outer = decodeCbor(payload);
  } catch (cause) {
    throw invalid("the payload is not valid CBOR", cause);
  }
  if (!(outer instanceof EmbeddedCbor)) {
    throw invalid("the payload is not a tag 24 byte string");
  }

  let mso: unknown;
  try {
    mso = decodeCbor(outer.bytes);
  } catch (cause) {
    throw invalid("the MSO is not valid CBOR", cause);
  }
  if (!(mso instanceof Map)) {
    throw invalid("the MSO is not a map");
  }

  const version = mso.get("version");
  if (version !== "1.0") {
    throw invalid(`unsupported version ${JSON.stringify(version)}`);
  }

  const digestAlgorithm = mso.get("digestAlgorithm");
  if (typeof digestAlgorithm !== "string" || !DIGEST_ALGORITHMS.has(digestAlgorithm)) {
    throw invalid(`unsupported digestAlgorithm ${JSON.stringify(digestAlgorithm)}`);
  }

  const docType = mso.get("docType");
  if (typeof docType !== "string" || docType === "") {
    throw invalid("docType is missing");
  }

  const rawDigests = mso.get("valueDigests");
  if (!(rawDigests instanceof Map)) {
    throw invalid("valueDigests is missing");
  }
  const valueDigests = new Map<string, Map<number, Uint8Array>>();
  for (const [nameSpace, digests] of rawDigests) {
    if (typeof nameSpace !== "string" || !(digests instanceof Map)) {
      throw invalid("valueDigests is not a map of namespaces to digest maps");
    }
    const byId = new Map<number, Uint8Array>();
    for (const [id, digest] of digests) {
      if (typeof id !== "number" || !Number.isInteger(id) || id < 0 || !(digest instanceof Uint8Array)) {
        throw invalid(`valueDigests for ${nameSpace} is not a map of digest ids to byte strings`);
      }
      byId.set(id, digest);
    }
    valueDigests.set(nameSpace, byId);
  }

  const deviceKeyInfo = mso.get("deviceKeyInfo");
  const deviceKey = deviceKeyInfo instanceof Map ? deviceKeyInfo.get("deviceKey") : undefined;
  if (!(deviceKey instanceof Map)) {
    throw invalid("deviceKeyInfo.deviceKey is missing");
  }

  const validityInfo = mso.get("validityInfo");
  if (!(validityInfo instanceof Map)) {
    throw invalid("validityInfo is missing");
  }

  return {
    version,
    digestAlgorithm: digestAlgorithm as DigestAlgorithm,
    docType,
    valueDigests,
    deviceKey,
    signed: readDate(validityInfo, "signed"),
    validFrom: readDate(validityInfo, "validFrom"),
    validUntil: readDate(validityInfo, "validUntil"),
  };
}

/**
 * Step 7 checks e and f (18013-5 9.3.1): the MSO is for the document it came with, and
 * `now` is inside its validity window (both ends included).
 *
 * Not checked: how the MSO window compares with the DS certificate's window. The chain check
 * already requires `now` to be inside the certificate's window.
 */
export function checkMso(mso: MobileSecurityObject, docType: string, now: Date): void {
  if (mso.docType !== docType) {
    throw invalid(`it is for ${JSON.stringify(mso.docType)}, but the document is ${JSON.stringify(docType)}`);
  }
  if (mso.validFrom > mso.validUntil) {
    throw invalid("validFrom is after validUntil");
  }
  if (now < mso.validFrom) {
    throw invalid("it is not valid yet");
  }
  if (now > mso.validUntil) {
    throw invalid("it has expired");
  }
}
