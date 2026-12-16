import { decodeCbor } from "./cbor.js";

/** Thrown when a value is not a COSE_Sign1 of the shape we understand. */
export class CoseFormatError extends Error {
  constructor(message: string, options?: { cause: unknown }) {
    super(message, options);
    this.name = "CoseFormatError";
  }
}

/**
 * COSE_Sign1 = [ protected: bstr, unprotected: map, payload: bstr / nil, signature: bstr ]
 * (RFC 9052 section 4.2). IssuerAuth and DeviceSignature in an mdoc are both this shape.
 * This only reads the structure. It does not check any signature.
 */
export interface CoseSign1 {
  /** The protected header exactly as received. The signature covers these bytes, not a re-encoding. */
  protectedBytes: Uint8Array;
  /** `protectedBytes` decoded. An empty byte string means an empty map. */
  protectedHeader: Map<unknown, unknown>;
  unprotectedHeader: Map<unknown, unknown>;
  /** null means the payload is detached (it is supplied separately, as in DeviceSignature). */
  payload: Uint8Array | null;
  signature: Uint8Array;
}

/** Read a COSE_Sign1 from an already decoded CBOR value (an array of four items). */
export function parseCoseSign1(value: unknown): CoseSign1 {
  if (!Array.isArray(value) || value.length !== 4) {
    throw new CoseFormatError("COSE_Sign1 must be an array of four items");
  }
  const [protectedBytes, unprotectedHeader, payload, signature] = value as unknown[];

  if (!(protectedBytes instanceof Uint8Array)) {
    throw new CoseFormatError("COSE_Sign1 protected header must be a byte string");
  }
  if (!(unprotectedHeader instanceof Map)) {
    throw new CoseFormatError("COSE_Sign1 unprotected header must be a map");
  }
  if (payload !== null && !(payload instanceof Uint8Array)) {
    throw new CoseFormatError("COSE_Sign1 payload must be a byte string or null");
  }
  if (!(signature instanceof Uint8Array)) {
    throw new CoseFormatError("COSE_Sign1 signature must be a byte string");
  }

  let protectedHeader: Map<unknown, unknown>;
  if (protectedBytes.length === 0) {
    protectedHeader = new Map();
  } else {
    let decoded: unknown;
    try {
      decoded = decodeCbor(protectedBytes);
    } catch (cause) {
      throw new CoseFormatError("COSE_Sign1 protected header is not valid CBOR", { cause });
    }
    if (!(decoded instanceof Map)) {
      throw new CoseFormatError("COSE_Sign1 protected header must encode a map");
    }
    protectedHeader = decoded;
  }

  return { protectedBytes, protectedHeader, unprotectedHeader, payload, signature };
}
