import { verify, type KeyObject } from "node:crypto";
import { encodeCbor } from "./cbor.js";
import type { CoseSign1 } from "./cose-sign1.js";

export type CoseVerificationFailure =
  | "unsupported_algorithm" // the algorithm is not one we accept, or the header asks for something we do not understand
  | "key_mismatch" // the key is not of the type the algorithm needs
  | "malformed" // the structure is ambiguous or incomplete
  | "invalid_signature"; // the signature does not verify

export class CoseVerificationError extends Error {
  constructor(
    readonly reason: CoseVerificationFailure,
    message: string,
    options?: { cause: unknown },
  ) {
    super(message, options);
    this.name = "CoseVerificationError";
  }
}

interface CoseAlgorithm {
  name: string;
  /** Node digest name, or null when the algorithm hashes internally (EdDSA). */
  hash: string | null;
  keyType: "ec" | "ed25519";
  /** OpenSSL curve name for EC keys. */
  curve: string | null;
  /** COSE signatures are the raw r||s (or EdDSA) value, so the length is fixed. */
  signatureLength: number;
}

// COSE algorithm identifiers (RFC 9053).
const ALGORITHMS = new Map<number, CoseAlgorithm>([
  [-7, { name: "ES256", hash: "sha256", keyType: "ec", curve: "prime256v1", signatureLength: 64 }],
  [-35, { name: "ES384", hash: "sha384", keyType: "ec", curve: "secp384r1", signatureLength: 96 }],
  [-36, { name: "ES512", hash: "sha512", keyType: "ec", curve: "secp521r1", signatureLength: 132 }],
  [-8, { name: "EdDSA", hash: null, keyType: "ed25519", curve: null, signatureLength: 64 }],
]);

const ALG = 1;
const CRIT = 2;

/**
 * Verify the signature of a COSE_Sign1 (RFC 9052 section 4) with `publicKey`.
 * Returns normally if it is valid and throws CoseVerificationError otherwise.
 *
 * Accepted algorithms: ES256, ES384, ES512 and EdDSA (Ed25519). The key must match the
 * algorithm, so an ES256 signature is never checked with a P-384 key, for example.
 * Anything unexpected is rejected, not skipped:
 *  - the algorithm must be in the protected header, and not also in the unprotected one
 *  - a `crit` header is rejected, because we understand no critical extensions
 *  - the payload is either inside the structure or supplied as `detachedPayload`, never both
 *
 * The bytes that are signed are built from the protected header exactly as received.
 */
export function verifyCoseSign1(
  sign1: CoseSign1,
  publicKey: KeyObject,
  options: { detachedPayload?: Uint8Array } = {},
): void {
  if (sign1.protectedHeader.has(CRIT)) {
    throw new CoseVerificationError("unsupported_algorithm", "The signature has a critical header we do not understand");
  }
  if (sign1.unprotectedHeader.has(ALG)) {
    throw new CoseVerificationError("malformed", "The algorithm must not be given in the unprotected header");
  }

  const identifier = sign1.protectedHeader.get(ALG);
  const algorithm = typeof identifier === "number" ? ALGORITHMS.get(identifier) : undefined;
  if (algorithm === undefined) {
    throw new CoseVerificationError("unsupported_algorithm", `Unsupported or missing signature algorithm: ${String(identifier)}`);
  }

  if (publicKey.asymmetricKeyType !== algorithm.keyType) {
    throw new CoseVerificationError("key_mismatch", `${algorithm.name} needs a ${algorithm.keyType} key, not ${String(publicKey.asymmetricKeyType)}`);
  }
  if (algorithm.curve !== null && publicKey.asymmetricKeyDetails?.namedCurve !== algorithm.curve) {
    throw new CoseVerificationError("key_mismatch", `${algorithm.name} needs a ${algorithm.curve} key, not ${String(publicKey.asymmetricKeyDetails?.namedCurve)}`);
  }

  if (sign1.payload !== null && options.detachedPayload !== undefined) {
    throw new CoseVerificationError("malformed", "The payload is both inside the structure and supplied separately");
  }
  const payload = sign1.payload ?? options.detachedPayload;
  if (payload === undefined) {
    throw new CoseVerificationError("malformed", "The signature has no payload to verify");
  }

  if (sign1.signature.length !== algorithm.signatureLength) {
    throw new CoseVerificationError("invalid_signature", `${algorithm.name} signatures are ${algorithm.signatureLength} bytes`);
  }

  // Sig_structure = ["Signature1", protected, external_aad, payload]   (RFC 9052 section 4.4)
  const toBeSigned = encodeCbor(["Signature1", sign1.protectedBytes, new Uint8Array(0), payload]);

  let valid: boolean;
  try {
    valid =
      algorithm.hash === null
        ? verify(null, toBeSigned, publicKey, sign1.signature)
        : verify(algorithm.hash, toBeSigned, { key: publicKey, dsaEncoding: "ieee-p1363" }, sign1.signature);
  } catch (cause) {
    throw new CoseVerificationError("invalid_signature", "The signature could not be checked", { cause });
  }
  if (!valid) {
    throw new CoseVerificationError("invalid_signature", "The signature does not match");
  }
}
