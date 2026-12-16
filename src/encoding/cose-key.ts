import { createPublicKey, type JsonWebKey, type KeyObject } from "node:crypto";

// COSE_Key labels (RFC 9052 / RFC 9053)
const KTY = 1;
const CRV = -1;
const X = -2;
const Y = -3;
const KTY_OKP = 1;
const KTY_EC2 = 2;
const CRV_P256 = 1;
const CRV_ED25519 = 6;

/**
 * Convert a P-256 public JWK to a COSE_Key.
 * Only kty, crv, x and y are included, following 18013-5 9.1.5.2
 * ("should not contain optional parameters except for x, y and crv").
 * Returns a Map because the labels are integers.
 */
export function p256JwkToCoseKey(jwk: JsonWebKey): Map<number, number | Uint8Array> {
  if (jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.x || !jwk.y) {
    throw new Error("Expected a P-256 public JWK with x and y");
  }
  return new Map<number, number | Uint8Array>([
    [KTY, KTY_EC2],
    [CRV, CRV_P256],
    [X, Buffer.from(jwk.x, "base64url")],
    [Y, Buffer.from(jwk.y, "base64url")],
  ]);
}

/** Thrown when a COSE_Key is unreadable, unsupported, or not a valid public key. */
export class CoseKeyError extends Error {
  constructor(message: string, options?: { cause: unknown }) {
    super(message, options);
    this.name = "CoseKeyError";
  }
}

// COSE curve number -> JWK curve name and coordinate size in bytes (RFC 9053 table 18).
const EC2_CURVES: Record<number, { name: "P-256" | "P-384" | "P-521"; size: number }> = {
  1: { name: "P-256", size: 32 },
  2: { name: "P-384", size: 48 },
  3: { name: "P-521", size: 66 },
};

/**
 * Read a COSE_Key (as decoded by decodeCbor, so a Map) into a public key.
 *
 * Supported: EC2 with P-256, P-384 or P-521, and OKP with Ed25519. Anything else is
 * rejected, for example X25519 or Brainpool curves. The coordinates must have exactly the
 * length of the curve, and the point must be on the curve (the import checks this).
 * Private key members are never read.
 */
export function coseKeyToPublicKey(value: unknown): KeyObject {
  if (!(value instanceof Map)) {
    throw new CoseKeyError("COSE_Key must be a map");
  }
  const kty = value.get(KTY);
  const crv = value.get(CRV);
  const x = value.get(X);
  const y = value.get(Y);

  let jwk: JsonWebKey;
  if (kty === KTY_EC2) {
    const curve = typeof crv === "number" ? EC2_CURVES[crv] : undefined;
    if (curve === undefined) {
      throw new CoseKeyError(`Unsupported EC2 curve: ${String(crv)}`);
    }
    if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== curve.size || y.length !== curve.size) {
      throw new CoseKeyError(`EC2 key needs x and y of ${curve.size} bytes each`);
    }
    jwk = { kty: "EC", crv: curve.name, x: Buffer.from(x).toString("base64url"), y: Buffer.from(y).toString("base64url") };
  } else if (kty === KTY_OKP) {
    if (crv !== CRV_ED25519) {
      throw new CoseKeyError(`Unsupported OKP curve: ${String(crv)}`);
    }
    if (!(x instanceof Uint8Array) || x.length !== 32 || y !== undefined) {
      throw new CoseKeyError("Ed25519 key needs x of 32 bytes and no y");
    }
    jwk = { kty: "OKP", crv: "Ed25519", x: Buffer.from(x).toString("base64url") };
  } else {
    throw new CoseKeyError(`Unsupported key type: ${String(kty)}`);
  }

  try {
    return createPublicKey({ key: jwk, format: "jwk" });
  } catch (cause) {
    throw new CoseKeyError("COSE_Key is not a valid public key", { cause });
  }
}
