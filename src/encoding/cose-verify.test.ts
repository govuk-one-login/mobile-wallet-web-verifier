import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { describe, expect, it } from "vitest";
import { encodeCbor } from "./cbor.js";
import type { CoseSign1 } from "./cose-sign1.js";
import { CoseVerificationError, type CoseVerificationFailure, verifyCoseSign1 } from "./cose-verify.js";

const bytes = (...values: number[]) => new Uint8Array(values);

interface Suite {
  name: string;
  alg: number;
  hash: string | null;
  generate: () => { publicKey: KeyObject; privateKey: KeyObject };
}
const suites: Suite[] = [
  { name: "ES256", alg: -7, hash: "sha256", generate: () => generateKeyPairSync("ec", { namedCurve: "prime256v1" }) },
  { name: "ES384", alg: -35, hash: "sha384", generate: () => generateKeyPairSync("ec", { namedCurve: "secp384r1" }) },
  { name: "ES512", alg: -36, hash: "sha512", generate: () => generateKeyPairSync("ec", { namedCurve: "secp521r1" }) },
  { name: "EdDSA", alg: -8, hash: null, generate: () => generateKeyPairSync("ed25519") },
];

/** Build a COSE_Sign1 the way an independent signer would: from the RFC 9052 Sig_structure. */
function signed(suite: Suite, privateKey: KeyObject, payload: Uint8Array, detached = false): CoseSign1 {
  const protectedBytes = encodeCbor(new Map([[1, suite.alg]]));
  const toBeSigned = encodeCbor(["Signature1", protectedBytes, new Uint8Array(0), payload]);
  const signature =
    suite.hash === null
      ? sign(null, toBeSigned, privateKey)
      : sign(suite.hash, toBeSigned, { key: privateKey, dsaEncoding: "ieee-p1363" });
  return {
    protectedBytes,
    protectedHeader: new Map([[1, suite.alg]]),
    unprotectedHeader: new Map(),
    payload: detached ? null : payload,
    signature: new Uint8Array(signature),
  };
}

function reason(fn: () => void): CoseVerificationFailure {
  try {
    fn();
  } catch (error) {
    expect(error).toBeInstanceOf(CoseVerificationError);
    return (error as CoseVerificationError).reason;
  }
  throw new Error("expected verification to fail");
}

describe.each(suites)("verifyCoseSign1 with $name", (suite) => {
  const payload = bytes(1, 2, 3, 4, 5);

  it("accepts a valid signature with an attached payload", () => {
    const { publicKey, privateKey } = suite.generate();
    expect(() => verifyCoseSign1(signed(suite, privateKey, payload), publicKey)).not.toThrow();
  });

  it("accepts a valid signature with a detached payload", () => {
    const { publicKey, privateKey } = suite.generate();
    const sign1 = signed(suite, privateKey, payload, true);
    expect(() => verifyCoseSign1(sign1, publicKey, { detachedPayload: payload })).not.toThrow();
  });

  it("rejects a changed payload", () => {
    const { publicKey, privateKey } = suite.generate();
    const sign1 = signed(suite, privateKey, payload);
    sign1.payload = bytes(1, 2, 3, 4, 6);
    expect(reason(() => verifyCoseSign1(sign1, publicKey))).toBe("invalid_signature");
  });

  it("rejects a changed detached payload", () => {
    const { publicKey, privateKey } = suite.generate();
    const sign1 = signed(suite, privateKey, payload, true);
    expect(reason(() => verifyCoseSign1(sign1, publicKey, { detachedPayload: bytes(9) }))).toBe("invalid_signature");
  });

  it("rejects a changed signature", () => {
    const { publicKey, privateKey } = suite.generate();
    const sign1 = signed(suite, privateKey, payload);
    sign1.signature[sign1.signature.length - 1]! ^= 0x01;
    expect(reason(() => verifyCoseSign1(sign1, publicKey))).toBe("invalid_signature");
  });

  it("rejects a signature made by a different key of the same type", () => {
    const { privateKey } = suite.generate();
    const { publicKey: other } = suite.generate();
    expect(reason(() => verifyCoseSign1(signed(suite, privateKey, payload), other))).toBe("invalid_signature");
  });

  it("rejects a signature of the wrong length", () => {
    const { publicKey, privateKey } = suite.generate();
    const sign1 = signed(suite, privateKey, payload);
    sign1.signature = sign1.signature.slice(0, -1);
    expect(reason(() => verifyCoseSign1(sign1, publicKey))).toBe("invalid_signature");
    sign1.signature = new Uint8Array(0);
    expect(reason(() => verifyCoseSign1(sign1, publicKey))).toBe("invalid_signature");
  });

  it("rejects a protected header that was changed after signing", () => {
    const { publicKey, privateKey } = suite.generate();
    const sign1 = signed(suite, privateKey, payload);
    // Same algorithm, different bytes: an extra member. The signature covers the original bytes.
    const edited = encodeCbor(new Map<number, number>([[1, suite.alg], [4, 1]]));
    sign1.protectedBytes = edited;
    sign1.protectedHeader = new Map<number, number>([[1, suite.alg], [4, 1]]);
    expect(reason(() => verifyCoseSign1(sign1, publicKey))).toBe("invalid_signature");
  });
});

describe("verifyCoseSign1: rejecting what it should not guess about", () => {
  const es256 = suites[0]!;
  const payload = bytes(1, 2, 3);

  it("rejects a key of another type than the algorithm needs", () => {
    const { privateKey } = es256.generate();
    const sign1 = signed(es256, privateKey, payload);
    for (const wrong of [suites[1]!, suites[2]!, suites[3]!]) {
      expect(reason(() => verifyCoseSign1(sign1, wrong.generate().publicKey))).toBe("key_mismatch");
    }
  });

  it("rejects an EdDSA signature checked with an EC key, and the other way round", () => {
    const eddsa = suites[3]!;
    const { privateKey } = eddsa.generate();
    const sign1 = signed(eddsa, privateKey, payload);
    // EdDSA has no curve to compare, so the key type alone must catch this.
    for (const wrong of [suites[0]!, suites[1]!, suites[2]!]) {
      expect(reason(() => verifyCoseSign1(sign1, wrong.generate().publicKey))).toBe("key_mismatch");
    }
    const ecSign1 = signed(es256, es256.generate().privateKey, payload);
    expect(reason(() => verifyCoseSign1(ecSign1, eddsa.generate().publicKey))).toBe("key_mismatch");
  });

  it("rejects an RSA key", () => {
    const { privateKey } = es256.generate();
    const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    expect(reason(() => verifyCoseSign1(signed(es256, privateKey, payload), publicKey))).toBe("key_mismatch");
  });

  it("rejects an algorithm we do not accept", () => {
    const { publicKey, privateKey } = es256.generate();
    for (const alg of [-257, -37, 0, 5, -65]) {
      const sign1 = signed(es256, privateKey, payload);
      sign1.protectedHeader = new Map([[1, alg]]);
      expect(reason(() => verifyCoseSign1(sign1, publicKey))).toBe("unsupported_algorithm");
    }
  });

  it("rejects a missing or non-numeric algorithm", () => {
    const { publicKey, privateKey } = es256.generate();
    for (const header of [new Map(), new Map<number, unknown>([[1, "ES256"]]), new Map<number, unknown>([[1, null]])]) {
      const sign1 = signed(es256, privateKey, payload);
      sign1.protectedHeader = header;
      expect(reason(() => verifyCoseSign1(sign1, publicKey))).toBe("unsupported_algorithm");
    }
  });

  it("rejects an algorithm that is in the unprotected header too", () => {
    const { publicKey, privateKey } = es256.generate();
    const sign1 = signed(es256, privateKey, payload);
    sign1.unprotectedHeader = new Map([[1, -7]]);
    expect(reason(() => verifyCoseSign1(sign1, publicKey))).toBe("malformed");
  });

  it("rejects an algorithm that is only in the unprotected header", () => {
    const { publicKey, privateKey } = es256.generate();
    const sign1 = signed(es256, privateKey, payload);
    sign1.protectedHeader = new Map();
    sign1.unprotectedHeader = new Map([[1, -7]]);
    expect(reason(() => verifyCoseSign1(sign1, publicKey))).toBe("malformed");
  });

  it("rejects a critical header, since none are understood", () => {
    const { publicKey, privateKey } = es256.generate();
    const sign1 = signed(es256, privateKey, payload);
    sign1.protectedHeader = new Map<number, unknown>([[1, -7], [2, [99]]]);
    expect(reason(() => verifyCoseSign1(sign1, publicKey))).toBe("unsupported_algorithm");
  });

  it("rejects a payload that is both attached and supplied separately", () => {
    const { publicKey, privateKey } = es256.generate();
    const sign1 = signed(es256, privateKey, payload);
    expect(reason(() => verifyCoseSign1(sign1, publicKey, { detachedPayload: payload }))).toBe("malformed");
  });

  it("rejects a detached payload that was not supplied", () => {
    const { publicKey, privateKey } = es256.generate();
    const sign1 = signed(es256, privateKey, payload, true);
    expect(reason(() => verifyCoseSign1(sign1, publicKey))).toBe("malformed");
  });

  it("does not accept a signature made over the payload alone, without the Sig_structure", () => {
    const { publicKey, privateKey } = es256.generate();
    const sign1 = signed(es256, privateKey, payload);
    sign1.signature = new Uint8Array(sign("sha256", payload, { key: privateKey, dsaEncoding: "ieee-p1363" }));
    expect(reason(() => verifyCoseSign1(sign1, publicKey))).toBe("invalid_signature");
  });
});
