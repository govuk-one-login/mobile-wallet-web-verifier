import { describe, expect, it } from "vitest";
import { decodeCbor, encodeCbor } from "../encoding/cbor.js";
import { failureOf } from "../test-support/failure-of.js";
import { readIssuerAuth } from "./issuer-auth.js";

const bytes = (...values: number[]) => new Uint8Array(values);
const protectedEs256 = encodeCbor(new Map([[1, -7]]));
const certA = bytes(0x30, 0x01, 0xaa);
const certB = bytes(0x30, 0x01, 0xbb);

/**
 * Builds `issuerSigned` the way it arrives from the wallet: encode to CBOR, then decode with
 * our strict decoder, so the test exercises the real shapes (Maps, byte strings, tags).
 */
function issuerSignedWith(issuerAuth: unknown): Map<unknown, unknown> {
  const wire = encodeCbor({ issuerAuth, nameSpaces: {} });
  return decodeCbor(wire) as Map<unknown, unknown>;
}
const sign1 = (unprotected: Map<unknown, unknown>, protectedHeader: Uint8Array = protectedEs256) => [
  protectedHeader,
  unprotected,
  bytes(1, 2, 3),
  bytes(9, 9),
];

describe("readIssuerAuth", () => {
  it("reads a single certificate given as a byte string, as Multipaz sends it", () => {
    const result = readIssuerAuth(issuerSignedWith(sign1(new Map([[33, certA]]))));
    expect(result.certificateChain).toEqual([certA]);
    expect(result.coseSign1.payload).toEqual(bytes(1, 2, 3));
    expect(result.coseSign1.signature).toEqual(bytes(9, 9));
    expect(result.coseSign1.protectedHeader).toEqual(new Map([[1, -7]]));
  });

  it("reads a list of certificates, leaf first", () => {
    const result = readIssuerAuth(issuerSignedWith(sign1(new Map([[33, [certA, certB]]]))));
    expect(result.certificateChain).toEqual([certA, certB]);
  });

  it("reads a list holding one certificate", () => {
    expect(readIssuerAuth(issuerSignedWith(sign1(new Map([[33, [certA]]])))).certificateChain).toEqual([certA]);
  });

  it("ignores other header members", () => {
    const unprotected = new Map<unknown, unknown>([[4, bytes(1)], [33, certA]]);
    expect(readIssuerAuth(issuerSignedWith(sign1(unprotected))).certificateChain).toEqual([certA]);
  });

  it("reports a missing issuerAuth as malformed", () => {
    const issuerSigned = decodeCbor(encodeCbor({ nameSpaces: {} })) as Map<unknown, unknown>;
    expect(failureOf(() => readIssuerAuth(issuerSigned)).code).toBe("malformed");
  });

  it("reports an IssuerAuth that is not a COSE_Sign1 as malformed", () => {
    const error = failureOf(() => readIssuerAuth(issuerSignedWith("not an array")));
    expect(error.code).toBe("malformed");
    expect(error.message).toContain("Malformed IssuerAuth");

    expect(failureOf(() => readIssuerAuth(issuerSignedWith([1, 2, 3]))).code).toBe("malformed");
    expect(failureOf(() => readIssuerAuth(issuerSignedWith(sign1(new Map([[33, certA]]), bytes(0xff))))).code).toBe(
      "malformed",
    );
  });

  it("reports a missing x5chain as certificate_malformed", () => {
    const error = failureOf(() => readIssuerAuth(issuerSignedWith(sign1(new Map()))));
    expect(error.code).toBe("certificate_malformed");
  });

  it("reports an empty x5chain list as certificate_malformed", () => {
    expect(failureOf(() => readIssuerAuth(issuerSignedWith(sign1(new Map([[33, []]]))))).code).toBe(
      "certificate_malformed",
    );
  });

  it("reports an x5chain of the wrong type as certificate_malformed", () => {
    for (const bad of ["text", 5, new Map(), [certA, "text"], [certA, 5]]) {
      expect(failureOf(() => readIssuerAuth(issuerSignedWith(sign1(new Map([[33, bad]]))))).code).toBe(
        "certificate_malformed",
      );
    }
  });

  it("does not read an x5chain from the protected header", () => {
    const protectedWithChain = encodeCbor(new Map<number, unknown>([[1, -7], [33, certA]]));
    const error = failureOf(() => readIssuerAuth(issuerSignedWith(sign1(new Map(), protectedWithChain))));
    expect(error.code).toBe("certificate_malformed");
  });
});
