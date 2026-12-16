import { describe, expect, it } from "vitest";
import { encodeCbor } from "./cbor.js";
import { CoseFormatError, parseCoseSign1 } from "./cose-sign1.js";

const bytes = (...values: number[]) => new Uint8Array(values);
const protectedEs256 = encodeCbor(new Map([[1, -7]])); // { 1 (alg): -7 (ES256) }

function valid(overrides: Partial<Record<"protected" | "unprotected" | "payload" | "signature", unknown>> = {}) {
  return [
    "protected" in overrides ? overrides.protected : protectedEs256,
    "unprotected" in overrides ? overrides.unprotected : new Map([[33, bytes(9)]]),
    "payload" in overrides ? overrides.payload : bytes(1, 2, 3),
    "signature" in overrides ? overrides.signature : bytes(7, 7),
  ];
}

function rejects(value: unknown, message?: RegExp) {
  expect(() => parseCoseSign1(value)).toThrow(CoseFormatError);
  if (message) expect(() => parseCoseSign1(value)).toThrow(message);
}

describe("parseCoseSign1", () => {
  it("reads the four members", () => {
    const parsed = parseCoseSign1(valid());
    expect(parsed.protectedBytes).toEqual(protectedEs256);
    expect(parsed.protectedHeader).toEqual(new Map([[1, -7]]));
    expect(parsed.unprotectedHeader).toEqual(new Map([[33, bytes(9)]]));
    expect(parsed.payload).toEqual(bytes(1, 2, 3));
    expect(parsed.signature).toEqual(bytes(7, 7));
  });

  it("keeps the protected header bytes exactly as received, since a signature covers them", () => {
    const parsed = parseCoseSign1(valid());
    expect(parsed.protectedBytes).toBe(valid()[0]); // same bytes, not a re-encoding
  });

  it("treats an empty protected header byte string as an empty map", () => {
    const parsed = parseCoseSign1(valid({ protected: new Uint8Array(0) }));
    expect(parsed.protectedHeader).toEqual(new Map());
    expect(parsed.protectedBytes).toHaveLength(0);
  });

  it("allows a null payload, meaning detached", () => {
    expect(parseCoseSign1(valid({ payload: null })).payload).toBeNull();
  });

  it("rejects anything that is not an array of four", () => {
    rejects("text", /array of four/);
    rejects(new Map(), /array of four/);
    rejects(null, /array of four/);
    rejects([], /array of four/);
    rejects(valid().slice(0, 3), /array of four/);
    rejects([...valid(), bytes(1)], /array of four/);
  });

  it("rejects a protected header that is not a byte string", () => {
    rejects(valid({ protected: new Map([[1, -7]]) }), /protected header must be a byte string/);
    rejects(valid({ protected: "x" }), /protected header must be a byte string/);
  });

  it("rejects a protected header that is not valid CBOR", () => {
    rejects(valid({ protected: bytes(0xff, 0xff) }), /not valid CBOR/);
  });

  it("rejects a protected header that does not encode a map", () => {
    rejects(valid({ protected: encodeCbor([1, 2]) }), /must encode a map/);
    rejects(valid({ protected: encodeCbor("text") }), /must encode a map/);
  });

  it("rejects a protected header with a repeated key", () => {
    // { 1: -7, 1: -35 } written by hand
    rejects(valid({ protected: bytes(0xa2, 0x01, 0x26, 0x01, 0x38, 0x22) }), /not valid CBOR/);
  });

  it("rejects an unprotected header that is not a map", () => {
    rejects(valid({ unprotected: [] }), /unprotected header must be a map/);
    rejects(valid({ unprotected: bytes(1) }), /unprotected header must be a map/);
  });

  it("rejects a payload that is neither a byte string nor null", () => {
    rejects(valid({ payload: "text" }), /payload/);
    rejects(valid({ payload: undefined }), /payload/);
    rejects(valid({ payload: 5 }), /payload/);
  });

  it("rejects a signature that is not a byte string", () => {
    rejects(valid({ signature: null }), /signature/);
    rejects(valid({ signature: "sig" }), /signature/);
  });
});
