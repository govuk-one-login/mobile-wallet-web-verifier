import { describe, expect, it } from "vitest";
import { encodeCbor } from "../encoding/cbor.js";
import { DeviceResponseVerificationError } from "./device-response-verification-error.js";
import { parseDeviceResponse } from "./device-response-parser.js";

const hex = (text: string) => new Uint8Array(Buffer.from(text.replace(/ /g, ""), "hex"));

function document(overrides: Record<string, unknown> = {}) {
  return {
    docType: "org.iso.18013.5.1.mDL",
    issuerSigned: {},
    deviceSigned: {},
    ...overrides,
  };
}

function response(overrides: Record<string, unknown> = {}) {
  return encodeCbor({ version: "1.0", documents: [document()], status: 0, ...overrides });
}

/** Parse and return the error it throws, so each test can check the code. */
function failure(bytes: Uint8Array): DeviceResponseVerificationError {
  try {
    parseDeviceResponse(bytes);
  } catch (error) {
    expect(error).toBeInstanceOf(DeviceResponseVerificationError);
    return error as DeviceResponseVerificationError;
  }
  throw new Error("expected parseDeviceResponse to throw");
}

describe("parseDeviceResponse", () => {
  it("accepts a well-formed response and returns its documents", () => {
    const parsed = parseDeviceResponse(response());
    expect(parsed.version).toBe("1.0");
    expect(parsed.documents).toHaveLength(1);
    expect(parsed.documents[0]!.docType).toBe("org.iso.18013.5.1.mDL");
    expect(parsed.documents[0]!.issuerSigned).toBeInstanceOf(Map);
    expect(parsed.documents[0]!.deviceSigned).toBeInstanceOf(Map);
  });

  it("accepts several documents", () => {
    const bytes = response({ documents: [document(), document({ docType: "other" })] });
    expect(parseDeviceResponse(bytes).documents.map((d) => d.docType)).toEqual([
      "org.iso.18013.5.1.mDL",
      "other",
    ]);
  });

  it("ignores members it does not know, such as documentErrors", () => {
    expect(() => parseDeviceResponse(response({ documentErrors: [{ "some.doc": 0 }] }))).not.toThrow();
  });

  describe("status", () => {
    it("rejects a non-zero status with the code 'status'", () => {
      const error = failure(response({ status: 10 }));
      expect(error.code).toBe("status");
      expect(error.message).toContain("10");
    });

    it("rejects a non-zero status even when documents are present", () => {
      expect(failure(response({ status: 12 })).code).toBe("status");
    });

    it("rejects a non-zero status when documents are absent", () => {
      expect(failure(encodeCbor({ version: "1.0", status: 11 })).code).toBe("status");
    });

    it("treats a missing or non-integer status as malformed", () => {
      expect(failure(encodeCbor({ version: "1.0", documents: [document()] })).code).toBe("malformed");
      expect(failure(response({ status: "0" })).code).toBe("malformed");
      expect(failure(response({ status: -1 })).code).toBe("malformed");
      expect(failure(response({ status: 0.5 })).code).toBe("malformed");
    });
  });

  describe("malformed input", () => {
    it("rejects bytes that are not CBOR", () => {
      expect(failure(hex("ff ff ff")).code).toBe("malformed");
      expect(failure(new Uint8Array(0)).code).toBe("malformed");
    });

    it("rejects a top level that is not a map", () => {
      expect(failure(encodeCbor(["version", "1.0"])).code).toBe("malformed");
      expect(failure(encodeCbor("text")).code).toBe("malformed");
    });

    it("rejects bytes after the response", () => {
      const bytes = response();
      const withExtra = new Uint8Array([...bytes, 0x00]);
      expect(failure(withExtra).code).toBe("malformed");
    });

    it("rejects duplicate keys, so the same member cannot appear twice", () => {
      // {"status": 0, "status": 10}: a parser that kept the first value would accept this
      const duplicate = hex("a2 66 73 74 61 74 75 73 00 66 73 74 61 74 75 73 0a");
      expect(failure(duplicate).code).toBe("malformed");
    });

    it("rejects a missing or non-text version", () => {
      expect(failure(encodeCbor({ documents: [document()], status: 0 })).code).toBe("malformed");
      expect(failure(response({ version: 1 })).code).toBe("malformed");
    });

    it("rejects missing, empty or non-array documents", () => {
      expect(failure(encodeCbor({ version: "1.0", status: 0 })).code).toBe("malformed");
      expect(failure(response({ documents: [] })).code).toBe("malformed");
      expect(failure(response({ documents: "x" })).code).toBe("malformed");
    });

    it("rejects a document that is not a map or lacks a docType", () => {
      expect(failure(response({ documents: ["x"] })).code).toBe("malformed");
      expect(failure(response({ documents: [document({ docType: undefined })] })).code).toBe("malformed");
      expect(failure(response({ documents: [document({ docType: 5 })] })).code).toBe("malformed");
      expect(failure(response({ documents: [document({ docType: "" })] })).code).toBe("malformed");
    });

    it("rejects a document without issuerSigned or deviceSigned maps", () => {
      expect(failure(response({ documents: [document({ issuerSigned: undefined })] })).code).toBe("malformed");
      expect(failure(response({ documents: [document({ issuerSigned: [] })] })).code).toBe("malformed");
      expect(failure(response({ documents: [document({ deviceSigned: undefined })] })).code).toBe("malformed");
    });

    it("rejects the whole response if only one of several documents is bad", () => {
      const bytes = response({ documents: [document(), document({ docType: undefined })] });
      expect(failure(bytes).code).toBe("malformed");
    });
  });
});
