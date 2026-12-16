import { decode } from "cborg";
import { describe, expect, it } from "vitest";
import { DeviceRequestBuilder } from "./device-request-builder.js";

// Tag 24 handler: return the inner byte string unchanged so we can decode it ourselves.
const tags: Array<(decodeInner: () => unknown) => unknown> = [];
tags[24] = (decodeInner) => decodeInner();

const mdl = {
  docType: "org.iso.18013.5.1.mDL",
  nameSpaces: {
    "org.iso.18013.5.1": { family_name: false, birth_date: true },
  },
};

describe("DeviceRequestBuilder", () => {
  it("returns base64url without padding", () => {
    const result = new DeviceRequestBuilder().build({ docRequests: [mdl] });
    expect(result).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  it("encodes version 1.0 and one DocRequest per requested document", () => {
    const result = new DeviceRequestBuilder().build({ docRequests: [mdl, mdl] });
    const decoded = decode(Buffer.from(result, "base64url"), { tags }) as {
      version: string;
      docRequests: Array<Record<string, unknown>>;
    };
    expect(decoded.version).toBe("1.0");
    expect(decoded.docRequests).toHaveLength(2);
  });

  it("wraps ItemsRequest as tag 24 over bytes holding the CBOR ItemsRequest", () => {
    const result = new DeviceRequestBuilder().build({ docRequests: [mdl] });
    const raw = Buffer.from(result, "base64url");

    // Without a tag 24 handler, decoding fails: proves the tag is present.
    expect(() => decode(raw)).toThrow();

    const decoded = decode(raw, { tags }) as { docRequests: Array<{ itemsRequest: Uint8Array }> };
    const itemsRequestBytes = decoded.docRequests[0]!.itemsRequest;
    expect(itemsRequestBytes).toBeInstanceOf(Uint8Array);

    const itemsRequest = decode(itemsRequestBytes);
    expect(itemsRequest).toEqual(mdl);
  });

  it("keeps IntentToRetain per element", () => {
    const result = new DeviceRequestBuilder().build({ docRequests: [mdl] });
    const decoded = decode(Buffer.from(result, "base64url"), { tags }) as {
      docRequests: Array<{ itemsRequest: Uint8Array }>;
    };
    const items = decode(decoded.docRequests[0]!.itemsRequest) as typeof mdl;
    expect(items.nameSpaces["org.iso.18013.5.1"]).toEqual({ family_name: false, birth_date: true });
  });

  it("has no readerAuth", () => {
    const result = new DeviceRequestBuilder().build({ docRequests: [mdl] });
    const decoded = decode(Buffer.from(result, "base64url"), { tags }) as {
      docRequests: Array<Record<string, unknown>>;
    };
    expect(Object.keys(decoded.docRequests[0]!)).toEqual(["itemsRequest"]);
  });

  it("rejects an empty request", () => {
    expect(() => new DeviceRequestBuilder().build({ docRequests: [] })).toThrow();
  });

  it("rejects a document with no namespaces or no elements", () => {
    const builder = new DeviceRequestBuilder();
    expect(() => builder.build({ docRequests: [{ docType: "x", nameSpaces: {} }] })).toThrow();
    expect(() =>
      builder.build({ docRequests: [{ docType: "x", nameSpaces: { ns: {} } }] }),
    ).toThrow();
  });
});
