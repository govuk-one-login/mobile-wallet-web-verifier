import { describe, expect, it } from "vitest";
import { decodeCbor, EmbeddedCbor, embedCbor, encodeCbor } from "./cbor.js";

const hex = (text: string) => new Uint8Array(Buffer.from(text.replace(/ /g, ""), "hex"));

describe("decodeCbor", () => {
  it("decodes maps as Maps, so text and integer keys both work", () => {
    expect(decodeCbor(hex("a1 61 61 01"))).toEqual(new Map([["a", 1]])); // {"a": 1}
    expect(decodeCbor(hex("a1 20 02"))).toEqual(new Map([[-1, 2]])); // {-1: 2}
  });

  it("decodes tag 24 as EmbeddedCbor holding the inner bytes", () => {
    const decoded = decodeCbor(hex("d8 18 42 01 02"));
    expect(decoded).toBeInstanceOf(EmbeddedCbor);
    expect((decoded as EmbeddedCbor).bytes).toEqual(new Uint8Array([1, 2]));
  });

  it("round trips tag 24 with the encoder", () => {
    const encoded = encodeCbor({ item: embedCbor({ a: 1 }) });
    const decoded = decodeCbor(encoded) as Map<string, EmbeddedCbor>;
    expect(decodeCbor(decoded.get("item")!.bytes)).toEqual(new Map([["a", 1]]));
  });

  it("rejects tag 24 around something other than a byte string", () => {
    expect(() => decodeCbor(hex("d8 18 01"))).toThrow(); // tag 24 over the integer 1
  });

  it("decodes tag 0 and tag 1004 to the text they wrap", () => {
    expect(decodeCbor(hex("c0 62 41 42"))).toBe("AB"); // tag 0 over "AB"
    expect(decodeCbor(hex("d9 03 ec 62 41 42"))).toBe("AB"); // tag 1004 over "AB"
  });

  it("rejects tag 0 or 1004 around a non-text value", () => {
    expect(() => decodeCbor(hex("c0 01"))).toThrow();
    expect(() => decodeCbor(hex("d9 03 ec 01"))).toThrow();
  });

  it("rejects tags it does not know", () => {
    expect(() => decodeCbor(hex("d9 d9 f7 a0"))).toThrow(); // tag 55799 over {}
  });

  it("rejects duplicate map keys", () => {
    expect(() => decodeCbor(hex("a2 61 61 00 61 61 01"))).toThrow(); // {"a": 0, "a": 1}
  });

  it("rejects bytes after the first item", () => {
    expect(() => decodeCbor(hex("a0 00"))).toThrow();
  });

  it("rejects empty input", () => {
    expect(() => decodeCbor(new Uint8Array(0))).toThrow();
  });
});
