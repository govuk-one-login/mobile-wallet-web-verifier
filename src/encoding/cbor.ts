import { decode, encode, Token, Type } from "cborg";

/**
 * CBOR tag 24 around a byte string: `#6.24(bstr .cbor X)` in the CDDL of ISO 18013-5.
 * Holds the already-encoded CBOR bytes of X. Used for ItemsRequestBytes when encoding,
 * and produced by decodeCbor when it reads a tag 24 value.
 */
export class EmbeddedCbor {
  constructor(readonly bytes: Uint8Array) {}
}

/** Encode `value` to CBOR and wrap it as `#6.24(bstr .cbor value)`. */
export function embedCbor(value: unknown): EmbeddedCbor {
  return new EmbeddedCbor(encodeCbor(value));
}

const typeEncoders = {
  Object(value: object): Token[] | null {
    if (value instanceof EmbeddedCbor) {
      return [new Token(Type.tag, 24), new Token(Type.bytes, value.bytes)];
    }
    return null;
  },
};

/**
 * Encode a value to CBOR.
 * - plain objects and Maps become CBOR maps (use a Map for integer keys)
 * - Uint8Array becomes a byte string
 * - EmbeddedCbor becomes tag 24 over a byte string
 * cborg writes the shortest form for lengths and integers.
 */
export function encodeCbor(value: unknown): Uint8Array {
  return encode(value, { typeEncoders });
}

function expectType<T>(value: unknown, check: (v: unknown) => v is T, what: string): T {
  if (!check(value)) throw new Error(`Unexpected CBOR content: ${what}`);
  return value;
}
const isString = (v: unknown): v is string => typeof v === "string";
const isBytes = (v: unknown): v is Uint8Array => v instanceof Uint8Array;

// Tags we accept when decoding. Any other tag is rejected (cborg throws), so an
// unfamiliar structure fails closed instead of being half understood.
const decodeTags: Record<number, (inner: () => unknown) => unknown> = {
  0: (inner) => expectType(inner(), isString, "tag 0 (date-time) must wrap a text string"),
  18: (inner) => inner(), // COSE_Sign1 tag: the array itself
  24: (inner) => new EmbeddedCbor(expectType(inner(), isBytes, "tag 24 must wrap a byte string")),
  1004: (inner) => expectType(inner(), isString, "tag 1004 (full-date) must wrap a text string"),
};

/**
 * Decode one CBOR item from `bytes`. Used for data received from a wallet.
 * - maps become `Map`s, so integer keys (COSE) and text keys both work
 * - tag 24 becomes an EmbeddedCbor holding the inner bytes
 * - tags 0 and 1004 become the text string they wrap, tag 18 becomes the array
 * - duplicate map keys are rejected (cborg would otherwise keep the last one silently)
 * - trailing bytes after the item are rejected, and so are tags not listed above
 * Throws on any problem.
 */
export function decodeCbor(bytes: Uint8Array): unknown {
  return decode(bytes, { useMaps: true, rejectDuplicateMapKeys: true, tags: decodeTags });
}
