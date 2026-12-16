import { createHash, timingSafeEqual } from "node:crypto";
import { decodeCbor, EmbeddedCbor, encodeCbor } from "../encoding/cbor.js";
import { DeviceResponseVerificationError } from "./device-response-verification-error.js";
import { toPlainValue } from "./element-values.js";
import type { DigestAlgorithm, MobileSecurityObject } from "./mso.js";

export interface IssuerSignedElement {
  nameSpace: string;
  identifier: string;
  value: unknown;
}

const NODE_HASH: Record<DigestAlgorithm, string> = {
  "SHA-256": "sha256",
  "SHA-384": "sha384",
  "SHA-512": "sha512",
};

function malformed(message: string, cause?: unknown): DeviceResponseVerificationError {
  return new DeviceResponseVerificationError(
    "malformed",
    `Malformed IssuerSigned: ${message}`,
    cause === undefined ? undefined : { cause },
  );
}
function mismatch(message: string): DeviceResponseVerificationError {
  return new DeviceResponseVerificationError("digest_mismatch", message);
}

/**
 * Step 7 check d (18013-5 9.3.1 item 3, 9.1.2.5): every element the wallet returned must
 * hash to the digest the issuer signed in the MSO.
 *
 * The issuer signed digests, not values, so this is what stops anyone changing an element
 * after issuance. Each item arrives as IssuerSignedItemBytes, `#6.24(bstr .cbor IssuerSignedItem)`,
 * and the digest is over those bytes including the tag. They are rebuilt from the decoded
 * contents with shortest-form lengths, so a wallet that encoded the wrapper differently would
 * fail here. That fails safe: the element is rejected, never accepted wrongly.
 *
 * Rejected: a namespace or digest id the MSO does not list, a different hash, and a repeated
 * digest id or element name within a namespace.
 * Returns the elements, which are now covered by the issuer's signature.
 */
export function verifyIssuerSignedItems(
  issuerSigned: Map<unknown, unknown>,
  mso: MobileSecurityObject,
): IssuerSignedElement[] {
  const nameSpaces = issuerSigned.get("nameSpaces");
  if (nameSpaces === undefined) {
    return []; // the wallet returned the document with no elements
  }
  if (!(nameSpaces instanceof Map)) {
    throw malformed("nameSpaces is not a map");
  }

  const elements: IssuerSignedElement[] = [];
  for (const [nameSpace, items] of nameSpaces) {
    if (typeof nameSpace !== "string" || !Array.isArray(items)) {
      throw malformed("nameSpaces is not a map of namespaces to lists of items");
    }
    const digests = mso.valueDigests.get(nameSpace);
    if (digests === undefined) {
      throw mismatch(`The MSO has no digests for namespace ${nameSpace}`);
    }

    const seenIds = new Set<number>();
    const seenNames = new Set<string>();
    for (const item of items) {
      if (!(item instanceof EmbeddedCbor)) {
        throw malformed("an item is not a tag 24 byte string");
      }

      let decoded: unknown;
      try {
        decoded = decodeCbor(item.bytes);
      } catch (cause) {
        throw malformed("an item is not valid CBOR", cause);
      }
      if (!(decoded instanceof Map)) {
        throw malformed("an item is not a map");
      }

      const digestId = decoded.get("digestID");
      const identifier = decoded.get("elementIdentifier");
      if (typeof digestId !== "number" || !Number.isInteger(digestId) || digestId < 0) {
        throw malformed("an item has no valid digestID");
      }
      if (typeof identifier !== "string" || identifier === "") {
        throw malformed("an item has no elementIdentifier");
      }
      if (!(decoded.get("random") instanceof Uint8Array) || !decoded.has("elementValue")) {
        throw malformed(`item ${identifier} is missing random or elementValue`);
      }
      if (seenIds.has(digestId) || seenNames.has(identifier)) {
        throw malformed(`namespace ${nameSpace} repeats a digestID or element`);
      }
      seenIds.add(digestId);
      seenNames.add(identifier);

      const expected = digests.get(digestId);
      if (expected === undefined) {
        throw mismatch(`The MSO has no digest for ${nameSpace} ${identifier} (digestID ${digestId})`);
      }
      const actual = createHash(NODE_HASH[mso.digestAlgorithm]).update(encodeCbor(item)).digest();
      if (expected.length !== actual.length || !timingSafeEqual(actual, expected)) {
        throw mismatch(`The digest of ${nameSpace} ${identifier} does not match the MSO`);
      }

      elements.push({ nameSpace, identifier, value: toPlainValue(decoded.get("elementValue")) });
    }
  }
  return elements;
}
