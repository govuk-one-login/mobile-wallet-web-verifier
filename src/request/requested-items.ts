import { decodeCbor, EmbeddedCbor } from "../encoding/cbor.js";

export interface RequestedDocument {
  docType: string;
  /** namespace -> element identifier -> IntentToRetain */
  nameSpaces: Map<string, Map<string, boolean>>;
}

/**
 * Read back a DeviceRequest string that this library built (see DeviceRequestBuilder), so a
 * response can be compared with what was asked for.
 *
 * The input is our own stored value, not anything the wallet or the page sent, so a problem
 * here is an internal inconsistency and throws a plain Error.
 */
export function readRequestedItems(deviceRequest: string): RequestedDocument[] {
  const fail = (what: string) => new Error(`Stored DeviceRequest is not readable: ${what}`);

  const decoded = decodeCbor(Buffer.from(deviceRequest, "base64url"));
  const docRequests = decoded instanceof Map ? decoded.get("docRequests") : undefined;
  if (!Array.isArray(docRequests)) throw fail("no docRequests");

  return docRequests.map((docRequest) => {
    const itemsRequest = docRequest instanceof Map ? docRequest.get("itemsRequest") : undefined;
    if (!(itemsRequest instanceof EmbeddedCbor)) throw fail("itemsRequest is not tag 24");
    const items = decodeCbor(itemsRequest.bytes);
    const docType = items instanceof Map ? items.get("docType") : undefined;
    const rawNameSpaces = items instanceof Map ? items.get("nameSpaces") : undefined;
    if (typeof docType !== "string" || !(rawNameSpaces instanceof Map)) throw fail("no docType or nameSpaces");

    const nameSpaces = new Map<string, Map<string, boolean>>();
    for (const [nameSpace, elements] of rawNameSpaces) {
      if (typeof nameSpace !== "string" || !(elements instanceof Map)) throw fail("bad namespace");
      const byIdentifier = new Map<string, boolean>();
      for (const [identifier, intentToRetain] of elements) {
        if (typeof identifier !== "string" || typeof intentToRetain !== "boolean") throw fail("bad element");
        byIdentifier.set(identifier, intentToRetain);
      }
      nameSpaces.set(nameSpace, byIdentifier);
    }
    return { docType, nameSpaces };
  });
}
