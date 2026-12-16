import { toBase64Url } from "../encoding/base64url.js";
import { embedCbor, encodeCbor } from "../encoding/cbor.js";
import type { DeviceRequestInput, DocRequestInput } from "./types.js";

const DEVICE_REQUEST_VERSION = "1.0"; // 18013-5 8.3.2.1.2.1

/**
 * DeviceRequestBuilder (Step 3).
 *
 * Builds DeviceRequest { "version", "docRequests" } (18013-5 8.3.2.1.2.1),
 * CBOR-encodes it and returns it as a base64url string without padding (18013-7 C.2).
 *
 * Each DocRequest holds "itemsRequest" = #6.24(bstr .cbor ItemsRequest).
 *
 * Not in the first version: readerAuth (optional, see
 * docs/analysis/device-request/1.0-device-request-data-model.md).
 */
export class DeviceRequestBuilder {
  build(input: DeviceRequestInput): string {
    if (input.docRequests.length === 0) {
      throw new Error("A DeviceRequest needs at least one document request");
    }

    const deviceRequest = {
      version: DEVICE_REQUEST_VERSION,
      docRequests: input.docRequests.map((docRequest) => ({
        itemsRequest: embedCbor(this.itemsRequest(docRequest)),
      })),
    };

    return toBase64Url(encodeCbor(deviceRequest));
  }

  private itemsRequest(docRequest: DocRequestInput) {
    const namespaces = Object.entries(docRequest.nameSpaces);
    if (namespaces.length === 0) {
      throw new Error(`No namespaces requested for ${docRequest.docType}`);
    }
    for (const [namespace, elements] of namespaces) {
      if (Object.keys(elements).length === 0) {
        throw new Error(`No data elements requested in namespace ${namespace}`);
      }
    }

    return {
      docType: docRequest.docType,
      nameSpaces: docRequest.nameSpaces,
    };
  }
}
