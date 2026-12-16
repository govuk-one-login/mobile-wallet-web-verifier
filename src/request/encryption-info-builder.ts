import type { JsonWebKey } from "node:crypto";
import { toBase64Url } from "../encoding/base64url.js";
import { encodeCbor } from "../encoding/cbor.js";
import { p256JwkToCoseKey } from "../encoding/cose-key.js";

const MIN_NONCE_BYTES = 16; // 18013-7 C.2

/**
 * EncryptionInfoBuilder (Step 2).
 *
 * Builds EncryptionInfo = ["dcapi", { "nonce": bstr, "recipientPublicKey": COSE_Key }]
 * (18013-7 C.2), CBOR-encodes it and returns it as a base64url string without padding.
 *
 * Store the returned string and reuse it unchanged: the SessionTranscript hashes
 * the string, not the decoded bytes (step 6).
 */
export class EncryptionInfoBuilder {
  build(nonce: Uint8Array, recipientPublicKey: JsonWebKey): string {
    if (nonce.length < MIN_NONCE_BYTES) {
      throw new Error(`Nonce must be at least ${MIN_NONCE_BYTES} bytes`);
    }
    const encryptionInfo = [
      "dcapi",
      {
        nonce,
        recipientPublicKey: p256JwkToCoseKey(recipientPublicKey),
      },
    ];
    return toBase64Url(encodeCbor(encryptionInfo));
  }
}
