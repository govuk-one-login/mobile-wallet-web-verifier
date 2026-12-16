import { createHash } from "node:crypto";
import { encodeCbor } from "../encoding/cbor.js";

export interface SessionTranscript {
  /** The structure: [null, null, ["dcapi", dcapiInfoHash]]. */
  value: [null, null, ["dcapi", Uint8Array]];
  /** CBOR encoding of `value`. This is the HPKE `info` (18013-7 C.4 Table C.3). */
  bytes: Uint8Array;
}

/**
 * SessionTranscriptBuilder (Step 6).
 *
 *   dcapiInfo         = [Base64EncryptionInfo, SerializedOrigin]   both tstr
 *   dcapiInfoHash     = SHA-256( CBOR(dcapiInfo) )
 *   SessionTranscript = [null, null, ["dcapi", dcapiInfoHash]]     (18013-7 C.5)
 *
 * `encryptionInfo` must be the exact string sent in the request (step 2): the hash
 * is over the string, not the decoded bytes. `origin` must be the origin the wallet
 * received from the browser, in the same form (no trailing slash).
 */
export class SessionTranscriptBuilder {
  build(encryptionInfo: string, origin: string): SessionTranscript {
    const dcapiInfo = [encryptionInfo, origin];
    const dcapiInfoHash = new Uint8Array(createHash("sha256").update(encodeCbor(dcapiInfo)).digest());

    const value: SessionTranscript["value"] = [null, null, ["dcapi", dcapiInfoHash]];
    return { value, bytes: encodeCbor(value) };
  }
}
