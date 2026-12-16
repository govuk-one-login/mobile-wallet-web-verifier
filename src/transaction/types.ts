import type { JsonWebKey } from "node:crypto";

/**
 * A single verification transaction, from request creation to response.
 * Created by TransactionManager (step 1) and saved in a TransactionStore.
 *
 * SENSITIVE: contains the HPKE recipient private key. Stores must protect it.
 */
export interface Transaction {
  /** UUID v4. Page sends it back with response */
  id: string;
  /** Random value, at least 16 bytes - currently set to 32, Goes into EncryptionInfo (step 2) (18013-7 C.2). */
  nonce: Uint8Array;
  /** skR: needed to decrypt the response (step 5). P-256. */
  recipientPrivateKey: JsonWebKey;
  /** Goes into EncryptionInfo (step 2). P-256. */
  recipientPublicKey: JsonWebKey;
  /** The serialized origin this transaction was issued for, the session transcript hashes it later (step 6). */
  origin: string;
  /** Epoch milliseconds. */
  createdAt: number;
  /** Epoch milliseconds. (our own spec) */
  expiresAt: number;
  /** Step 2's exact base64url string. Set later by the request builders. */
  encryptionInfo?: string;
  /** Step 3's base64url string. Kept for the step 8 checks. */
  deviceRequest?: string;
}

export interface CreateTransactionInput {
  /** The serialized origin of the verifier page, e.g. "https://verifier.example.com". */
  origin: string;
}
