// Public API of the library. Only what integrators should use is exported here.
export { Verifier } from "./verifier.js";
export type { VerifierOptions, CreatedTransaction, DecryptedResponse } from "./verifier.js";

// What integrators implement or choose
export type { TransactionStore } from "./transaction/transaction-store.js";
export { InMemoryTransactionStore } from "./transaction/in-memory-transaction-store.js";
export type { TrustAnchorProvider } from "./trust/trust-anchor-provider.js";
export { StaticTrustAnchorProvider } from "./trust/static-trust-anchor-provider.js";

// What a request looks like
export type { DeviceRequestInput, DocRequestInput } from "./request/types.js";

// What a verified response looks like
export type {
  IssuerInfo,
  MissingItem,
  VerificationResult,
  VerifiedDocument,
  VerifiedElement,
} from "./response/verification-result.js";

// Errors completeTransaction() can throw
export { TransactionNotFoundError, TransactionExpiredError } from "./transaction/errors.js";
export { ResponseDecryptionError } from "./response/response-decryptor.js";
export { DeviceResponseVerificationError } from "./response/device-response-verification-error.js";
export type { DeviceResponseVerificationErrorCode } from "./response/device-response-verification-error.js";
