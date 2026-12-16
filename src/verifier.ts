import { DeviceRequestBuilder } from "./request/device-request-builder.js";
import { EncryptionInfoBuilder } from "./request/encryption-info-builder.js";
import type { DeviceRequestInput } from "./request/types.js";
import { DeviceResponseVerifier } from "./response/device-response-verifier.js";
import { PolicyChecker } from "./response/policy-checker.js";
import { ResponseDecryptor } from "./response/response-decryptor.js";
import { SessionTranscriptBuilder } from "./response/session-transcript-builder.js";
import type { VerificationResult } from "./response/verification-result.js";
import { TransactionManager } from "./transaction/transaction-manager.js";
import type { TransactionStore } from "./transaction/transaction-store.js";
import type { TrustAnchorProvider } from "./trust/trust-anchor-provider.js";

/** What `onDecrypted` receives. It is SENSITIVE: personal data and not yet verified. */
export interface DecryptedResponse {
  transactionId: string;
  /** The decrypted CBOR DeviceResponse. */
  deviceResponse: Uint8Array;
  /** The CBOR SessionTranscript that was used, so the response can be re-verified later. */
  sessionTranscript: Uint8Array;
}

export interface VerifierOptions {
  store: TransactionStore;
  /**
   * Serialized origin of the verifier page, e.g. "https://verifier.example.com": scheme, host
   * and port, no path and no trailing slash. It must match what the browser tells the wallet.
   */
  origin: string;
  /**
   * The issuers this deployment trusts. Required, because trusting an issuer means accepting
   * every credential it signed and only the integrator can decide that.
   */
  trustAnchors: TrustAnchorProvider;
  /** Clock in epoch milliseconds, for tests. Default Date.now. */
  now?: () => number;
  /**
   * For diagnostics and tests only. Called with the decrypted response BEFORE it is verified,
   * including when verification then fails. It receives personal data, so do not use it to log
   * or store responses in production.
   */
  onDecrypted?: (response: DecryptedResponse) => void | Promise<void>;
}

/** What the verifier page needs to call the DC API with protocol "org-iso-mdoc". */
export interface CreatedTransaction {
  transactionId: string;
  /** base64url CBOR DeviceRequest (step 3). */
  deviceRequest: string;
  /** base64url CBOR EncryptionInfo (step 2). */
  encryptionInfo: string;
}

/**
 * Verifier: the single entry point integrators use.
 *
 *   createTransaction()   -> runs steps 1-3 (docs/spec-review/1.3-dc-api-annex-c.md)
 *                            returns { transactionId, deviceRequest, encryptionInfo }
 *                            which the verifier page passes to navigator.credentials.get()
 *                            with protocol "org-iso-mdoc" (step 4 happens in the browser).
 *
 *   completeTransaction() -> runs steps 6, 5, 7 and 8 on the response the page posts back.
 *                            It either returns a VerificationResult of data that passed every
 *                            check, or throws. Nothing unverified is ever returned.
 *
 * Contains no HTTP code. The integrating service calls it from its own routes.
 *
 * completeTransaction() throws:
 *   TransactionNotFoundError / TransactionExpiredError   unknown, used or expired id
 *   ResponseDecryptionError                              not addressed to us, or the origin differs
 *   DeviceResponseVerificationError                      the response failed a check (see its `code`)
 * Whatever the outcome, the transaction is used up: a retry needs a new transaction.
 */
export class Verifier {
  private readonly store: TransactionStore;
  private readonly origin: string;
  private readonly trustAnchors: TrustAnchorProvider;
  private readonly now: () => number;
  private readonly onDecrypted: VerifierOptions["onDecrypted"];
  private readonly transactions: TransactionManager;
  private readonly encryptionInfoBuilder = new EncryptionInfoBuilder();
  private readonly deviceRequestBuilder = new DeviceRequestBuilder();
  private readonly transcriptBuilder = new SessionTranscriptBuilder();
  private readonly responseDecryptor = new ResponseDecryptor();
  private readonly deviceResponseVerifier = new DeviceResponseVerifier();
  private readonly policyChecker = new PolicyChecker();

  constructor(options: VerifierOptions) {
    this.store = options.store;
    this.origin = options.origin;
    this.trustAnchors = options.trustAnchors;
    this.now = options.now ?? Date.now;
    this.onDecrypted = options.onDecrypted;
    this.transactions = new TransactionManager({ store: options.store, now: this.now });
  }

  async createTransaction(request: DeviceRequestInput): Promise<CreatedTransaction> {
    // Build the request first so an invalid request does not leave a stored transaction.
    const deviceRequest = this.deviceRequestBuilder.build(request);

    const transaction = await this.transactions.create({ origin: this.origin });
    const encryptionInfo = this.encryptionInfoBuilder.build(
      transaction.nonce,
      transaction.recipientPublicKey,
    );

    // Keep the exact strings: the transcript hashes the EncryptionInfo string (step 6)
    // and the DeviceRequest is needed for the step 8 checks.
    await this.store.save({ ...transaction, encryptionInfo, deviceRequest });

    return { transactionId: transaction.id, deviceRequest, encryptionInfo };
  }

  /**
   * `response` is the base64url string from the wallet's response object (18013-7 C.3), that is
   * `credential.data.response` on the page. Every value used to check it comes from the stored
   * transaction, never from the page.
   */
  async completeTransaction(transactionId: string, response: string): Promise<VerificationResult> {
    const transaction = await this.transactions.consume(transactionId);
    if (transaction.encryptionInfo === undefined || transaction.deviceRequest === undefined) {
      throw new Error(`Transaction ${transactionId} is missing its stored request`);
    }

    // Step 6: the transcript, from our stored EncryptionInfo string and origin.
    const transcript = this.transcriptBuilder.build(transaction.encryptionInfo, transaction.origin);

    // Step 5: decrypt. This only shows the response was addressed to us, not that it is genuine.
    const deviceResponse = await this.responseDecryptor.decrypt(
      response,
      transaction.recipientPrivateKey,
      transcript.bytes,
    );
    await this.onDecrypted?.({ transactionId, deviceResponse, sessionTranscript: transcript.bytes });

    // Step 7: is it genuine?
    const documents = this.deviceResponseVerifier.verify(deviceResponse, {
      sessionTranscript: transcript.value,
      trustAnchors: await this.trustAnchors.getTrustAnchors(),
      now: new Date(this.now()),
    });

    // Step 8: is it acceptable for what we asked?
    return this.policyChecker.check(documents, transaction.deviceRequest);
  }
}
