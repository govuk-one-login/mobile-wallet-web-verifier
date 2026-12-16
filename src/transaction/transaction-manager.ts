import { generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { TransactionExpiredError, TransactionNotFoundError } from "./errors.js";
import type { TransactionStore } from "./transaction-store.js";
import type { CreateTransactionInput, Transaction } from "./types.js";

const NONCE_BYTES = 32; // 18013-7 C.2 requires at least 16
const DEFAULT_TTL_MS = 5 * 60 * 1000; // our choice: the spec gives no lifetime for Annex C

export interface TransactionManagerOptions {
  store: TransactionStore;
  /** How long a transaction stays valid. Default 5 minutes. */
  ttlMs?: number;
  /** Clock, for tests. Default Date.now. */
  now?: () => number;
  /** Random source, for tests. Default node:crypto randomBytes. */
  randomBytes?: (size: number) => Uint8Array;
}

/**
 * TransactionManager (Step 1).
 *
 * - create(): new nonce and HPKE recipient key pair (P-256, 18013-7 C.2 and C.4),
 *   saved in the store.
 * - consume(): load a transaction once when its response arrives. A second call
 *   for the same id fails, so a response cannot be replayed.
 */
export class TransactionManager {
  private readonly store: TransactionStore;
  private readonly ttlMs: number;
  private readonly now: () => number;
  private readonly randomBytes: (size: number) => Uint8Array;

  constructor(options: TransactionManagerOptions) {
    this.store = options.store;
    this.ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
    this.now = options.now ?? Date.now;
    this.randomBytes = options.randomBytes ?? ((size) => new Uint8Array(randomBytes(size)));
  }

  async create(input: CreateTransactionInput): Promise<Transaction> {
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const createdAt = this.now();

    const transaction: Transaction = {
      id: randomUUID(),
      nonce: this.randomBytes(NONCE_BYTES),
      recipientPrivateKey: privateKey.export({ format: "jwk" }),
      recipientPublicKey: publicKey.export({ format: "jwk" }),
      origin: input.origin,
      createdAt,
      expiresAt: createdAt + this.ttlMs,
    };

    await this.store.save(transaction);
    return transaction;
  }

  async consume(id: string): Promise<Transaction> {
    const transaction = await this.store.consume(id);
    if (!transaction) {
      throw new TransactionNotFoundError(id);
    }
    if (this.now() >= transaction.expiresAt) {
      throw new TransactionExpiredError(id);
    }
    return transaction;
  }
}
