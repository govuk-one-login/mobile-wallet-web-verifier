import type { Transaction } from "./types.js";

/**
 * TransactionStore: interface the integrating service implements.
 *
 * The spec does not say how the backend finds a transaction when a response
 * arrives, so storage is the integrator's choice (memory, Redis, database).
 *
 * Transactions contain a private key. Implementations must protect them at rest.
 */
export interface TransactionStore {
  /** Insert or overwrite (upsert) by transaction id. */
  save(transaction: Transaction): Promise<void>;

  /**
   * Atomically return the transaction and remove it, so it can only be used once.
   * Returns undefined if it does not exist or was already consumed.
   * Must be atomic: two concurrent calls must not both succeed.
   */
  consume(id: string): Promise<Transaction | undefined>;
}
