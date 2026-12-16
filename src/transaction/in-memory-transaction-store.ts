import type { TransactionStore } from "./transaction-store.js";
import type { Transaction } from "./types.js";

/**
 * Simple in-memory store for development and tests.
 * Not suitable for production: it is lost on restart and not shared between instances.
 */
export class InMemoryTransactionStore implements TransactionStore {
  private readonly transactions = new Map<string, Transaction>();

  async save(transaction: Transaction): Promise<void> {
    this.transactions.set(transaction.id, transaction);
  }

  async consume(id: string): Promise<Transaction | undefined> {
    const transaction = this.transactions.get(id);
    this.transactions.delete(id);
    return transaction;
  }
}
