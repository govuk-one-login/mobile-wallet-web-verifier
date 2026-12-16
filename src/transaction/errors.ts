/** No transaction with this id, or it was already used. */
export class TransactionNotFoundError extends Error {
  constructor(id: string) {
    super(`Transaction not found or already used: ${id}`);
    this.name = "TransactionNotFoundError";
  }
}

/** The transaction exists but its lifetime has passed. */
export class TransactionExpiredError extends Error {
  constructor(id: string) {
    super(`Transaction expired: ${id}`);
    this.name = "TransactionExpiredError";
  }
}
