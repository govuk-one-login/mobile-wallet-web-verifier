import { describe, expect, it } from "vitest";
import { TransactionExpiredError, TransactionNotFoundError } from "./errors.js";
import { InMemoryTransactionStore } from "./in-memory-transaction-store.js";
import { TransactionManager } from "./transaction-manager.js";

const origin = "https://verifier.example.com";

function setup(startTime = 1_000_000) {
  let time = startTime;
  const manager = new TransactionManager({
    store: new InMemoryTransactionStore(),
    ttlMs: 60_000,
    now: () => time,
  });
  return { manager, advance: (ms: number) => (time += ms) };
}

describe("TransactionManager.create", () => {
  it("creates a nonce of at least 16 bytes", async () => {
    const { manager } = setup();
    const tx = await manager.create({ origin });
    expect(tx.nonce.length).toBeGreaterThanOrEqual(16);
  });

  it("creates a different nonce, id and key each time", async () => {
    const { manager } = setup();
    const a = await manager.create({ origin });
    const b = await manager.create({ origin });
    expect(a.nonce).not.toEqual(b.nonce);
    expect(a.id).not.toEqual(b.id);
    expect(a.recipientPublicKey.x).not.toEqual(b.recipientPublicKey.x);
  });

  it("creates a P-256 key pair", async () => {
    const { manager } = setup();
    const tx = await manager.create({ origin });
    expect(tx.recipientPublicKey).toMatchObject({ kty: "EC", crv: "P-256" });
    expect(tx.recipientPrivateKey).toMatchObject({ kty: "EC", crv: "P-256" });
    expect(tx.recipientPublicKey.d).toBeUndefined();
    expect(tx.recipientPrivateKey.d).toBeDefined();
  });

  it("records the origin and expiry", async () => {
    const { manager } = setup(1_000_000);
    const tx = await manager.create({ origin });
    expect(tx.origin).toBe(origin);
    expect(tx.createdAt).toBe(1_000_000);
    expect(tx.expiresAt).toBe(1_060_000);
  });
});

describe("TransactionManager.consume", () => {
  it("returns the saved transaction", async () => {
    const { manager } = setup();
    const created = await manager.create({ origin });
    const consumed = await manager.consume(created.id);
    expect(consumed).toEqual(created);
  });

  it("only works once", async () => {
    const { manager } = setup();
    const created = await manager.create({ origin });
    await manager.consume(created.id);
    await expect(manager.consume(created.id)).rejects.toBeInstanceOf(TransactionNotFoundError);
  });

  it("rejects an unknown id", async () => {
    const { manager } = setup();
    await expect(manager.consume("nope")).rejects.toBeInstanceOf(TransactionNotFoundError);
  });

  it("rejects an expired transaction", async () => {
    const { manager, advance } = setup();
    const created = await manager.create({ origin });
    advance(60_000);
    await expect(manager.consume(created.id)).rejects.toBeInstanceOf(TransactionExpiredError);
  });
});
