import { Aes128Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import { beforeAll, describe, expect, it } from "vitest";
import { decodeCbor, encodeCbor } from "./encoding/cbor.js";
import { ResponseDecryptionError } from "./response/response-decryptor.js";
import { DeviceResponseVerificationError } from "./response/device-response-verification-error.js";
import { SessionTranscriptBuilder } from "./response/session-transcript-builder.js";
import { createCa, NOW } from "./test-support/certificates.js";
import { buildDeviceResponse, createIssuer, MDL_NS, type BuildOptions, type TestIssuer } from "./test-support/mdoc.js";
import { TransactionExpiredError, TransactionNotFoundError } from "./transaction/errors.js";
import { InMemoryTransactionStore } from "./transaction/in-memory-transaction-store.js";
import { StaticTrustAnchorProvider } from "./trust/static-trust-anchor-provider.js";
import type { TrustAnchorProvider } from "./trust/trust-anchor-provider.js";
import { Verifier, type CreatedTransaction, type DecryptedResponse, type VerifierOptions } from "./verifier.js";

const ORIGIN = "http://localhost:3000";

const request = {
  docRequests: [
    {
      docType: "org.iso.18013.5.1.mDL",
      nameSpaces: { [MDL_NS]: { family_name: false, birth_date: true } },
    },
  ],
};

let issuer: TestIssuer;
beforeAll(async () => {
  issuer = await createIssuer();
});

function newVerifier(overrides: Partial<VerifierOptions> = {}) {
  return new Verifier({
    store: new InMemoryTransactionStore(),
    origin: ORIGIN,
    trustAnchors: new StaticTrustAnchorProvider([issuer.iaca.der]),
    now: () => NOW.getTime(),
    ...overrides,
  });
}

/**
 * Plays the wallet using only what a real wallet receives: the EncryptionInfo string (the nonce
 * and COSE_Key are inside it) and the origin from the browser. It returns a fully signed mdoc,
 * encrypted to the key in the request.
 */
async function walletRespond(
  created: CreatedTransaction,
  options: { origin?: string; build?: Partial<BuildOptions> } = {},
): Promise<string> {
  const [label, params] = decodeCbor(Buffer.from(created.encryptionInfo, "base64url")) as [string, Map<string, unknown>];
  expect(label).toBe("dcapi");
  const coseKey = params.get("recipientPublicKey") as Map<number, Uint8Array>;
  const rawPublicKey = Buffer.concat([Buffer.from([0x04]), coseKey.get(-2)!, coseKey.get(-3)!]); // uncompressed P-256 point

  // The wallet derives the transcript from the string it received and the browser's origin.
  const transcript = new SessionTranscriptBuilder().build(created.encryptionInfo, options.origin ?? ORIGIN);

  const deviceResponse = await buildDeviceResponse({
    issuer,
    sessionTranscript: transcript.value,
    nameSpaces: { [MDL_NS]: { family_name: "Smith", birth_date: "1990-01-31" } },
    ...options.build,
  });

  const suite = new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes128Gcm() });
  const recipientPublicKey = await suite.kem.importKey("raw", rawPublicKey, true);
  const sealed = await suite.seal({ recipientPublicKey, info: transcript.bytes }, deviceResponse, new Uint8Array(0));
  return Buffer.from(
    encodeCbor(["dcapi", { enc: new Uint8Array(sealed.enc), cipherText: new Uint8Array(sealed.ct) }]),
  ).toString("base64url");
}

describe("Verifier.createTransaction", () => {
  it("returns the id and both base64url strings", async () => {
    const result = await newVerifier().createTransaction(request);
    expect(result.transactionId).toBeTruthy();
    expect(result.deviceRequest).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(result.encryptionInfo).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  it("stores the exact strings it returned, with the origin", async () => {
    const store = new InMemoryTransactionStore();
    const result = await newVerifier({ store }).createTransaction(request);

    const stored = await store.consume(result.transactionId);
    expect(stored?.encryptionInfo).toBe(result.encryptionInfo);
    expect(stored?.deviceRequest).toBe(result.deviceRequest);
    expect(stored?.origin).toBe(ORIGIN);
  });

  it("stores nothing when the request is invalid", async () => {
    const store = new InMemoryTransactionStore();
    let saves = 0;
    const original = store.save.bind(store);
    store.save = async (tx) => {
      saves += 1;
      return original(tx);
    };
    await expect(newVerifier({ store }).createTransaction({ docRequests: [] })).rejects.toThrow();
    expect(saves).toBe(0);
  });
});

describe("Verifier.completeTransaction", () => {
  it("returns the verified elements, marked with the retention flag that was requested", async () => {
    const verifier = newVerifier();
    const created = await verifier.createTransaction(request);

    const result = await verifier.completeTransaction(created.transactionId, await walletRespond(created));

    expect(result.missing).toEqual([]);
    expect(result.documents).toHaveLength(1);
    const document = result.documents[0]!;
    expect(document.docType).toBe("org.iso.18013.5.1.mDL");
    expect([...document.elements].sort((a, b) => a.identifier.localeCompare(b.identifier))).toEqual([
      { nameSpace: MDL_NS, identifier: "birth_date", value: "1990-01-31", intentToRetain: true },
      { nameSpace: MDL_NS, identifier: "family_name", value: "Smith", intentToRetain: false },
    ]);
    expect(document.issuer.trustAnchor).toBe("C=US, ST=MA, CN=Test IACA");
    expect(document.issuer.country).toBe("US");
  });

  it("reports an element the user declined, without failing", async () => {
    const verifier = newVerifier();
    const created = await verifier.createTransaction(request);
    const response = await walletRespond(created, { build: { nameSpaces: { [MDL_NS]: { family_name: "Smith" } } } });

    const result = await verifier.completeTransaction(created.transactionId, response);
    expect(result.missing).toEqual([{ kind: "element", docType: "org.iso.18013.5.1.mDL", nameSpace: MDL_NS, identifier: "birth_date" }]);
  });

  it("rejects a response from an issuer that is not trusted", async () => {
    const other = await createCa({ name: "C=US, ST=MA, CN=Someone Else" });
    const verifier = newVerifier({ trustAnchors: new StaticTrustAnchorProvider([other.der]) });
    const created = await verifier.createTransaction(request);

    const error = await verifier.completeTransaction(created.transactionId, await walletRespond(created)).catch((e) => e);
    expect(error).toBeInstanceOf(DeviceResponseVerificationError);
    expect(error.code).toBe("certificate_untrusted");
  });

  it("rejects a genuine response that the device signed for a different transaction", async () => {
    const verifier = newVerifier();
    const created = await verifier.createTransaction(request);
    const other = await verifier.createTransaction(request);
    const otherTranscript = new SessionTranscriptBuilder().build(other.encryptionInfo, ORIGIN);

    // Decryptable (it is addressed to our key), issued by a trusted issuer, but signed for another session.
    const response = await walletRespond(created, { build: { deviceTranscript: otherTranscript.value } });
    const error = await verifier.completeTransaction(created.transactionId, response).catch((e) => e);
    expect(error).toBeInstanceOf(DeviceResponseVerificationError);
    expect(error.code).toBe("device_auth_invalid");
  });

  it("rejects an element that was not requested, even though it is genuine", async () => {
    const verifier = newVerifier();
    const created = await verifier.createTransaction(request);
    const response = await walletRespond(created, {
      build: { nameSpaces: { [MDL_NS]: { family_name: "Smith", document_number: "X1" } } },
    });

    const error = await verifier.completeTransaction(created.transactionId, response).catch((e) => e);
    expect(error).toBeInstanceOf(DeviceResponseVerificationError);
    expect(error.code).toBe("policy_violation");
  });

  it("fails to decrypt when the wallet saw a different origin", async () => {
    const verifier = newVerifier();
    const created = await verifier.createTransaction(request);
    const response = await walletRespond(created, { origin: "http://localhost:3001" });

    await expect(verifier.completeTransaction(created.transactionId, response)).rejects.toBeInstanceOf(ResponseDecryptionError);
  });

  it("does not let a response be used under another transaction's id", async () => {
    const verifier = newVerifier();
    const created = await verifier.createTransaction(request);
    const other = await verifier.createTransaction(request);

    const response = await walletRespond(created);
    await expect(verifier.completeTransaction(other.transactionId, response)).rejects.toBeInstanceOf(ResponseDecryptionError);
  });

  it("can only be used once, even after a failure", async () => {
    const verifier = newVerifier();
    const created = await verifier.createTransaction(request);
    const response = await walletRespond(created);

    await expect(verifier.completeTransaction(created.transactionId, "garbage")).rejects.toBeInstanceOf(ResponseDecryptionError);
    await expect(verifier.completeTransaction(created.transactionId, response)).rejects.toBeInstanceOf(TransactionNotFoundError);
  });

  it("rejects an unknown transaction id", async () => {
    await expect(newVerifier().completeTransaction("nope", "x")).rejects.toBeInstanceOf(TransactionNotFoundError);
  });

  it("rejects a transaction that has expired", async () => {
    let time = NOW.getTime();
    const verifier = newVerifier({ now: () => time });
    const created = await verifier.createTransaction(request);
    const response = await walletRespond(created);

    time += 5 * 60 * 1000; // the default lifetime
    await expect(verifier.completeTransaction(created.transactionId, response)).rejects.toBeInstanceOf(TransactionExpiredError);
  });

  it("asks the trust anchor provider each time, so changes to the trusted list take effect", async () => {
    let calls = 0;
    const provider: TrustAnchorProvider = {
      async getTrustAnchors() {
        calls += 1;
        return [issuer.iaca.der];
      },
    };
    const verifier = newVerifier({ trustAnchors: provider });
    for (let i = 0; i < 2; i++) {
      const created = await verifier.createTransaction(request);
      await verifier.completeTransaction(created.transactionId, await walletRespond(created));
    }
    expect(calls).toBe(2);
  });

  describe("onDecrypted", () => {
    it("receives the decrypted response and transcript before verification, even when verification fails", async () => {
      const seen: DecryptedResponse[] = [];
      const other = await createCa({ name: "C=US, ST=MA, CN=Someone Else" });
      const verifier = newVerifier({
        trustAnchors: new StaticTrustAnchorProvider([other.der]), // so verification will fail
        onDecrypted: (response) => void seen.push(response),
      });
      const created = await verifier.createTransaction(request);

      await expect(verifier.completeTransaction(created.transactionId, await walletRespond(created))).rejects.toBeInstanceOf(
        DeviceResponseVerificationError,
      );
      expect(seen).toHaveLength(1);
      expect(seen[0]!.transactionId).toBe(created.transactionId);
      expect(seen[0]!.deviceResponse.length).toBeGreaterThan(100);
      expect(seen[0]!.sessionTranscript).toEqual(
        new SessionTranscriptBuilder().build(created.encryptionInfo, ORIGIN).bytes,
      );
    });

    it("is not called when decryption fails", async () => {
      let calls = 0;
      const verifier = newVerifier({ onDecrypted: () => void (calls += 1) });
      const created = await verifier.createTransaction(request);
      await expect(verifier.completeTransaction(created.transactionId, "garbage")).rejects.toBeInstanceOf(ResponseDecryptionError);
      expect(calls).toBe(0);
    });

    it("lets an error from the hook through, instead of hiding it", async () => {
      const verifier = newVerifier({
        onDecrypted: () => {
          throw new Error("hook failed");
        },
      });
      const created = await verifier.createTransaction(request);
      await expect(verifier.completeTransaction(created.transactionId, await walletRespond(created))).rejects.toThrow("hook failed");
    });
  });
});
