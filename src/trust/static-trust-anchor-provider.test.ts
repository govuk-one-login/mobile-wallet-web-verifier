import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { createCa } from "../test-support/certificates.js";
import { validateCertificateChain } from "./certificate-chain-validator.js";
import { StaticTrustAnchorProvider } from "./static-trust-anchor-provider.js";

const pemOf = (der: Uint8Array) => new X509Certificate(Buffer.from(der)).toString();

describe("StaticTrustAnchorProvider", () => {
  it("accepts PEM text and returns the DER bytes", async () => {
    const ca = await createCa();
    const provider = new StaticTrustAnchorProvider([pemOf(ca.der)]);
    expect(await provider.getTrustAnchors()).toEqual([ca.der]);
  });

  it("accepts DER bytes", async () => {
    const ca = await createCa();
    const provider = new StaticTrustAnchorProvider([ca.der]);
    expect(await provider.getTrustAnchors()).toEqual([ca.der]);
  });

  it("accepts a mix of PEM and DER, in order", async () => {
    const a = await createCa({ name: "C=US, CN=A" });
    const b = await createCa({ name: "C=US, CN=B" });
    const provider = new StaticTrustAnchorProvider([pemOf(a.der), b.der]);
    expect(await provider.getTrustAnchors()).toEqual([a.der, b.der]);
  });

  it("rejects an empty list, because that would trust nothing", () => {
    expect(() => new StaticTrustAnchorProvider([])).toThrow(/At least one/);
  });

  it("rejects a bad certificate when it is created, naming its position", async () => {
    const ca = await createCa();
    expect(() => new StaticTrustAnchorProvider([pemOf(ca.der), "not a certificate"])).toThrow(/Trust anchor 1/);
    expect(() => new StaticTrustAnchorProvider([new Uint8Array([1, 2, 3])])).toThrow(/Trust anchor 0/);
  });

  it("rejects a private key given by mistake", () => {
    const keyPem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----";
    expect(() => new StaticTrustAnchorProvider([keyPem])).toThrow(/not a valid X\.509 certificate/);
  });

  it("works with the real Multipaz IACA file and the validator", async () => {
    const pem = readFileSync(
      fileURLToPath(new URL("../../examples/trust-anchors/multipaz-test-iaca.pem", import.meta.url)),
      "utf8",
    );
    const ds = new Uint8Array(
      new X509Certificate(
        readFileSync(fileURLToPath(new URL("../test-fixtures/multipaz-test-ds.pem", import.meta.url))),
      ).raw,
    );

    const anchors = await new StaticTrustAnchorProvider([pem]).getTrustAnchors();
    expect(() => validateCertificateChain([ds], anchors, new Date("2026-12-08T17:05:13Z"))).not.toThrow();
  });

  it("returns the same anchors on every call", async () => {
    const ca = await createCa();
    const provider = new StaticTrustAnchorProvider([ca.der]);
    expect(await provider.getTrustAnchors()).toBe(await provider.getTrustAnchors());
  });
});
