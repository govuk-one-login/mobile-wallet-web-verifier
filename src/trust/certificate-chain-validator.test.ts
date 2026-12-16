import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { createCa, createDs, DIGITAL_SIGNATURE, NOW } from "../test-support/certificates.js";
import { failureOf } from "../test-support/failure-of.js";
import { validateCertificateChain } from "./certificate-chain-validator.js";

const at = (iso: string) => new Date(iso);
const fingerprint = (der: Uint8Array) => new X509Certificate(Buffer.from(der)).fingerprint256;

describe("validateCertificateChain: accepting", () => {
  it("accepts a DS certificate issued by a trusted anchor and returns both certificates", async () => {
    const ca = await createCa();
    const ds = await createDs(ca);

    const result = validateCertificateChain([ds.der], [ca.der], NOW);

    expect(result.leaf.fingerprint256).toBe(fingerprint(ds.der));
    expect(result.anchor.fingerprint256).toBe(fingerprint(ca.der));
  });

  it("picks the right anchor when several are trusted", async () => {
    const other = await createCa({ name: "C=US, ST=MA, CN=Other IACA" });
    const ca = await createCa();
    const another = await createCa({ name: "C=GB, CN=Third IACA" });
    const ds = await createDs(ca);

    const result = validateCertificateChain([ds.der], [other.der, ca.der, another.der], NOW);
    expect(result.anchor.fingerprint256).toBe(fingerprint(ca.der));
  });

  it("ignores extra certificates in the chain, and never trusts them", async () => {
    const ca = await createCa();
    const stranger = await createCa({ name: "C=US, CN=Stranger" });
    const ds = await createDs(ca);

    // The anchor itself, and an unrelated certificate, after the leaf: neither changes the result.
    expect(() => validateCertificateChain([ds.der, ca.der, stranger.der], [ca.der], NOW)).not.toThrow();
  });

  it("accepts when the DS certificate has no stateOrProvinceName but the anchor does", async () => {
    // This is the real Multipaz shape: the IACA has ST=MA, the DS certificate has none.
    const ca = await createCa({ name: "C=US, ST=MA, CN=Test IACA" });
    const ds = await createDs(ca, { subject: "C=US, CN=Test DS" });
    expect(() => validateCertificateChain([ds.der], [ca.der], NOW)).not.toThrow();
  });

  it("accepts when only the DS certificate has a stateOrProvinceName", async () => {
    const ca = await createCa({ name: "C=US, CN=Test IACA" });
    const ds = await createDs(ca, { subject: "C=US, ST=MA, CN=Test DS" });
    expect(() => validateCertificateChain([ds.der], [ca.der], NOW)).not.toThrow();
  });

  it("accepts when both have the same stateOrProvinceName", async () => {
    const ca = await createCa({ name: "C=US, ST=MA, CN=Test IACA" });
    const ds = await createDs(ca, { subject: "C=US, ST=MA, CN=Test DS" });
    expect(() => validateCertificateChain([ds.der], [ca.der], NOW)).not.toThrow();
  });

  it("accepts if any one of several matching anchors passes, for example an old and a renewed certificate with the same key", async () => {
    const keys = (await createCa()).keys;
    const expired = await createCa({ keys, notBefore: at("2020-01-01T00:00:00Z"), notAfter: at("2025-01-01T00:00:00Z") });
    const renewed = await createCa({ keys });
    const ds = await createDs(renewed);

    const result = validateCertificateChain([ds.der], [expired.der, renewed.der], NOW);
    expect(result.anchor.fingerprint256).toBe(fingerprint(renewed.der));
  });
});

describe("validateCertificateChain: untrusted certificates", () => {
  it("rejects a forged anchor that has the same name as the real one but a different key", async () => {
    const real = await createCa();
    const attacker = await createCa(); // same default name, new key pair
    const forged = await createDs(attacker);

    const error = failureOf(() => validateCertificateChain([forged.der], [real.der], NOW));
    expect(error.code).toBe("certificate_untrusted");
  });

  it("rejects a DS certificate that claims the real issuer name but was signed with another key", async () => {
    const real = await createCa();
    const attacker = await createCa();
    const forged = await createDs(real, { signingKey: attacker.keys.privateKey });

    expect(failureOf(() => validateCertificateChain([forged.der], [real.der], NOW)).code).toBe(
      "certificate_untrusted",
    );
  });

  it("rejects a DS certificate issued by a CA that is not trusted", async () => {
    const trusted = await createCa({ name: "C=US, CN=Trusted IACA" });
    const untrusted = await createCa({ name: "C=US, CN=Untrusted IACA" });
    const ds = await createDs(untrusted);

    expect(failureOf(() => validateCertificateChain([ds.der], [trusted.der], NOW)).code).toBe(
      "certificate_untrusted",
    );
  });

  it("rejects a certificate whose signature bytes were altered", async () => {
    const ca = await createCa();
    const ds = await createDs(ca);
    const tampered = new Uint8Array(ds.der);
    tampered[tampered.length - 1]! ^= 0x01; // the last byte is inside the signature

    expect(failureOf(() => validateCertificateChain([tampered], [ca.der], NOW)).code).toBe(
      "certificate_untrusted",
    );
  });

  it("rejects a certificate whose contents were altered after signing", async () => {
    const ca = await createCa();
    const ds = await createDs(ca, { subject: "C=US, CN=Test DS" });
    const tampered = new Uint8Array(ds.der);
    const text = Buffer.from("Test DS");
    const at = Buffer.from(tampered).indexOf(text);
    expect(at).toBeGreaterThan(0);
    tampered[at] = "X".charCodeAt(0); // "Xest DS"

    expect(failureOf(() => validateCertificateChain([tampered], [ca.der], NOW)).code).toBe(
      "certificate_untrusted",
    );
  });

  it("rejects an anchor whose key usage does not allow signing certificates", async () => {
    const ca = await createCa({ keyUsage: DIGITAL_SIGNATURE });
    const ds = await createDs(ca);

    expect(failureOf(() => validateCertificateChain([ds.der], [ca.der], NOW)).code).toBe(
      "certificate_untrusted",
    );
  });

  it("rejects a DS certificate issued through an intermediate, even when the root is trusted", async () => {
    const root = await createCa({ name: "C=US, CN=Root IACA" });
    const intermediate = await createCa({ name: "C=US, CN=Intermediate", signer: root });
    const ds = await createDs(intermediate);

    // Intermediates are not supported: only direct issuance is accepted.
    const error = failureOf(() => validateCertificateChain([ds.der, intermediate.der], [root.der], NOW));
    expect(error.code).toBe("certificate_untrusted");
  });

  it("rejects when no trust anchors are configured", async () => {
    const ca = await createCa();
    const ds = await createDs(ca);
    expect(failureOf(() => validateCertificateChain([ds.der], [], NOW)).code).toBe("certificate_untrusted");
  });
});

describe("validateCertificateChain: rules for trusted certificates", () => {
  it("rejects an anchor that is not marked as a CA", async () => {
    // Key usage allows signing, but basicConstraints is missing, so Node's issuer check passes.
    const ca = await createCa({ isCa: false });
    const ds = await createDs(ca);

    const error = failureOf(() => validateCertificateChain([ds.der], [ca.der], NOW));
    expect(error.code).toBe("certificate_invalid");
    expect(error.message).toContain("not marked as a CA");
  });

  it("rejects an expired DS certificate", async () => {
    const ca = await createCa();
    const ds = await createDs(ca, { notBefore: at("2025-01-01T00:00:00Z"), notAfter: at("2026-06-01T00:00:00Z") });

    const error = failureOf(() => validateCertificateChain([ds.der], [ca.der], NOW));
    expect(error.code).toBe("certificate_invalid");
    expect(error.message).toContain("DS certificate has expired");
  });

  it("rejects a DS certificate that is not valid yet", async () => {
    const ca = await createCa();
    const ds = await createDs(ca, { notBefore: at("2027-01-01T00:00:00Z"), notAfter: at("2028-01-01T00:00:00Z") });

    const error = failureOf(() => validateCertificateChain([ds.der], [ca.der], NOW));
    expect(error.code).toBe("certificate_invalid");
    expect(error.message).toContain("DS certificate is not valid yet");
  });

  it("rejects an expired anchor", async () => {
    const ca = await createCa({ notBefore: at("2020-01-01T00:00:00Z"), notAfter: at("2026-06-30T00:00:00Z") });
    const ds = await createDs(ca, { notBefore: at("2026-01-01T00:00:00Z"), notAfter: at("2027-01-01T00:00:00Z") });

    const error = failureOf(() => validateCertificateChain([ds.der], [ca.der], NOW));
    expect(error.code).toBe("certificate_invalid");
    expect(error.message).toContain("trust anchor has expired");
  });

  it("rejects an anchor that is not valid yet", async () => {
    const ca = await createCa({ notBefore: at("2027-01-01T00:00:00Z"), notAfter: at("2032-01-01T00:00:00Z") });
    const ds = await createDs(ca, { notBefore: at("2026-01-01T00:00:00Z"), notAfter: at("2028-01-01T00:00:00Z") });

    const error = failureOf(() => validateCertificateChain([ds.der], [ca.der], NOW));
    expect(error.code).toBe("certificate_invalid");
    expect(error.message).toContain("trust anchor is not valid yet");
  });

  it("treats the first and last second of the validity window as valid, and the next second as not", async () => {
    const ca = await createCa();
    const ds = await createDs(ca, { notBefore: at("2026-06-01T00:00:00Z"), notAfter: at("2027-06-01T00:00:00Z") });

    expect(() => validateCertificateChain([ds.der], [ca.der], at("2026-06-01T00:00:00Z"))).not.toThrow();
    expect(() => validateCertificateChain([ds.der], [ca.der], at("2027-06-01T00:00:00Z"))).not.toThrow();
    expect(failureOf(() => validateCertificateChain([ds.der], [ca.der], at("2027-06-01T00:00:01Z"))).code).toBe(
      "certificate_invalid",
    );
    expect(failureOf(() => validateCertificateChain([ds.der], [ca.der], at("2026-05-31T23:59:59Z"))).code).toBe(
      "certificate_invalid",
    );
  });

  it("rejects different countryName values", async () => {
    const ca = await createCa({ name: "C=US, ST=MA, CN=Test IACA" });
    const ds = await createDs(ca, { subject: "C=GB, CN=Test DS" });

    const error = failureOf(() => validateCertificateChain([ds.der], [ca.der], NOW));
    expect(error.code).toBe("certificate_invalid");
    expect(error.message).toContain("countryName");
  });

  it("rejects a DS certificate with no countryName", async () => {
    const ca = await createCa();
    const ds = await createDs(ca, { subject: "CN=Test DS" });
    expect(failureOf(() => validateCertificateChain([ds.der], [ca.der], NOW)).code).toBe("certificate_invalid");
  });

  it("rejects an anchor with no countryName", async () => {
    const ca = await createCa({ name: "CN=Test IACA" });
    const ds = await createDs(ca, { subject: "C=US, CN=Test DS" });
    expect(failureOf(() => validateCertificateChain([ds.der], [ca.der], NOW)).code).toBe("certificate_invalid");
  });

  it("rejects a certificate that repeats the countryName", async () => {
    const ca = await createCa();
    const ds = await createDs(ca, { subject: "C=US, C=GB, CN=Test DS" });
    expect(failureOf(() => validateCertificateChain([ds.der], [ca.der], NOW)).code).toBe("certificate_invalid");
  });

  it("rejects different stateOrProvinceName values when both are present", async () => {
    const ca = await createCa({ name: "C=US, ST=MA, CN=Test IACA" });
    const ds = await createDs(ca, { subject: "C=US, ST=NY, CN=Test DS" });

    const error = failureOf(() => validateCertificateChain([ds.der], [ca.der], NOW));
    expect(error.code).toBe("certificate_invalid");
    expect(error.message).toContain("stateOrProvinceName");
  });

  it("reports the last failure when several anchors match but none passes", async () => {
    const keys = (await createCa()).keys;
    const a = await createCa({ keys, notBefore: at("2020-01-01T00:00:00Z"), notAfter: at("2025-01-01T00:00:00Z") });
    const b = await createCa({ keys, notBefore: at("2021-01-01T00:00:00Z"), notAfter: at("2026-01-01T00:00:00Z") });
    const ds = await createDs(a, { notBefore: at("2026-01-01T00:00:00Z"), notAfter: at("2027-01-01T00:00:00Z") });

    expect(failureOf(() => validateCertificateChain([ds.der], [a.der, b.der], NOW)).code).toBe("certificate_invalid");
  });
});

describe("validateCertificateChain: malformed input", () => {
  it("rejects an empty chain", async () => {
    const ca = await createCa();
    expect(failureOf(() => validateCertificateChain([], [ca.der], NOW)).code).toBe("certificate_malformed");
  });

  it("rejects a leaf that is not a certificate", async () => {
    const ca = await createCa();
    const garbage = new Uint8Array([1, 2, 3, 4, 5]);
    expect(failureOf(() => validateCertificateChain([garbage], [ca.der], NOW)).code).toBe("certificate_malformed");
  });

  it("throws a plain Error, not a verification error, for an unreadable trust anchor", async () => {
    const ca = await createCa();
    const ds = await createDs(ca);
    let thrown: unknown;
    try {
      validateCertificateChain([ds.der], [new Uint8Array([1, 2, 3])], NOW);
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(Error);
    expect((thrown as Error).message).toContain("Trust anchor 0");
    expect((thrown as Error).name).toBe("Error");
  });
});

describe("validateCertificateChain: the real Multipaz test certificates", () => {
  const read = (relative: string) => readFileSync(fileURLToPath(new URL(relative, import.meta.url)), "utf8");
  const der = (pem: string) => new Uint8Array(new X509Certificate(pem).raw);

  const iaca = der(read("../../examples/trust-anchors/multipaz-test-iaca.pem"));
  const ds = der(read("../test-fixtures/multipaz-test-ds.pem"));
  const IACA_FINGERPRINT =
    "07:5C:66:AF:8B:60:EA:DD:47:84:96:92:E4:9E:98:C3:40:B7:6B:E6:49:38:E0:3F:3A:A9:38:37:C3:05:CF:C0";

  it("accepts the real DS certificate under the real IACA on the day of the capture", () => {
    const result = validateCertificateChain([ds], [iaca], at("2026-12-08T17:05:13Z"));
    expect(result.anchor.fingerprint256).toBe(IACA_FINGERPRINT);
    expect(result.leaf.subject).toContain("OWF Multipaz TEST DS");
    expect(result.anchor.subject).toContain("Multipaz TEST IACA");
  });

  it("rejects it after the DS certificate has expired", () => {
    const error = failureOf(() => validateCertificateChain([ds], [iaca], at("2028-01-01T00:00:00Z")));
    expect(error.code).toBe("certificate_invalid");
    expect(error.message).toContain("expired");
  });

  it("rejects it before the DS certificate was valid", () => {
    const error = failureOf(() => validateCertificateChain([ds], [iaca], at("2026-01-01T00:00:00Z")));
    expect(error.code).toBe("certificate_invalid");
    expect(error.message).toContain("not valid yet");
  });

  it("rejects it when only a look-alike IACA with the same name is trusted", async () => {
    const real = new X509Certificate(Buffer.from(iaca));
    // A forged CA using the real IACA's exact subject.
    const lookAlike = await createCa({ name: "C=US, ST=MA, CN=Multipaz TEST IACA" });
    expect(real.subject).toBe(new X509Certificate(Buffer.from(lookAlike.der)).subject);

    const error = failureOf(() => validateCertificateChain([ds], [lookAlike.der], at("2026-12-08T17:05:13Z")));
    expect(error.code).toBe("certificate_untrusted");
  });

  it("rejects it when the real IACA is not among the trusted anchors", async () => {
    const unrelated = await createCa({ name: "C=US, CN=Some Other IACA" });
    expect(failureOf(() => validateCertificateChain([ds], [unrelated.der], at("2026-12-08T17:05:13Z"))).code).toBe(
      "certificate_untrusted",
    );
  });
});
