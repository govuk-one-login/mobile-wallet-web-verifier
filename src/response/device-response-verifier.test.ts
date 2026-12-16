import { beforeAll, describe, expect, it } from "vitest";
import { createCa, generateKeys, NOW } from "../test-support/certificates.js";
import { failureOf } from "../test-support/failure-of.js";
import {
  buildDeviceResponse,
  createIssuer,
  embed,
  enc,
  fullDate,
  MDL,
  MDL_NS,
  testTranscript,
  TestTag,
  type BuildOptions,
  type Loose,
  type TestIssuer,
} from "../test-support/mdoc.js";
import { DeviceResponseVerifier, type VerificationContext } from "./device-response-verifier.js";
import type { DeviceResponseVerificationErrorCode } from "./device-response-verification-error.js";

let issuer: TestIssuer;
let transcript: ReturnType<typeof testTranscript>;
let context: VerificationContext;

beforeAll(async () => {
  issuer = await createIssuer();
  transcript = testTranscript();
  context = { sessionTranscript: transcript, trustAnchors: [issuer.iaca.der], now: NOW };
});

const build = (options: Partial<BuildOptions> = {}) =>
  buildDeviceResponse({ issuer, sessionTranscript: transcript, ...options });
const verify = (bytes: Uint8Array, ctx: VerificationContext = context) => new DeviceResponseVerifier().verify(bytes, ctx);

/** Verify, expect rejection, and return the error code and message. */
function rejection(bytes: Uint8Array, ctx: VerificationContext = context) {
  const error = failureOf(() => verify(bytes, ctx));
  return { code: error.code as DeviceResponseVerificationErrorCode, message: error.message };
}
const items = (response: Loose) => response.documents[0].issuerSigned.nameSpaces[MDL_NS] as unknown[];
const item = (digestID: number, elementIdentifier: string, elementValue: unknown) =>
  embed({ digestID, random: new Uint8Array(16), elementIdentifier, elementValue });

describe("DeviceResponseVerifier: a genuine response", () => {
  it("verifies and returns the elements the issuer signed", async () => {
    const [document, ...rest] = verify(await build());
    expect(rest).toHaveLength(0);
    expect(document!.docType).toBe("org.iso.18013.5.1.mDL");
    expect(document!.elements).toEqual([
      { nameSpace: MDL_NS, identifier: "family_name", value: "Smith" },
      { nameSpace: MDL_NS, identifier: "given_name", value: "Jane" },
      { nameSpace: MDL_NS, identifier: "birth_date", value: "1990-01-31" },
    ]);
  });

  it("reports who issued it", async () => {
    const [document] = verify(await build());
    expect(document!.issuer).toEqual({
      documentSigner: "C=US, CN=Test DS",
      trustAnchor: "C=US, ST=MA, CN=Test IACA",
      country: "US",
      state: undefined, // this DS certificate has no stateOrProvinceName
      signed: new Date(NOW.getTime() - 3_600_000),
      validFrom: new Date(NOW.getTime() - 3_600_000),
      validUntil: new Date(NOW.getTime() + 30 * 86_400_000),
    });
  });

  it("converts element values: text-keyed maps become objects, byte strings stay bytes", async () => {
    const portrait = new Uint8Array([0xff, 0xd8, 0xff]);
    const [document] = verify(
      await build({
        nameSpaces: {
          [MDL_NS]: {
            portrait,
            driving_privileges: [{ vehicle_category_code: "B", issue_date: fullDate("2020-01-01") }],
          },
        },
      }),
    );
    expect(document!.elements.map((e) => e.value)).toEqual([
      portrait,
      [{ vehicle_category_code: "B", issue_date: "2020-01-01" }],
    ]);
  });

  it("accepts a document with no elements", async () => {
    const [document] = verify(await build({ nameSpaces: {} }));
    expect(document!.elements).toEqual([]);
  });

  it("verifies every document in the response", async () => {
    let first: Loose | undefined;
    await build({ editResponse: (r) => void (first = r.documents[0]) });
    const bytes = await build({ editResponse: (r) => void r.documents.push(first) });
    expect(verify(bytes)).toHaveLength(2);
  });

  it("rejects the whole response when one of several documents is bad", async () => {
    let first: Loose | undefined;
    await build({ editResponse: (r) => void (first = r.documents[0]) });
    const bytes = await build({
      editResponse: (r) => {
        const copy = structuredClone(first!);
        copy.issuerSigned.nameSpaces[MDL_NS][0] = item(0, "family_name", "Jones");
        r.documents.push(copy);
      },
    });
    expect(rejection(bytes).code).toBe("digest_mismatch");
  });
});

describe("DeviceResponseVerifier: who issued it", () => {
  it("rejects a response from an issuer that is not trusted", async () => {
    const other = await createCa({ name: "C=US, ST=MA, CN=Another IACA" });
    expect(rejection(await build(), { ...context, trustAnchors: [other.der] }).code).toBe("certificate_untrusted");
  });

  it("rejects a response whose DS certificate has expired", async () => {
    const later = new Date("2028-01-01T00:00:00Z");
    expect(rejection(await build(), { ...context, now: later }).code).toBe("certificate_invalid");
  });

  it("rejects an issuer signature made by a different key", async () => {
    const forger = await generateKeys();
    const bytes = await build({ issuerSigningKey: forger.privateKey });
    expect(rejection(bytes).code).toBe("issuer_signature_invalid");
  });

  it("rejects an MSO that was changed after it was signed", async () => {
    const bytes = await build({
      editResponse: (r) => {
        const payload = new Uint8Array(r.documents[0].issuerSigned.issuerAuth[2]);
        payload[payload.length - 10]! ^= 0x01;
        r.documents[0].issuerSigned.issuerAuth[2] = payload;
      },
    });
    expect(rejection(bytes).code).toBe("issuer_signature_invalid");
  });

  it("rejects an algorithm that is not supported", async () => {
    const bytes = await build({
      editResponse: (r) => void (r.documents[0].issuerSigned.issuerAuth[0] = enc(new Map([[1, -257]]))),
    });
    expect(rejection(bytes).code).toBe("issuer_signature_invalid");
  });

  it("checks the signature before reading the MSO, so a forged MSO is not even looked at", async () => {
    const forger = await generateKeys();
    const bytes = await build({ issuerSigningKey: forger.privateKey, editMso: (mso) => void (mso.version = "9.9") });
    // The MSO is invalid too, but the signature is reported, because it is checked first.
    expect(rejection(bytes).code).toBe("issuer_signature_invalid");
  });
});

describe("DeviceResponseVerifier: the MSO", () => {
  describe("date formats", () => {
    const setDate = (key: "signed" | "validFrom" | "validUntil", value: unknown) => (mso: Loose) =>
      void (mso.validityInfo[key] = value);

    it.each([
      ["a date with no time", "2026-12-08"],
      ["a time with no zone", "2026-12-08T12:00:00"],
      ["a time with no seconds", "2026-12-08T12:00Z"],
      ["a space instead of T", "2026-12-08 12:00:00Z"],
      ["words", "Dec 8 2026 12:00 UTC"],
      ["an empty string", ""],
      ["a date that does not exist", "2026-13-45T25:61:61Z"],
    ])("rejects %s", async (_name, text) => {
      for (const key of ["signed", "validFrom", "validUntil"] as const) {
        const bytes = await build({ editMso: setDate(key, new TestTag(0, text)) });
        const error = rejection(bytes);
        expect(error.code).toBe("mso_invalid");
        expect(error.message).toContain(key);
      }
    });

    it("rejects a date that is not text", async () => {
      expect(rejection(await build({ editMso: setDate("validFrom", 1_796_731_200) })).code).toBe("mso_invalid");
      expect(rejection(await build({ editMso: setDate("validUntil", null) })).code).toBe("mso_invalid");
    });

    it("accepts a time zone offset and fractional seconds, and reads them correctly", async () => {
      const bytes = await build({
        editMso: (mso) => {
          mso.validityInfo.validFrom = new TestTag(0, "2026-12-08T13:00:00+01:00"); // 12:00:00Z, which is NOW
          mso.validityInfo.signed = new TestTag(0, "2026-12-08T11:00:00.500Z");
        },
      });
      const [document] = verify(bytes);
      expect(document!.issuer.validFrom).toEqual(NOW);
      expect(document!.issuer.signed).toEqual(new Date("2026-12-08T11:00:00.500Z"));
    });
  });

  it("rejects a validly signed MSO that is for a different document type", async () => {
    const bytes = await build({ editMso: (mso) => void (mso.docType = "org.example.other") });
    const error = rejection(bytes);
    expect(error.code).toBe("mso_invalid");
    expect(error.message).toContain("org.example.other");
  });

  it("rejects an MSO that has expired", async () => {
    const bytes = await build({
      validity: {
        signed: new Date(NOW.getTime() - 10 * 86_400_000),
        validFrom: new Date(NOW.getTime() - 10 * 86_400_000),
        validUntil: new Date(NOW.getTime() - 1000),
      },
    });
    const error = rejection(bytes);
    expect(error.code).toBe("mso_invalid");
    expect(error.message).toContain("expired");
  });

  it("rejects an MSO that is not valid yet", async () => {
    const bytes = await build({
      validity: {
        signed: NOW,
        validFrom: new Date(NOW.getTime() + 1000),
        validUntil: new Date(NOW.getTime() + 86_400_000),
      },
    });
    expect(rejection(bytes).message).toContain("not valid yet");
  });

  it("accepts an MSO on the first and last second of its window", async () => {
    const validity = { signed: NOW, validFrom: NOW, validUntil: new Date(NOW.getTime() + 60_000) };
    const bytes = await build({ validity });
    expect(() => verify(bytes, { ...context, now: validity.validFrom })).not.toThrow();
    expect(() => verify(bytes, { ...context, now: validity.validUntil })).not.toThrow();
    expect(rejection(bytes, { ...context, now: new Date(validity.validUntil.getTime() + 1000) }).code).toBe("mso_invalid");
  });

  it.each([
    ["an unknown version", (mso: Loose) => void (mso.version = "2.0")],
    ["an unsupported digest algorithm", (mso: Loose) => void (mso.digestAlgorithm = "SHA-1")],
    ["a missing digest algorithm", (mso: Loose) => void delete mso.digestAlgorithm],
    ["missing valueDigests", (mso: Loose) => void delete mso.valueDigests],
    ["a missing device key", (mso: Loose) => void (mso.deviceKeyInfo = {})],
    ["missing validity info", (mso: Loose) => void delete mso.validityInfo],
    ["a missing docType", (mso: Loose) => void delete mso.docType],
  ])("rejects %s", async (_name, edit) => {
    expect(rejection(await build({ editMso: edit })).code).toBe("mso_invalid");
  });
});

describe("DeviceResponseVerifier: the elements", () => {
  it("rejects an element whose value was changed after issuance", async () => {
    const bytes = await build({ editResponse: (r) => void (items(r)[0] = item(0, "family_name", "Jones")) });
    const error = rejection(bytes);
    expect(error.code).toBe("digest_mismatch");
    expect(error.message).toContain("family_name");
  });

  it("rejects an element renamed to look like another", async () => {
    const bytes = await build({ editResponse: (r) => void (items(r)[0] = item(0, "given_name", "Smith")) });
    expect(rejection(bytes).code).toBe("digest_mismatch");
  });

  it("rejects an element the issuer never signed", async () => {
    const bytes = await build({ editResponse: (r) => void items(r).push(item(99, "document_number", "X1")) });
    expect(rejection(bytes).code).toBe("digest_mismatch");
  });

  it("rejects an element reusing a digest id that belongs to another element", async () => {
    // Caught as a repeated digest id, before any digest is compared.
    const bytes = await build({ editResponse: (r) => void items(r).push(item(0, "document_number", "X1")) });
    expect(rejection(bytes).code).toBe("malformed");
  });

  it("rejects a namespace the MSO has no digests for", async () => {
    const bytes = await build({
      editResponse: (r) => void (r.documents[0].issuerSigned.nameSpaces["org.example.extra"] = [item(0, "x", 1)]),
    });
    expect(rejection(bytes).code).toBe("digest_mismatch");
  });

  it("rejects the same element returned twice", async () => {
    const bytes = await build({ editResponse: (r) => void items(r).push(items(r)[0]) });
    expect(rejection(bytes).code).toBe("malformed");
  });

  it("rejects an MSO digest of the wrong length", async () => {
    const bytes = await build({
      editMso: (mso) => void mso.valueDigests[MDL_NS].set(0, new Uint8Array(31)),
    });
    expect(rejection(bytes).code).toBe("digest_mismatch");
  });

  it("rejects an item that is not tag 24 wrapped", async () => {
    const bytes = await build({ editResponse: (r) => void (items(r)[0] = { digestID: 0 }) });
    expect(rejection(bytes).code).toBe("malformed");
  });

  it("rejects an item missing its random or value", async () => {
    const noRandom = await build({
      editResponse: (r) => void (items(r)[0] = embed({ digestID: 0, elementIdentifier: "family_name", elementValue: "Smith" })),
    });
    expect(rejection(noRandom).code).toBe("malformed");
    const noValue = await build({
      editResponse: (r) =>
        void (items(r)[0] = embed({ digestID: 0, random: new Uint8Array(16), elementIdentifier: "family_name" })),
    });
    expect(rejection(noValue).code).toBe("malformed");
  });
});

describe("DeviceResponseVerifier: DeviceAuth", () => {
  it("rejects a response signed for a different transaction", async () => {
    const bytes = await build({ deviceTranscript: testTranscript() });
    const error = rejection(bytes);
    expect(error.code).toBe("device_auth_invalid");
  });

  it("rejects a genuine response when we expect a different transcript, for example another origin", async () => {
    const bytes = await build();
    expect(rejection(bytes, { ...context, sessionTranscript: testTranscript() }).code).toBe("device_auth_invalid");
  });

  it("rejects a device signature made by a key other than the one in the MSO", async () => {
    const thief = await generateKeys();
    const bytes = await build({ deviceSigningKey: thief.privateKey });
    expect(rejection(bytes).code).toBe("device_auth_invalid");
  });

  it("rejects deviceMac, which is not supported", async () => {
    const bytes = await build({
      editResponse: (r) => {
        const deviceAuth = r.documents[0].deviceSigned.deviceAuth;
        r.documents[0].deviceSigned.deviceAuth = { deviceMac: deviceAuth.deviceSignature };
      },
    });
    const error = rejection(bytes);
    expect(error.code).toBe("device_auth_invalid");
    expect(error.message).toContain("deviceMac");
  });

  it("rejects both deviceMac and deviceSignature together", async () => {
    const bytes = await build({
      editResponse: (r) => void (r.documents[0].deviceSigned.deviceAuth.deviceMac = [new Uint8Array(0), new Map(), null, new Uint8Array(32)]),
    });
    expect(rejection(bytes).code).toBe("device_auth_invalid");
  });

  it("rejects elements signed by the device, which are not supported", async () => {
    const bytes = await build({
      editResponse: (r) => void (r.documents[0].deviceSigned.nameSpaces = embed({ "org.example": { x: 1 } })),
    });
    expect(rejection(bytes).message).toContain("not supported");
  });

  it("rejects a document without deviceSigned nameSpaces or deviceAuth", async () => {
    const noNs = await build({ editResponse: (r) => void delete r.documents[0].deviceSigned.nameSpaces });
    expect(rejection(noNs).code).toBe("device_auth_invalid");
    const noAuth = await build({ editResponse: (r) => void delete r.documents[0].deviceSigned.deviceAuth });
    expect(rejection(noAuth).code).toBe("device_auth_invalid");
  });

  it("rejects a device signature that carries its own payload", async () => {
    const bytes = await build({
      editResponse: (r) => void (r.documents[0].deviceSigned.deviceAuth.deviceSignature[2] = new Uint8Array([1])),
    });
    const error = rejection(bytes);
    expect(error.code).toBe("device_auth_invalid");
    // Our own check says "detached payload". The COSE verifier would also refuse, with a different message.
    expect(error.message).toContain("detached payload");
  });

  it("rejects extra members next to deviceSignature, since DeviceAuth is one or the other", async () => {
    const bytes = await build({
      editResponse: (r) => void (r.documents[0].deviceSigned.deviceAuth.somethingElse = 1),
    });
    const error = rejection(bytes);
    expect(error.code).toBe("device_auth_invalid");
    expect(error.message).toContain("other than deviceSignature");
  });

  it("verifies a document that is not an mDL, so the docType is really what was signed", async () => {
    const bytes = await build({
      docType: "org.example.card",
      nameSpaces: { "org.example.card.1": { holder: "Jane" } },
    });
    const [document] = verify(bytes);
    expect(document!.docType).toBe("org.example.card");
    expect(document!.elements).toEqual([{ nameSpace: "org.example.card.1", identifier: "holder", value: "Jane" }]);
  });

  it("rejects a device signature made for a different docType", async () => {
    const bytes = await build({ docType: "org.example.card", nameSpaces: { "org.example.card.1": { holder: "Jane" } }, deviceDocType: MDL });
    expect(rejection(bytes).code).toBe("device_auth_invalid");
    const reversed = await build({ deviceDocType: "org.example.card" });
    expect(rejection(reversed).code).toBe("device_auth_invalid");
  });

  it("rejects an unusable device key in the MSO", async () => {
    const bytes = await build({ editMso: (mso) => void mso.deviceKeyInfo.deviceKey.set(-2, new Uint8Array(5)) });
    const error = rejection(bytes);
    expect(error.code).toBe("device_auth_invalid");
    expect(error.message).toContain("device key");
  });
});

describe("DeviceResponseVerifier: the response as a whole", () => {
  it("rejects a non-zero status", async () => {
    const bytes = await build({ editResponse: (r) => void (r.status = 10) });
    expect(rejection(bytes).code).toBe("status");
  });

  it("rejects bytes that are not a DeviceResponse", () => {
    expect(rejection(new Uint8Array([0xff, 0x00])).code).toBe("malformed");
  });
});
