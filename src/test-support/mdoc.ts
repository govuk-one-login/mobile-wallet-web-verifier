/**
 * Test-only builder for a genuine, signed DeviceResponse (ISO 18013-5), so verification can be
 * tested end to end, and so each kind of tampering can be tested on its own.
 *
 * It follows the spec's structures independently of the verifier's reading code: it has its own
 * CBOR encoder (with tag 0 and tag 1004 support), builds the Sig_structure itself, and signs
 * with WebCrypto. Not part of the library build.
 */
import { createHash, randomBytes, type webcrypto } from "node:crypto";
import { encode, Token, Type } from "cborg";
import { EmbeddedCbor } from "../encoding/cbor.js";
import { createCa, createDs, generateKeys, NOW, type TestCa, type TestDs } from "./certificates.js";

type CryptoKey = webcrypto.CryptoKey;
type CryptoKeyPair = webcrypto.CryptoKeyPair;
// The builder deliberately works on loose structures, so tests can change any part.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Loose = Record<string, any>;

export const MDL = "org.iso.18013.5.1.mDL";
export const MDL_NS = "org.iso.18013.5.1";

/** A CBOR tag around a text string: tag 0 (date-time) or tag 1004 (full-date). */
export class TestTag {
  constructor(
    readonly tag: number,
    readonly text: string,
  ) {}
}

const typeEncoders = {
  Object(value: object): Token[] | null {
    if (value instanceof EmbeddedCbor) return [new Token(Type.tag, 24), new Token(Type.bytes, value.bytes)];
    if (value instanceof TestTag) return [new Token(Type.tag, value.tag), new Token(Type.string, value.text)];
    return null;
  },
};
export const enc = (value: unknown): Uint8Array => encode(value, { typeEncoders });
/** `#6.24(bstr .cbor value)` */
export const embed = (value: unknown): EmbeddedCbor => new EmbeddedCbor(enc(value));
export const fullDate = (text: string): TestTag => new TestTag(1004, text);
export const dateTime = (date: Date): TestTag => new TestTag(0, date.toISOString().replace(/\.\d{3}Z$/, "Z"));

export interface TestIssuer {
  iaca: TestCa;
  ds: TestDs;
}

/** An IACA (`C=US, ST=MA`) and a Document Signer certificate (`C=US`) issued by it. */
export async function createIssuer(): Promise<TestIssuer> {
  const iaca = await createCa();
  return { iaca, ds: await createDs(iaca) };
}

/** A SessionTranscript value of the Annex C shape, with a random hash. */
export function testTranscript(): [null, null, [string, Uint8Array]] {
  return [null, null, ["dcapi", new Uint8Array(randomBytes(32))]];
}

export interface BuildOptions {
  issuer: TestIssuer;
  /** The transcript the device signs, unless `deviceTranscript` says otherwise. */
  sessionTranscript: unknown;
  docType?: string;
  /** namespace -> element identifier -> value. Defaults to three mDL elements. */
  nameSpaces?: Record<string, Record<string, unknown>>;
  deviceKeys?: CryptoKeyPair;
  /** MSO dates. Default: signed and valid from an hour before NOW, until 30 days after. */
  validity?: { signed: Date; validFrom: Date; validUntil: Date };
  /** Sign IssuerAuth with this key instead of the DS key, to forge it. */
  issuerSigningKey?: CryptoKey;
  /** Have the device sign this transcript instead, as if the response were for another transaction. */
  deviceTranscript?: unknown;
  /** Have the device sign DeviceAuthentication for this docType instead of the document's. */
  deviceDocType?: string;
  /** Sign DeviceAuth with this key instead of the device key in the MSO. */
  deviceSigningKey?: CryptoKey;
  /** Change the MSO before it is signed, so it is validly signed but wrong. */
  editMso?: (mso: Loose) => void;
  /** Change the finished response before it is encoded. Digests and signatures are NOT redone. */
  editResponse?: (response: Loose) => void;
}

async function signEs256(protectedBytes: Uint8Array, payload: Uint8Array, key: CryptoKey): Promise<Uint8Array> {
  // Sig_structure = ["Signature1", protected, external_aad, payload]   (RFC 9052 section 4.4)
  const toBeSigned = enc(["Signature1", protectedBytes, new Uint8Array(0), payload]);
  return new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, toBeSigned));
}

async function coseKey(publicKey: CryptoKey): Promise<Map<number, number | Uint8Array>> {
  const jwk = await crypto.subtle.exportKey("jwk", publicKey);
  const bytes = (value: string | undefined) => new Uint8Array(Buffer.from(value ?? "", "base64url"));
  return new Map<number, number | Uint8Array>([[1, 2], [-1, 1], [-2, bytes(jwk.x)], [-3, bytes(jwk.y)]]);
}

/** Build and encode a DeviceResponse with one document. */
export async function buildDeviceResponse(options: BuildOptions): Promise<Uint8Array> {
  const docType = options.docType ?? MDL;
  const nameSpaces = options.nameSpaces ?? {
    [MDL_NS]: { family_name: "Smith", given_name: "Jane", birth_date: fullDate("1990-01-31") },
  };
  const deviceKeys = options.deviceKeys ?? (await generateKeys());
  const validity = options.validity ?? {
    signed: new Date(NOW.getTime() - 3_600_000),
    validFrom: new Date(NOW.getTime() - 3_600_000),
    validUntil: new Date(NOW.getTime() + 30 * 86_400_000),
  };

  // IssuerSignedItems, and the digest of each one for the MSO (18013-5 9.1.2.5).
  const issuerNameSpaces: Record<string, EmbeddedCbor[]> = {};
  const valueDigests: Record<string, Map<number, Uint8Array>> = {};
  let digestId = 0;
  for (const [nameSpace, elements] of Object.entries(nameSpaces)) {
    const items: EmbeddedCbor[] = [];
    const digests = new Map<number, Uint8Array>();
    for (const [identifier, value] of Object.entries(elements)) {
      const item = embed({
        digestID: digestId,
        random: new Uint8Array(randomBytes(16)),
        elementIdentifier: identifier,
        elementValue: value,
      });
      items.push(item);
      digests.set(digestId, new Uint8Array(createHash("sha256").update(enc(item)).digest()));
      digestId += 1;
    }
    issuerNameSpaces[nameSpace] = items;
    valueDigests[nameSpace] = digests;
  }

  const mso: Loose = {
    version: "1.0",
    digestAlgorithm: "SHA-256",
    valueDigests,
    deviceKeyInfo: { deviceKey: await coseKey(deviceKeys.publicKey) },
    docType,
    validityInfo: {
      signed: dateTime(validity.signed),
      validFrom: dateTime(validity.validFrom),
      validUntil: dateTime(validity.validUntil),
    },
  };
  options.editMso?.(mso);

  const issuerProtected = enc(new Map([[1, -7]])); // alg: ES256
  const msoPayload = enc(embed(mso)); // MobileSecurityObjectBytes
  const issuerAuth = [
    issuerProtected,
    new Map([[33, options.issuer.ds.der]]), // x5chain
    msoPayload,
    await signEs256(issuerProtected, msoPayload, options.issuerSigningKey ?? options.issuer.ds.keys.privateKey),
  ];

  // DeviceAuthenticationBytes = #6.24(bstr .cbor ["DeviceAuthentication", transcript, docType, DeviceNameSpacesBytes])
  const deviceNameSpaces = embed({});
  const deviceAuthentication = enc([
    "DeviceAuthentication",
    options.deviceTranscript ?? options.sessionTranscript,
    options.deviceDocType ?? docType,
    deviceNameSpaces,
  ]);
  const deviceAuthenticationBytes = enc(new EmbeddedCbor(deviceAuthentication));
  const deviceProtected = enc(new Map([[1, -7]]));
  const deviceSignature = [
    deviceProtected,
    new Map(),
    null, // detached payload
    await signEs256(deviceProtected, deviceAuthenticationBytes, options.deviceSigningKey ?? deviceKeys.privateKey),
  ];

  const response: Loose = {
    version: "1.0",
    documents: [
      {
        docType,
        issuerSigned: { nameSpaces: issuerNameSpaces, issuerAuth },
        deviceSigned: { nameSpaces: deviceNameSpaces, deviceAuth: { deviceSignature } },
      },
    ],
    status: 0,
  };
  options.editResponse?.(response);
  return enc(response);
}
