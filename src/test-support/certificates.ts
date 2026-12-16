/**
 * Test-only helpers that generate real X.509 certificates, so the certificate chain
 * checks can be tested against genuine signatures. Not part of the library build.
 */
import "reflect-metadata";
import { randomBytes, type webcrypto } from "node:crypto";
import * as x509 from "@peculiar/x509";

type CryptoKey = webcrypto.CryptoKey;
type CryptoKeyPair = webcrypto.CryptoKeyPair;

const keyAlgorithm = { name: "ECDSA", namedCurve: "P-256" } as const;
const signingAlgorithm = { name: "ECDSA", hash: "SHA-256" } as const;

/** Certificate sign and CRL sign: what an IACA normally has. */
export const CA_KEY_USAGE = x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign;
export const DIGITAL_SIGNATURE = x509.KeyUsageFlags.digitalSignature;

export const NOW = new Date("2026-12-08T12:00:00Z");
const CA_FROM = new Date("2026-01-01T00:00:00Z");
const CA_TO = new Date("2031-01-01T00:00:00Z");
const DS_FROM = new Date("2026-06-01T00:00:00Z");
const DS_TO = new Date("2027-06-01T00:00:00Z");

export async function generateKeys(): Promise<CryptoKeyPair> {
  return (await crypto.subtle.generateKey(keyAlgorithm, true, ["sign", "verify"])) as CryptoKeyPair;
}

function serial(): string {
  return `01${randomBytes(8).toString("hex")}`; // leading 01 keeps it a positive integer
}

export interface TestCa {
  der: Uint8Array;
  /** The subject, in the string form used as the issuer of certificates it signs. */
  name: string;
  keys: CryptoKeyPair;
}

export interface CaOptions {
  /** Default "C=US, ST=MA, CN=Test IACA". */
  name?: string;
  keys?: CryptoKeyPair;
  notBefore?: Date;
  notAfter?: Date;
  /** Key usage flags. null leaves the extension out. Default: certificate sign and CRL sign. */
  keyUsage?: number | null;
  /** false leaves the basicConstraints extension out, so the certificate is not a CA. Default true. */
  isCa?: boolean;
  /** Issue this certificate from another CA, making it an intermediate. Default: self-signed. */
  signer?: TestCa;
}

export async function createCa(options: CaOptions = {}): Promise<TestCa> {
  const keys = options.keys ?? (await generateKeys());
  const name = options.name ?? "C=US, ST=MA, CN=Test IACA";
  const notBefore = options.notBefore ?? CA_FROM;
  const notAfter = options.notAfter ?? CA_TO;

  const extensions: x509.Extension[] = [];
  if (options.isCa ?? true) {
    extensions.push(new x509.BasicConstraintsExtension(true, options.signer ? undefined : 0, true));
  }
  const usage = options.keyUsage === undefined ? CA_KEY_USAGE : options.keyUsage;
  if (usage !== null) {
    extensions.push(new x509.KeyUsagesExtension(usage, true));
  }

  const certificate = options.signer
    ? await x509.X509CertificateGenerator.create({
        serialNumber: serial(),
        subject: name,
        issuer: options.signer.name,
        notBefore,
        notAfter,
        signingAlgorithm,
        publicKey: keys.publicKey,
        signingKey: options.signer.keys.privateKey,
        extensions,
      })
    : await x509.X509CertificateGenerator.createSelfSigned({
        serialNumber: serial(),
        name,
        notBefore,
        notAfter,
        signingAlgorithm,
        keys,
        extensions,
      });

  return { der: new Uint8Array(certificate.rawData), name, keys };
}

export interface TestDs {
  der: Uint8Array;
  keys: CryptoKeyPair;
}

export interface DsOptions {
  /** Default "C=US, CN=Test DS". */
  subject?: string;
  keys?: CryptoKeyPair;
  notBefore?: Date;
  notAfter?: Date;
  /** Sign with this key instead of the issuer's. Use it to forge a certificate. */
  signingKey?: CryptoKey;
}

/** A Document Signer certificate "issued" by `issuer` (the issuer name is copied from it). */
export async function createDs(issuer: TestCa, options: DsOptions = {}): Promise<TestDs> {
  const keys = options.keys ?? (await generateKeys());
  const certificate = await x509.X509CertificateGenerator.create({
    serialNumber: serial(),
    subject: options.subject ?? "C=US, CN=Test DS",
    issuer: issuer.name,
    notBefore: options.notBefore ?? DS_FROM,
    notAfter: options.notAfter ?? DS_TO,
    signingAlgorithm,
    publicKey: keys.publicKey,
    signingKey: options.signingKey ?? issuer.keys.privateKey,
    extensions: [new x509.KeyUsagesExtension(DIGITAL_SIGNATURE, true)],
  });
  return { der: new Uint8Array(certificate.rawData), keys };
}
