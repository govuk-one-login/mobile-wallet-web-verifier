import { X509Certificate } from "node:crypto";
import { DeviceResponseVerificationError } from "../response/device-response-verification-error.js";

export interface ValidatedChain {
  /** The DS certificate. Its public key verifies the IssuerAuth signature (check c). */
  leaf: X509Certificate;
  /** The trust anchor (IACA) that issued it. */
  anchor: X509Certificate;
}

/**
 * Step 7 check b: is the document's DS certificate issued by a trust anchor we accept?
 * (18013-5 9.3.1 item 1, 9.3.3.)
 *
 * `chain` is the x5chain from IssuerAuth, leaf first. `trustAnchors` are DER certificates
 * from the TrustAnchorProvider. `now` is passed in so tests can control the date.
 *
 * What is checked:
 *  - the leaf's signature was made by a trust anchor's key, and the anchor's name,
 *    key identifiers and key usage allow it to issue (Node's checkIssued)
 *  - the anchor is marked as a CA
 *  - the leaf and the anchor are both inside their validity dates
 *  - the leaf and anchor have the same countryName, and the same stateOrProvinceName
 *    if both have one (18013-5 9.3.3, as summarised in docs/spec-review/1.3)
 *
 * What is deliberately not done:
 *  - Only a leaf issued directly by an anchor is accepted. Any other certificates in
 *    `chain` are ignored, never trusted. A DS certificate issued through an intermediate
 *    is therefore rejected as untrusted. The mdoc chain is IACA then DS, so this is
 *    expected to cover real documents, but intermediates are not supported.
 *  - No revocation check (18013-5 9.3.3 mentions revocation information, and the library
 *    has no source for it yet).
 *  - No check of certificate extensions beyond the CA flag and key usage above.
 *    Whether the DS certificate meets the profile in 18013-5 Annex B.1.4 is not checked.
 */
export function validateCertificateChain(
  chain: readonly Uint8Array[],
  trustAnchors: readonly Uint8Array[],
  now: Date,
): ValidatedChain {
  const first = chain[0];
  if (first === undefined) {
    throw new DeviceResponseVerificationError("certificate_malformed", "The certificate chain is empty");
  }
  const leaf = parseLeaf(first);

  if (trustAnchors.length === 0) {
    throw new DeviceResponseVerificationError("certificate_untrusted", "No trust anchors are configured");
  }
  const anchors = trustAnchors.map((der, index) => {
    try {
      return new X509Certificate(Buffer.from(der));
    } catch (cause) {
      // An integrator mistake, not a problem with the response.
      throw new Error(`Trust anchor ${index} is not a valid X.509 certificate`, { cause });
    }
  });

  const issuers = anchors.filter((anchor) => issued(leaf, anchor));
  if (issuers.length === 0) {
    throw new DeviceResponseVerificationError(
      "certificate_untrusted",
      "The DS certificate was not issued by any trusted anchor",
    );
  }

  // More than one anchor can match (for example the same CA key in two certificates).
  // Accept if any of them passes every check, otherwise report the last failure.
  let failure: DeviceResponseVerificationError | undefined;
  for (const anchor of issuers) {
    try {
      checkRules(leaf, anchor, now);
      return { leaf, anchor };
    } catch (error) {
      if (!(error instanceof DeviceResponseVerificationError)) throw error;
      failure = error;
    }
  }
  throw failure!;
}

function parseLeaf(der: Uint8Array): X509Certificate {
  try {
    return new X509Certificate(Buffer.from(der));
  } catch (cause) {
    throw new DeviceResponseVerificationError(
      "certificate_malformed",
      "The DS certificate cannot be parsed",
      { cause },
    );
  }
}

/** True if `anchor` is allowed to issue `leaf` and its key made the signature. */
function issued(leaf: X509Certificate, anchor: X509Certificate): boolean {
  try {
    return leaf.checkIssued(anchor) && leaf.verify(anchor.publicKey);
  } catch {
    return false; // for example an unsupported key or signature algorithm
  }
}

function checkRules(leaf: X509Certificate, anchor: X509Certificate, now: Date): void {
  if (!anchor.ca) {
    throw invalid("The trust anchor is not marked as a CA");
  }
  checkDates("DS certificate", leaf, now);
  checkDates("trust anchor", anchor, now);

  // 18013-5 9.3.3: same countryName, and same stateOrProvinceName if present in both.
  // Requiring a countryName in both is this library's reading and is stricter than
  // "must be the same" on its face: a certificate without one is rejected.
  const leafCountry = subjectAttributes(leaf, "C");
  const anchorCountry = subjectAttributes(anchor, "C");
  if (leafCountry.length !== 1 || anchorCountry.length !== 1 || leafCountry[0] !== anchorCountry[0]) {
    throw invalid("The DS certificate and the trust anchor do not have the same countryName");
  }
  const leafState = subjectAttributes(leaf, "ST");
  const anchorState = subjectAttributes(anchor, "ST");
  if (
    leafState.length > 0 &&
    anchorState.length > 0 &&
    (leafState.length !== anchorState.length || leafState.some((value, i) => value !== anchorState[i]))
  ) {
    throw invalid("The DS certificate and the trust anchor have different stateOrProvinceName values");
  }
}

function checkDates(name: string, certificate: X509Certificate, now: Date): void {
  const validFrom = new Date(certificate.validFrom);
  const validTo = new Date(certificate.validTo);
  if (Number.isNaN(validFrom.getTime()) || Number.isNaN(validTo.getTime())) {
    throw invalid(`The ${name} has unreadable validity dates`);
  }
  if (now < validFrom) throw invalid(`The ${name} is not valid yet`);
  if (now > validTo) throw invalid(`The ${name} has expired`);
}

/**
 * Values of a subject attribute such as "C" or "ST". Node prints the subject as one
 * "KEY=value" per line. More than one value is returned if the attribute repeats.
 */
export function subjectAttributes(certificate: X509Certificate, key: string): string[] {
  const prefix = `${key}=`;
  return certificate.subject
    .split("\n")
    .filter((line) => line.startsWith(prefix))
    .map((line) => line.slice(prefix.length));
}

function invalid(message: string): DeviceResponseVerificationError {
  return new DeviceResponseVerificationError("certificate_invalid", message);
}
