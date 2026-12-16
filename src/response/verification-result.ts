
/** Who issued a document, as shown by the certificates that were checked. */
export interface IssuerInfo {
  /** Subject of the Document Signer certificate. */
  documentSigner: string;
  /** Subject of the trust anchor (IACA) that issued it. */
  trustAnchor: string;
  /** countryName of the Document Signer certificate. */
  country: string | undefined;
  /** stateOrProvinceName of the Document Signer certificate, if it has one. */
  state: string | undefined;
  /** From the MSO: when the issuer signed it and the window it is valid for. */
  signed: Date;
  validFrom: Date;
  validUntil: Date;
}

/** One data element that passed every check. */
export interface VerifiedElement {
  nameSpace: string;
  identifier: string;
  /**
   * The value. Text-keyed maps are plain objects, byte strings are Uint8Array, and dates are
   * the text they were sent as (for example "1990-01-31").
   */
  value: unknown;
  /**
   * Whether this verifier said it intended to retain the element. 18013-5 8.3.2.1.2.1 says
   * nothing may be kept unless this is true, so store nothing else from the response.
   */
  intentToRetain: boolean;
}

export interface VerifiedDocument {
  docType: string;
  elements: VerifiedElement[];
  issuer: IssuerInfo;
}

/** Something that was asked for and not returned. The user may simply have declined it. */
export type MissingItem =
  | { kind: "document"; docType: string }
  | { kind: "element"; docType: string; nameSpace: string; identifier: string };

/** What a fully verified response contains. */
export interface VerificationResult {
  documents: VerifiedDocument[];
  missing: MissingItem[];
}
