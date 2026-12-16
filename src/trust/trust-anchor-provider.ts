/**
 * TrustAnchorProvider: interface the integrating service implements.
 *
 * Returns the IACA certificates this verifier trusts, used by step 7 check b to decide
 * whether a document's DS certificate was issued by someone we accept.
 *
 * Which anchors to trust is a deployment decision, not the library's: 18013-5 9.3.3
 * does not mandate a method, and 18013-7 6.4.4.2 names VICAL as one option.
 * Trusting an anchor means accepting every credential that issuer signed.
 *
 * Implementations might read a file, a database, or a downloaded trust list. For a fixed
 * set of certificates, use StaticTrustAnchorProvider.
 */
export interface TrustAnchorProvider {
  /** DER-encoded X.509 certificates. Called once per response that is verified. */
  getTrustAnchors(): Promise<readonly Uint8Array[]>;
}
