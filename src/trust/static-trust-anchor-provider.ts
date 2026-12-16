import { X509Certificate } from "node:crypto";
import type { TrustAnchorProvider } from "./trust-anchor-provider.js";

/**
 * A TrustAnchorProvider with a fixed list of certificates, given as PEM text or DER bytes.
 *
 *   new StaticTrustAnchorProvider([readFileSync("multipaz-test-iaca.pem", "utf8")])
 *
 * The certificates are parsed when the provider is created, so a bad one fails at start-up
 * and not on the first response. At least one is required: an empty list would trust
 * nothing, which is almost certainly a configuration mistake.
 */
export class StaticTrustAnchorProvider implements TrustAnchorProvider {
  private readonly anchors: readonly Uint8Array[];

  constructor(certificates: readonly (string | Uint8Array)[]) {
    if (certificates.length === 0) {
      throw new Error("At least one trust anchor certificate is required");
    }
    this.anchors = certificates.map((certificate, index) => {
      try {
        const parsed = new X509Certificate(
          typeof certificate === "string" ? certificate : Buffer.from(certificate),
        );
        return new Uint8Array(parsed.raw);
      } catch (cause) {
        throw new Error(`Trust anchor ${index} is not a valid X.509 certificate`, { cause });
      }
    });
  }

  async getTrustAnchors(): Promise<readonly Uint8Array[]> {
    return this.anchors;
  }
}
