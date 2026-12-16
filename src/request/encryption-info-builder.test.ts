import { generateKeyPairSync } from "node:crypto";
import { decode } from "cborg";
import { describe, expect, it } from "vitest";
import { EncryptionInfoBuilder } from "./encryption-info-builder.js";

function p256PublicJwk() {
  return generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "jwk" });
}

describe("EncryptionInfoBuilder", () => {
  const nonce = new Uint8Array(32).fill(7);

  it("returns base64url without padding", () => {
    const result = new EncryptionInfoBuilder().build(nonce, p256PublicJwk());
    expect(result).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  it('encodes ["dcapi", { nonce, recipientPublicKey }] with a P-256 COSE_Key', () => {
    const jwk = p256PublicJwk();
    const result = new EncryptionInfoBuilder().build(nonce, jwk);

    const decoded = decode(Buffer.from(result, "base64url"), { useMaps: true }) as [
      string,
      Map<string, unknown>,
    ];
    expect(decoded[0]).toBe("dcapi");

    const params = decoded[1];
    expect(params.get("nonce")).toEqual(nonce);

    const key = params.get("recipientPublicKey") as Map<number, unknown>;
    expect(key.get(1)).toBe(2); // kty EC2
    expect(key.get(-1)).toBe(1); // crv P-256
    expect(key.get(-2)).toEqual(new Uint8Array(Buffer.from(jwk.x!, "base64url")));
    expect(key.get(-3)).toEqual(new Uint8Array(Buffer.from(jwk.y!, "base64url")));
    expect(key.size).toBe(4); // no optional parameters (18013-5 9.1.5.2)
  });

  it("rejects a nonce shorter than 16 bytes", () => {
    expect(() => new EncryptionInfoBuilder().build(new Uint8Array(15), p256PublicJwk())).toThrow();
  });

  it("rejects a key that is not P-256", () => {
    const p384 = generateKeyPairSync("ec", { namedCurve: "P-384" }).publicKey.export({
      format: "jwk",
    });
    expect(() => new EncryptionInfoBuilder().build(nonce, p384)).toThrow();
  });

  it("is deterministic for the same inputs", () => {
    const jwk = p256PublicJwk();
    const builder = new EncryptionInfoBuilder();
    expect(builder.build(nonce, jwk)).toBe(builder.build(nonce, jwk));
  });
});
