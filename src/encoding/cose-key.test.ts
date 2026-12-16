import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { CoseKeyError, coseKeyToPublicKey, p256JwkToCoseKey } from "./cose-key.js";

const b64u = (value: string | undefined) => new Uint8Array(Buffer.from(value ?? "", "base64url"));

function ec2(curve: "P-256" | "P-384" | "P-521", crv: number) {
  const namedCurve = { "P-256": "prime256v1", "P-384": "secp384r1", "P-521": "secp521r1" }[curve];
  const { publicKey } = generateKeyPairSync("ec", { namedCurve });
  const jwk = publicKey.export({ format: "jwk" });
  return { publicKey, cose: new Map<number, unknown>([[1, 2], [-1, crv], [-2, b64u(jwk.x)], [-3, b64u(jwk.y)]]) };
}

const fails = (value: unknown, message?: RegExp) => {
  expect(() => coseKeyToPublicKey(value)).toThrow(CoseKeyError);
  if (message) expect(() => coseKeyToPublicKey(value)).toThrow(message);
};

describe("coseKeyToPublicKey", () => {
  it.each([
    ["P-256", 1],
    ["P-384", 2],
    ["P-521", 3],
  ] as const)("reads an EC2 %s key", (curve, crv) => {
    const { publicKey, cose } = ec2(curve, crv);
    const key = coseKeyToPublicKey(cose);
    expect(key.type).toBe("public");
    expect(key.export({ format: "jwk" })).toEqual(publicKey.export({ format: "jwk" }));
  });

  it("reads an Ed25519 key", () => {
    const { publicKey } = generateKeyPairSync("ed25519");
    const cose = new Map<number, unknown>([[1, 1], [-1, 6], [-2, b64u(publicKey.export({ format: "jwk" }).x)]]);
    expect(coseKeyToPublicKey(cose).export({ format: "jwk" })).toEqual(publicKey.export({ format: "jwk" }));
  });

  it("reads back a key made by p256JwkToCoseKey, the one we send to wallets", () => {
    const { publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const jwk = publicKey.export({ format: "jwk" });
    expect(coseKeyToPublicKey(p256JwkToCoseKey(jwk)).export({ format: "jwk" })).toEqual(jwk);
  });

  it("ignores optional members such as alg and kid", () => {
    const { cose } = ec2("P-256", 1);
    cose.set(3, -7);
    cose.set(2, new Uint8Array([1]));
    expect(() => coseKeyToPublicKey(cose)).not.toThrow();
  });

  it("rejects a value that is not a map", () => {
    fails("key", /must be a map/);
    fails([1, 2]);
    fails(null);
  });

  it("rejects an unsupported key type", () => {
    const { cose } = ec2("P-256", 1);
    cose.set(1, 3); // RSA
    fails(cose, /Unsupported key type/);
    cose.delete(1);
    fails(cose, /Unsupported key type/);
  });

  it("rejects unsupported curves", () => {
    const { cose } = ec2("P-256", 1);
    cose.set(-1, 8); // secp256k1
    fails(cose, /Unsupported EC2 curve/);
    cose.set(-1, -65537);
    fails(cose, /Unsupported EC2 curve/);
    cose.delete(-1);
    fails(cose, /Unsupported EC2 curve/);
    const okp = new Map<number, unknown>([[1, 1], [-1, 4], [-2, new Uint8Array(32)]]); // X25519
    fails(okp, /Unsupported OKP curve/);
  });

  it("rejects coordinates of the wrong length", () => {
    const { cose } = ec2("P-256", 1);
    cose.set(-2, new Uint8Array(31));
    fails(cose, /32 bytes/);
    const { cose: p384 } = ec2("P-384", 2);
    p384.set(-3, new Uint8Array(32));
    fails(p384, /48 bytes/);
  });

  it("rejects an EC2 key with a missing or non-bytes coordinate", () => {
    const { cose } = ec2("P-256", 1);
    cose.delete(-3);
    fails(cose);
    cose.set(-3, "text");
    fails(cose);
  });

  it("rejects a point that is not on the curve", () => {
    const { cose } = ec2("P-256", 1);
    cose.set(-3, new Uint8Array(32).fill(1)); // right length, wrong point
    fails(cose, /not a valid public key/);
  });

  it("rejects an Ed25519 key with a y coordinate or a short x", () => {
    fails(new Map<number, unknown>([[1, 1], [-1, 6], [-2, new Uint8Array(32)], [-3, new Uint8Array(32)]]), /no y/);
    fails(new Map<number, unknown>([[1, 1], [-1, 6], [-2, new Uint8Array(31)]]), /32 bytes/);
  });

  it("never returns a private key, even if a private member is present", () => {
    const { cose } = ec2("P-256", 1);
    cose.set(-4, new Uint8Array(32).fill(7)); // d
    expect(coseKeyToPublicKey(cose).type).toBe("public");
  });
});
