import { generateKeyPairSync } from "node:crypto";
import { Aes128Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import { describe, expect, it } from "vitest";
import { encodeCbor } from "../encoding/cbor.js";
import { ResponseDecryptionError, ResponseDecryptor } from "./response-decryptor.js";

const suite = new CipherSuite({
  kem: new DhkemP256HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Aes128Gcm(),
});

function keyPair() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return {
    publicJwk: publicKey.export({ format: "jwk" }),
    privateJwk: privateKey.export({ format: "jwk" }),
  };
}

/** Plays the wallet: encrypts `plaintext` to the verifier's public key with the given HPKE info. */
async function walletResponse(
  publicJwk: ReturnType<typeof keyPair>["publicJwk"],
  info: Uint8Array,
  plaintext: Uint8Array,
): Promise<string> {
  const recipientPublicKey = await suite.kem.importKey("jwk", publicJwk, true);
  const sealed = await suite.seal({ recipientPublicKey, info }, plaintext, new Uint8Array(0));
  const encrypted = ["dcapi", { enc: new Uint8Array(sealed.enc), cipherText: new Uint8Array(sealed.ct) }];
  return Buffer.from(encodeCbor(encrypted)).toString("base64url");
}

const info = new Uint8Array([1, 2, 3, 4]);
const deviceResponse = new Uint8Array([0xa1, 0x61, 0x78, 0x01]);

describe("ResponseDecryptor", () => {
  it("decrypts a response encrypted to our public key with the same info", async () => {
    const { publicJwk, privateJwk } = keyPair();
    const response = await walletResponse(publicJwk, info, deviceResponse);

    const result = await new ResponseDecryptor().decrypt(response, privateJwk, info);
    expect(result).toEqual(deviceResponse);
  });

  it("fails when the transcript (info) differs, for example a different origin", async () => {
    const { publicJwk, privateJwk } = keyPair();
    const response = await walletResponse(publicJwk, info, deviceResponse);

    await expect(
      new ResponseDecryptor().decrypt(response, privateJwk, new Uint8Array([9, 9])),
    ).rejects.toBeInstanceOf(ResponseDecryptionError);
  });

  it("fails with a different private key", async () => {
    const { publicJwk } = keyPair();
    const other = keyPair();
    const response = await walletResponse(publicJwk, info, deviceResponse);

    await expect(
      new ResponseDecryptor().decrypt(response, other.privateJwk, info),
    ).rejects.toBeInstanceOf(ResponseDecryptionError);
  });

  it("fails when the cipher text was tampered with", async () => {
    const { publicJwk, privateJwk } = keyPair();
    const response = await walletResponse(publicJwk, info, deviceResponse);

    const bytes = Buffer.from(response, "base64url");
    bytes[bytes.length - 1] = bytes[bytes.length - 1]! ^ 0xff;
    const tampered = bytes.toString("base64url");

    await expect(
      new ResponseDecryptor().decrypt(tampered, privateJwk, info),
    ).rejects.toBeInstanceOf(ResponseDecryptionError);
  });

  it("rejects input that is not CBOR", async () => {
    const { privateJwk } = keyPair();
    await expect(
      new ResponseDecryptor().decrypt("not-cbor!!", privateJwk, info),
    ).rejects.toBeInstanceOf(ResponseDecryptionError);
  });

  it("rejects the wrong structure", async () => {
    const { privateJwk } = keyPair();
    const decryptor = new ResponseDecryptor();
    const toString = (value: unknown) => Buffer.from(encodeCbor(value)).toString("base64url");

    await expect(decryptor.decrypt(toString(["other", {}]), privateJwk, info)).rejects.toBeInstanceOf(
      ResponseDecryptionError,
    );
    await expect(decryptor.decrypt(toString(["dcapi", {}]), privateJwk, info)).rejects.toBeInstanceOf(
      ResponseDecryptionError,
    );
    await expect(decryptor.decrypt(toString(["dcapi", null]), privateJwk, info)).rejects.toBeInstanceOf(
      ResponseDecryptionError,
    );
  });
});
