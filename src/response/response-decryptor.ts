import type { JsonWebKey } from "node:crypto";
import { Aes128Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import { decode } from "cborg";

/** Thrown when the response cannot be parsed or decrypted. */
export class ResponseDecryptionError extends Error {
  constructor(message: string, options?: { cause: unknown }) {
    super(message, options);
    this.name = "ResponseDecryptionError";
  }
}

// 18013-7 C.4 Table C.1: Mode Base, DHKEM_P256, HKDF_SHA256, AES_128_GCM.
function createSuite(): CipherSuite {
  return new CipherSuite({
    kem: new DhkemP256HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: new Aes128Gcm(),
  });
}

/**
 * ResponseDecryptor (Step 5).
 *
 * - base64url-decode and CBOR-decode the response into
 *   EncryptedResponse = ["dcapi", { "enc": bstr, "cipherText": bstr }]   (18013-7 C.3)
 * - HPKE single-shot open (RFC 9180) with the parameters of 18013-7 C.4 Table C.3:
 *     enc, ct, skR = transaction private key, info = CBOR SessionTranscript, aad = empty
 * - return the decrypted CBOR DeviceResponse bytes
 *
 * The result is NOT verified. Decrypting only shows the wallet used our public key
 * and the same transcript. The DeviceResponse checks are step 7.
 */
export class ResponseDecryptor {
  async decrypt(
    response: string,
    recipientPrivateKey: JsonWebKey,
    sessionTranscriptBytes: Uint8Array,
  ): Promise<Uint8Array> {
    const { enc, cipherText } = this.parse(response);

    try {
      const suite = createSuite();
      const recipientKey = await suite.kem.importKey("jwk", recipientPrivateKey, false);
      const plaintext = await suite.open(
        { recipientKey, enc, info: sessionTranscriptBytes },
        cipherText,
        new Uint8Array(0), // aad is empty (Table C.3)
      );
      return new Uint8Array(plaintext);
    } catch (cause) {
      // Typically: the wallet used a different origin, nonce or key than we expect.
      throw new ResponseDecryptionError("HPKE decryption failed", { cause });
    }
  }

  private parse(response: string): { enc: Uint8Array; cipherText: Uint8Array } {
    let decoded: unknown;
    try {
      decoded = decode(Buffer.from(response, "base64url"));
    } catch (cause) {
      throw new ResponseDecryptionError("Response is not valid base64url CBOR", { cause });
    }

    if (!Array.isArray(decoded) || decoded[0] !== "dcapi" || typeof decoded[1] !== "object" || decoded[1] === null) {
      throw new ResponseDecryptionError('Response is not ["dcapi", {...}]');
    }
    const { enc, cipherText } = decoded[1] as { enc?: unknown; cipherText?: unknown };
    if (!(enc instanceof Uint8Array) || !(cipherText instanceof Uint8Array)) {
      throw new ResponseDecryptionError("Response is missing enc or cipherText");
    }
    return { enc, cipherText };
  }
}
