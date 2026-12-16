import { createHash } from "node:crypto";
import { decode } from "cborg";
import { describe, expect, it } from "vitest";
import { SessionTranscriptBuilder } from "./session-transcript-builder.js";

/** Hand-written CBOR text string (RFC 8949 major type 3), so the test does not reuse our encoder. */
function cborText(text: string): Buffer {
  const body = Buffer.from(text, "utf8");
  const length = body.length;
  let header: Buffer;
  if (length < 24) header = Buffer.from([0x60 + length]);
  else if (length < 256) header = Buffer.from([0x78, length]);
  else header = Buffer.from([0x79, length >> 8, length & 0xff]);
  return Buffer.concat([header, body]);
}

const encryptionInfo = "gmVkY2FwaaJlbm9uY2VYILFJsNol9OiCTUVT_WQQ21F6Utcvy6Im0gSQs7MobFxb";
const origin = "http://localhost:3000";

describe("SessionTranscriptBuilder", () => {
  it('has the shape [null, null, ["dcapi", hash]]', () => {
    const { bytes } = new SessionTranscriptBuilder().build(encryptionInfo, origin);
    const decoded = decode(bytes) as [null, null, [string, Uint8Array]];

    expect(decoded[0]).toBeNull();
    expect(decoded[1]).toBeNull();
    expect(decoded[2][0]).toBe("dcapi");
    expect(decoded[2][1]).toBeInstanceOf(Uint8Array);
    expect(decoded[2][1]).toHaveLength(32);
  });

  it("hashes the CBOR array [encryptionInfo string, origin string] with SHA-256", () => {
    const { value } = new SessionTranscriptBuilder().build(encryptionInfo, origin);

    const dcapiInfo = Buffer.concat([
      Buffer.from([0x82]), // array of 2
      cborText(encryptionInfo),
      cborText(origin),
    ]);
    const expected = createHash("sha256").update(dcapiInfo).digest();

    expect(Buffer.from(value[2][1])).toEqual(expected);
  });

  it("changes when the origin changes, including a trailing slash", () => {
    const builder = new SessionTranscriptBuilder();
    const a = builder.build(encryptionInfo, "http://localhost:3000").bytes;
    const b = builder.build(encryptionInfo, "http://localhost:3000/").bytes;
    expect(Buffer.from(a)).not.toEqual(Buffer.from(b));
  });

  it("changes when the EncryptionInfo string changes", () => {
    const builder = new SessionTranscriptBuilder();
    const a = builder.build(encryptionInfo, origin).bytes;
    const b = builder.build(`${encryptionInfo}A`, origin).bytes;
    expect(Buffer.from(a)).not.toEqual(Buffer.from(b));
  });

  it("is deterministic", () => {
    const builder = new SessionTranscriptBuilder();
    expect(builder.build(encryptionInfo, origin).bytes).toEqual(
      builder.build(encryptionInfo, origin).bytes,
    );
  });
});
