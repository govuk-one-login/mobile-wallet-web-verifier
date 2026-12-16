import { CoseKeyError, coseKeyToPublicKey } from "../encoding/cose-key.js";
import { decodeCbor, EmbeddedCbor, encodeCbor } from "../encoding/cbor.js";
import { CoseFormatError, parseCoseSign1 } from "../encoding/cose-sign1.js";
import { CoseVerificationError, verifyCoseSign1 } from "../encoding/cose-verify.js";
import { DeviceResponseVerificationError } from "./device-response-verification-error.js";

function fail(message: string, cause?: unknown): DeviceResponseVerificationError {
  return new DeviceResponseVerificationError(
    "device_auth_invalid",
    `DeviceAuth: ${message}`,
    cause === undefined ? undefined : { cause },
  );
}

/**
 * Step 7 checks g and h (18013-5 9.1.3.4 to 9.1.3.6): the device that presented the
 * document holds the key the issuer bound it to, and signed THIS transaction.
 *
 * The device signs `DeviceAuthenticationBytes`, which is
 *   #6.24(bstr .cbor ["DeviceAuthentication", SessionTranscript, DocType, DeviceNameSpacesBytes])
 * as a COSE_Sign1 with a detached payload. The SessionTranscript is the one WE rebuilt from
 * our stored EncryptionInfo and origin. A response made for another transaction, another
 * origin or another verifier therefore fails here.
 *
 * Only `deviceSignature` is supported. `deviceMac` is rejected, because it needs a reader
 * ephemeral key that Annex C does not define (docs/open-questions, A3).
 * Elements signed by the device (a non-empty DeviceNameSpaces) are rejected too, because the
 * KeyAuthorizations rules for them have not been implemented.
 */
export function verifyDeviceAuth(input: {
  deviceSigned: Map<unknown, unknown>;
  docType: string;
  /** The device key from the MSO, as a COSE_Key map. */
  deviceKey: Map<unknown, unknown>;
  /** The SessionTranscript as a value: [null, null, ["dcapi", hash]]. */
  sessionTranscript: unknown;
}): void {
  const deviceNameSpaces = input.deviceSigned.get("nameSpaces");
  if (!(deviceNameSpaces instanceof EmbeddedCbor)) {
    throw fail("deviceSigned has no tag 24 nameSpaces");
  }
  let namespaceContents: unknown;
  try {
    namespaceContents = decodeCbor(deviceNameSpaces.bytes);
  } catch (cause) {
    throw fail("nameSpaces is not valid CBOR", cause);
  }
  if (!(namespaceContents instanceof Map)) {
    throw fail("nameSpaces is not a map");
  }
  if (namespaceContents.size > 0) {
    throw fail("elements signed by the device are not supported");
  }

  const deviceAuth = input.deviceSigned.get("deviceAuth");
  if (!(deviceAuth instanceof Map)) {
    throw fail("deviceSigned has no deviceAuth");
  }
  if (deviceAuth.has("deviceMac")) {
    throw fail("deviceMac is not supported, only deviceSignature");
  }
  const deviceSignature = deviceAuth.get("deviceSignature");
  if (deviceSignature === undefined) {
    throw fail("deviceAuth has no deviceSignature");
  }
  if (deviceAuth.size !== 1) {
    throw fail("deviceAuth has members other than deviceSignature");
  }

  let sign1;
  try {
    sign1 = parseCoseSign1(deviceSignature);
  } catch (error) {
    if (error instanceof CoseFormatError) throw fail(error.message, error);
    throw error;
  }
  if (sign1.payload !== null) {
    throw fail("the signature must have a detached payload");
  }

  let deviceKey;
  try {
    deviceKey = coseKeyToPublicKey(input.deviceKey);
  } catch (error) {
    if (error instanceof CoseKeyError) throw fail(`the device key in the MSO is not usable: ${error.message}`, error);
    throw error;
  }

  const deviceAuthentication = encodeCbor([
    "DeviceAuthentication",
    input.sessionTranscript,
    input.docType,
    deviceNameSpaces,
  ]);
  const deviceAuthenticationBytes = encodeCbor(new EmbeddedCbor(deviceAuthentication));

  try {
    verifyCoseSign1(sign1, deviceKey, { detachedPayload: deviceAuthenticationBytes });
  } catch (error) {
    if (error instanceof CoseVerificationError) throw fail(error.message, error);
    throw error;
  }
}
