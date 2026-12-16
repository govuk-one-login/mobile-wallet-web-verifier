import { expect } from "vitest";
import { DeviceResponseVerificationError } from "../response/device-response-verification-error.js";

/** Run `fn`, expect it to throw a DeviceResponseVerificationError, and return that error. */
export function failureOf(fn: () => unknown): DeviceResponseVerificationError {
  try {
    fn();
  } catch (error) {
    expect(error).toBeInstanceOf(DeviceResponseVerificationError);
    return error as DeviceResponseVerificationError;
  }
  throw new Error("expected the call to throw, but it returned");
}
