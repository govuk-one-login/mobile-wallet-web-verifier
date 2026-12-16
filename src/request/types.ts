/** One document the verifier asks for. */
export interface DocRequestInput {
  /** e.g. "org.iso.18013.5.1.mDL" (18013-5 7.1). */
  docType: string;
  /**
   * namespace -> element identifier -> IntentToRetain.
   * e.g. { "org.iso.18013.5.1": { family_name: false, birth_date: false } }
   * `true` means the verifier intends to retain that element (18013-5 8.3.2.1.2.1).
   */
  nameSpaces: Record<string, Record<string, boolean>>;
}

export interface DeviceRequestInput {
  docRequests: DocRequestInput[];
}
