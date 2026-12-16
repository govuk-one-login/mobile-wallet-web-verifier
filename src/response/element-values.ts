/**
 * Turn decoded CBOR into values that are easy to use and to serialise.
 * - a map whose keys are all text becomes a plain object (a "__proto__" key stays an ordinary
 *   own property, because Object.fromEntries does not set prototypes)
 * - a map with any other key keeps being a Map
 * - arrays are converted item by item
 * - byte strings (for example a portrait) stay as Uint8Array
 * Dates arrive as the text they were sent as ("2024-01-31"), because the decoder drops the tag.
 */
export function toPlainValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(toPlainValue);
  }
  if (value instanceof Map) {
    const entries = [...value.entries()].map(([key, item]) => [key, toPlainValue(item)] as const);
    return entries.every(([key]) => typeof key === "string") ? Object.fromEntries(entries) : new Map(entries);
  }
  return value;
}
