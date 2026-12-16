import { describe, expect, it } from "vitest";
import { DeviceRequestBuilder } from "../request/device-request-builder.js";
import type { DeviceRequestInput } from "../request/types.js";
import { failureOf } from "../test-support/failure-of.js";
import type { AuthenticatedDocument } from "./device-response-verifier.js";
import { PolicyChecker } from "./policy-checker.js";
import type { IssuerInfo } from "./verification-result.js";

const MDL = "org.iso.18013.5.1.mDL";
const NS = "org.iso.18013.5.1";

const issuer: IssuerInfo = {
  documentSigner: "C=US, CN=Test DS",
  trustAnchor: "C=US, ST=MA, CN=Test IACA",
  country: "US",
  state: undefined,
  signed: new Date("2026-12-08T11:00:00Z"),
  validFrom: new Date("2026-12-08T11:00:00Z"),
  validUntil: new Date("2027-01-07T11:00:00Z"),
};

const requestFor = (...docRequests: DeviceRequestInput["docRequests"]) =>
  new DeviceRequestBuilder().build({ docRequests });
const mdlRequest = (elements: Record<string, boolean>, docType = MDL) => ({ docType, nameSpaces: { [NS]: elements } });

const element = (identifier: string, value: unknown = "x", nameSpace = NS) => ({ nameSpace, identifier, value });
const document = (
  elements: ReturnType<typeof element>[],
  overrides: Partial<AuthenticatedDocument> = {},
): AuthenticatedDocument => ({ docType: MDL, elements, issuer, ...overrides });

const check = (documents: AuthenticatedDocument[], deviceRequest: string) =>
  new PolicyChecker().check(documents, deviceRequest);
const rejection = (documents: AuthenticatedDocument[], deviceRequest: string) =>
  failureOf(() => check(documents, deviceRequest));

describe("PolicyChecker: request satisfaction", () => {
  const request = requestFor(mdlRequest({ family_name: false, birth_date: true }));

  it("passes a response that has exactly what was asked for", () => {
    const result = check([document([element("family_name", "Smith"), element("birth_date", "1990-01-31")])], request);
    expect(result.missing).toEqual([]);
    expect(result.documents).toHaveLength(1);
    expect(result.documents[0]!.elements).toEqual([
      { nameSpace: NS, identifier: "family_name", value: "Smith", intentToRetain: false },
      { nameSpace: NS, identifier: "birth_date", value: "1990-01-31", intentToRetain: true },
    ]);
    expect(result.documents[0]!.issuer).toBe(issuer);
  });

  it("reports an element the user declined to share, without rejecting the response", () => {
    const result = check([document([element("family_name", "Smith")])], request);
    expect(result.documents[0]!.elements.map((e) => e.identifier)).toEqual(["family_name"]);
    expect(result.missing).toEqual([{ kind: "element", docType: MDL, nameSpace: NS, identifier: "birth_date" }]);
  });

  it("reports every element as missing when the document came back empty", () => {
    const result = check([document([])], request);
    // The order follows the stored request, in which keys are sorted. Compare without relying on it.
    const identifierOf = (item: (typeof result.missing)[number]) => (item.kind === "element" ? item.identifier : "");
    expect([...result.missing].sort((a, b) => identifierOf(a).localeCompare(identifierOf(b)))).toEqual([
      { kind: "element", docType: MDL, nameSpace: NS, identifier: "birth_date" },
      { kind: "element", docType: MDL, nameSpace: NS, identifier: "family_name" },
    ]);
  });

  it("reports a requested document that was not returned", () => {
    const both = requestFor(mdlRequest({ family_name: false }), mdlRequest({ x: false }, "org.example.other"));
    const result = check([document([element("family_name")])], both);
    expect(result.missing).toEqual([{ kind: "document", docType: "org.example.other" }]);
  });

  it("rejects an element that was not requested", () => {
    const error = rejection([document([element("family_name"), element("document_number")])], request);
    expect(error.code).toBe("policy_violation");
    expect(error.message).toContain("document_number");
  });

  it("rejects an element from a namespace that was not requested", () => {
    const error = rejection([document([element("family_name", "x", "org.example.extra")])], request);
    expect(error.code).toBe("policy_violation");
  });

  it("rejects a document that was not requested", () => {
    const error = rejection([document([element("x")], { docType: "org.example.other" })], request);
    expect(error.code).toBe("policy_violation");
    expect(error.message).toContain("org.example.other");
    // Our own message for this case, not the one for "too many documents".
    expect(error.message).toContain("did not ask for");
  });

  it("rejects more documents of a type than were requested", () => {
    const error = rejection([document([element("family_name")]), document([element("family_name")])], request);
    expect(error.code).toBe("policy_violation");
  });

  it("accepts as many documents of a type as were requested", () => {
    const twice = requestFor(mdlRequest({ family_name: false }), mdlRequest({ family_name: false }));
    const result = check([document([element("family_name")]), document([element("family_name")])], twice);
    expect(result.documents).toHaveLength(2);
    expect(result.missing).toEqual([]);
  });

  it("only retains an element if every request for it said so", () => {
    const disagree = requestFor(mdlRequest({ family_name: true }), mdlRequest({ family_name: false }));
    const result = check([document([element("family_name")]), document([element("family_name")])], disagree);
    expect(result.documents.every((d) => d.elements.every((e) => !e.intentToRetain))).toBe(true);
  });

  it("throws a plain Error, not a verification error, when the stored request is unreadable", () => {
    expect(() => check([document([])], "not-a-device-request")).toThrow(Error);
    try {
      check([document([])], "AAAA");
    } catch (error) {
      expect((error as Error).name).toBe("Error");
    }
  });
});

describe("PolicyChecker: mDL data model rules", () => {
  const all = requestFor(
    mdlRequest({ issuing_country: false, issuing_jurisdiction: false, issue_date: false, family_name: false }),
  );
  const run = (elements: ReturnType<typeof element>[], overrides: Partial<IssuerInfo> = {}) =>
    check([document(elements, { issuer: { ...issuer, ...overrides } })], all);
  const fails = (elements: ReturnType<typeof element>[], overrides: Partial<IssuerInfo> = {}) =>
    failureOf(() => run(elements, overrides));

  it("accepts an issuing_country that matches the certificate", () => {
    expect(() => run([element("issuing_country", "US")])).not.toThrow();
  });

  it("rejects an issuing_country that does not match the certificate", () => {
    const error = fails([element("issuing_country", "GB")]);
    expect(error.code).toBe("policy_violation");
    expect(error.message).toContain("issuing_country");
  });

  it("rejects an issuing_country that is not text", () => {
    expect(fails([element("issuing_country", 840)]).code).toBe("policy_violation");
  });

  it("checks issuing_jurisdiction against the certificate's state when it has one", () => {
    expect(() => run([element("issuing_jurisdiction", "MA")], { state: "MA" })).not.toThrow();
    expect(fails([element("issuing_jurisdiction", "NY")], { state: "MA" }).message).toContain("issuing_jurisdiction");
  });

  it("does not check issuing_jurisdiction when the certificate has no state", () => {
    expect(() => run([element("issuing_jurisdiction", "anything")], { state: undefined })).not.toThrow();
  });

  it("accepts an issue_date on or before the MSO's validFrom", () => {
    expect(() => run([element("issue_date", "2026-12-07")])).not.toThrow();
    expect(() => run([element("issue_date", "2026-12-08")])).not.toThrow(); // same calendar day
    expect(() => run([element("issue_date", "2019-01-01")])).not.toThrow();
  });

  it("rejects an issue_date after the MSO's validFrom", () => {
    const error = fails([element("issue_date", "2026-12-09")]);
    expect(error.code).toBe("policy_violation");
    expect(error.message).toContain("issue_date");
  });

  it("rejects an issue_date that is not a date", () => {
    expect(fails([element("issue_date", "yesterday")]).code).toBe("policy_violation");
    expect(fails([element("issue_date", 20261208)]).code).toBe("policy_violation");
  });

  it("does not apply the rules to other document types or namespaces", () => {
    const other = requestFor({ docType: "org.example.card", nameSpaces: { [NS]: { issuing_country: false } } });
    const result = check([document([element("issuing_country", "GB")], { docType: "org.example.card" })], other);
    expect(result.documents).toHaveLength(1);

    const sameDocOtherNamespace = requestFor({ docType: MDL, nameSpaces: { "org.example": { issuing_country: false } } });
    expect(() =>
      check([document([element("issuing_country", "GB", "org.example")])], sameDocOtherNamespace),
    ).not.toThrow();
  });

  it("does not touch elements it has no rule for", () => {
    expect(() => run([element("family_name", "whatever")])).not.toThrow();
  });
});
