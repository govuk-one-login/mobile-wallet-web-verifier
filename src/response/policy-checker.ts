import { readRequestedItems } from "../request/requested-items.js";
import { DeviceResponseVerificationError } from "./device-response-verification-error.js";
import type { AuthenticatedDocument } from "./device-response-verifier.js";
import type { MissingItem, VerificationResult, VerifiedDocument, VerifiedElement } from "./verification-result.js";

const MDL_DOC_TYPE = "org.iso.18013.5.1.mDL";
const MDL_NAMESPACE = "org.iso.18013.5.1";

function violation(message: string): DeviceResponseVerificationError {
  return new DeviceResponseVerificationError("policy_violation", message);
}

/**
 * PolicyChecker (Step 8): is this genuine response acceptable for the request we sent?
 * It runs after DeviceResponseVerifier, so every document it sees is already authentic.
 *
 * Request satisfaction. The specs say nothing about it (docs/open-questions B7), so these are
 * this library's decisions:
 *  - a document or element we did not ask for is REJECTED, so a wallet cannot slip extra
 *    personal data into a response
 *  - a document or element we asked for and did not get is REPORTED in `missing`, not rejected,
 *    because a user may decline to share something. The caller decides what to do about it.
 *  - a document type is accepted as many times as it was requested, and no more
 *
 * mDL data model rules, from 18013-5 7.2.1 as summarised in docs/spec-review/1.3 (the clauses
 * themselves were not available to read). For org.iso.18013.5.1.mDL elements, when returned:
 *  - issuing_country must equal the DS certificate's countryName
 *  - issuing_jurisdiction must equal its stateOrProvinceName, if it has one
 *  - issue_date must not be after the MSO's validFrom
 * The last two are written for "device retrieval" in the spec. Whether they apply to Annex C is
 * an open question (A2). They are applied here, as the stricter choice.
 *
 * Retention. The result marks each element with the IntentToRetain flag that was requested.
 * The library keeps nothing itself. The caller must not store anything else from the response.
 */
export class PolicyChecker {
  check(documents: readonly AuthenticatedDocument[], deviceRequest: string): VerificationResult {
    const requested = readRequestedItems(deviceRequest);

    // Combine all requests for the same document type. An element is only marked for retention
    // if every request for it said so: when requests disagree, the safer choice is not to retain.
    const allowedCount = new Map<string, number>();
    const wanted = new Map<string, Map<string, Map<string, boolean>>>();
    for (const request of requested) {
      allowedCount.set(request.docType, (allowedCount.get(request.docType) ?? 0) + 1);
      const nameSpaces = wanted.get(request.docType) ?? new Map<string, Map<string, boolean>>();
      wanted.set(request.docType, nameSpaces);
      for (const [nameSpace, elements] of request.nameSpaces) {
        const known = nameSpaces.get(nameSpace) ?? new Map<string, boolean>();
        nameSpaces.set(nameSpace, known);
        for (const [identifier, intentToRetain] of elements) {
          known.set(identifier, known.get(identifier) === undefined ? intentToRetain : known.get(identifier)! && intentToRetain);
        }
      }
    }

    const returnedCount = new Map<string, number>();
    const returnedElements = new Map<string, Set<string>>(); // docType -> "namespace\u0000identifier"
    const verified: VerifiedDocument[] = [];

    for (const document of documents) {
      const nameSpaces = wanted.get(document.docType);
      if (nameSpaces === undefined) {
        throw violation(`The response has a document we did not ask for: ${document.docType}`);
      }
      const count = (returnedCount.get(document.docType) ?? 0) + 1;
      returnedCount.set(document.docType, count);
      if (count > (allowedCount.get(document.docType) ?? 0)) {
        throw violation(`The response has more ${document.docType} documents than were requested`);
      }

      const seen = returnedElements.get(document.docType) ?? new Set<string>();
      returnedElements.set(document.docType, seen);

      const elements: VerifiedElement[] = document.elements.map((element) => {
        const intentToRetain = nameSpaces.get(element.nameSpace)?.get(element.identifier);
        if (intentToRetain === undefined) {
          throw violation(`The response has an element we did not ask for: ${element.nameSpace} ${element.identifier}`);
        }
        seen.add(`${element.nameSpace}\u0000${element.identifier}`);
        return { ...element, intentToRetain };
      });

      checkDataModel(document);
      verified.push({ docType: document.docType, elements, issuer: document.issuer });
    }

    const missing: MissingItem[] = [];
    for (const [docType, nameSpaces] of wanted) {
      if (!returnedCount.has(docType)) {
        missing.push({ kind: "document", docType });
        continue;
      }
      const seen = returnedElements.get(docType) ?? new Set<string>();
      for (const [nameSpace, elements] of nameSpaces) {
        for (const identifier of elements.keys()) {
          if (!seen.has(`${nameSpace}\u0000${identifier}`)) {
            missing.push({ kind: "element", docType, nameSpace, identifier });
          }
        }
      }
    }

    return { documents: verified, missing };
  }
}

/** The 18013-5 7.2.1 rules that tie mDL elements to the certificate and MSO that signed them. */
function checkDataModel(document: AuthenticatedDocument): void {
  if (document.docType !== MDL_DOC_TYPE) return;

  for (const element of document.elements) {
    if (element.nameSpace !== MDL_NAMESPACE) continue;

    if (element.identifier === "issuing_country" && element.value !== document.issuer.country) {
      throw violation("issuing_country does not match the countryName of the issuer's certificate");
    }

    if (element.identifier === "issuing_jurisdiction" && document.issuer.state !== undefined) {
      if (element.value !== document.issuer.state) {
        throw violation("issuing_jurisdiction does not match the stateOrProvinceName of the issuer's certificate");
      }
    }

    if (element.identifier === "issue_date") {
      if (typeof element.value !== "string" || !/^\d{4}-\d{2}-\d{2}/.test(element.value)) {
        throw violation("issue_date is not a date");
      }
      // Compared as calendar dates (UTC): the MSO's validFrom is a date-time, issue_date a date.
      if (element.value.slice(0, 10) > document.issuer.validFrom.toISOString().slice(0, 10)) {
        throw violation("issue_date is after the MSO's validFrom");
      }
    }
  }
}
