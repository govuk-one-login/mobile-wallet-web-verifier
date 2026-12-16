// Generates the PoC summary Word document.
//   npm install && npm run build            (needs Chrome for the diagrams, see README.md)
// Output: docs/poc-summary-v2.docx. Pass a path to write somewhere else.
//
// The text below states facts about the repository (test counts, status, decisions). When the
// code changes, update them here and rebuild. Never put personal data from a real credential in it.
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import {
  AlignmentType, BorderStyle, Document, Footer, HeadingLevel, ImageRun, LevelFormat, PageNumber, Packer,
  Paragraph, ShadingType, Table, TableCell, TableLayoutType, TableRow, TextRun, WidthType,
} from "docx";
import { renderDiagrams } from "./render-diagrams.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const OUT = process.argv[2] ?? fileURLToPath(new URL("../poc-summary-v2.docx", import.meta.url));
const D = `${here}diagrams/`;

const CONTENT_WIDTH = 9314; // A4 (11906) minus 0.9in margins (1296 each side), in DXA
const BLUE = "1F3864";
const GREEN = "D4EDDA", AMBER = "FFF3CD", GREY = "E9ECEF", SKY = "D6E4F5";

// ---------- helpers ----------
function runs(text, base = {}) {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).filter((s) => s !== "");
  return parts.map((part) => {
    if (part.startsWith("**")) return new TextRun({ ...base, text: part.slice(2, -2), bold: true });
    if (part.startsWith("`")) return new TextRun({ ...base, text: part.slice(1, -1), font: "Consolas", size: (base.size ?? 21) - 2 });
    return new TextRun({ ...base, text: part });
  });
}
const para = (text, o = {}) =>
  new Paragraph({
    children: runs(text, { italics: o.italics, color: o.color, size: o.size }),
    spacing: { after: o.after ?? 120, before: o.before ?? 0 },
    alignment: o.align, keepNext: o.keepNext, pageBreakBefore: o.pageBreakBefore,
  });
const h1 = (text, o = {}) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun(text)], pageBreakBefore: o.pageBreakBefore });
const h2 = (text, o = {}) => new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun(text)], keepNext: true, pageBreakBefore: o.pageBreakBefore });
const bullet = (text) => new Paragraph({ children: runs(text), numbering: { reference: "bullets", level: 0 }, spacing: { after: 60 } });
const numbered = (text) => new Paragraph({ children: runs(text), numbering: { reference: "numbers", level: 0 }, spacing: { after: 60 } });

const border = { style: BorderStyle.SINGLE, size: 4, color: "BFBFBF" };
const borders = { top: border, bottom: border, left: border, right: border };

function cellParagraphs(content, base) {
  return (Array.isArray(content) ? content : [content]).map((t) => new Paragraph({ children: runs(t, base), spacing: { after: 40 } }));
}
function cell(spec, width, header = false) {
  const o = typeof spec === "object" && !Array.isArray(spec) ? spec : { t: spec };
  const base = { size: 18, color: header ? "FFFFFF" : o.color, bold: header || o.bold };
  return new TableCell({
    width: { size: width, type: WidthType.DXA }, borders,
    shading: header ? { type: ShadingType.CLEAR, fill: BLUE, color: "auto" } : o.fill ? { type: ShadingType.CLEAR, fill: o.fill, color: "auto" } : undefined,
    margins: { top: 60, bottom: 60, left: 100, right: 100 },
    children: cellParagraphs(o.t, base),
  });
}
function table(widths, header, rows) {
  const total = widths.reduce((a, b) => a + b, 0);
  if (total !== CONTENT_WIDTH) throw new Error(`widths sum to ${total}`);
  return new Table({
    width: { size: total, type: WidthType.DXA }, columnWidths: widths, layout: TableLayoutType.FIXED,
    rows: [
      new TableRow({ tableHeader: true, cantSplit: true, children: header.map((h, i) => cell(h, widths[i], true)) }),
      ...rows.map((r) => new TableRow({ cantSplit: true, children: r.map((c, i) => cell(c, widths[i])) })),
    ],
  });
}
function callout(title, lines, fill, edge) {
  const b = { style: BorderStyle.SINGLE, size: 12, color: edge };
  return new Table({
    width: { size: CONTENT_WIDTH, type: WidthType.DXA }, columnWidths: [CONTENT_WIDTH], layout: TableLayoutType.FIXED,
    rows: [new TableRow({ cantSplit: true, children: [new TableCell({
      width: { size: CONTENT_WIDTH, type: WidthType.DXA },
      borders: { top: border, bottom: border, right: border, left: b },
      shading: { type: ShadingType.CLEAR, fill, color: "auto" },
      margins: { top: 100, bottom: 100, left: 160, right: 140 },
      children: [
        new Paragraph({ children: [new TextRun({ text: title, bold: true, size: 21 })], spacing: { after: 60 } }),
        ...lines.map((l) => new Paragraph({ children: runs(l, { size: 20 }), spacing: { after: 60 } })),
      ],
    })] })],
  });
}
const gap = () => new Paragraph({ children: [], spacing: { after: 80 } });
function pngSize(file) { const b = fs.readFileSync(file); return { w: b.readUInt32BE(16), h: b.readUInt32BE(20) }; }
function figure(name, displayHeightPx, title, description) {
  const file = `${D}${name}.png`;
  const { w, h } = pngSize(file);
  return new Paragraph({
    alignment: AlignmentType.CENTER, keepNext: true, spacing: { before: 80, after: 80 },
    children: [new ImageRun({ type: "png", data: fs.readFileSync(file), transformation: { width: Math.round((displayHeightPx * w) / h), height: displayHeightPx }, altText: { title, description, name: title } })],
  });
}
const caption = (text) => para(text, { italics: true, color: "444444", size: 18, align: AlignmentType.CENTER, after: 200 });

// Status cells
const CONFIRMED = { t: "Built, tested, confirmed on a real wallet", fill: GREEN };
const TESTED = { t: "Built, tested", fill: GREEN };
const PARTLY = { t: "Built, tested. Not yet seen on real data", fill: SKY };
const EXAMPLE = { t: "Example page only", fill: AMBER };
const NOT_BUILT = { t: "Not built", fill: GREY };
const OPEN = { t: "Open", fill: AMBER };
const DECIDED = { t: "Decided in the PoC", fill: SKY };
const RESOLVED = { t: "Resolved", fill: GREEN };

await renderDiagrams();

const children = [];
const add = (...x) => children.push(...x);

// ---------- title ----------
add(
  new Paragraph({ children: [new TextRun({ text: "Mobile wallet web verifier", bold: true, size: 44, color: BLUE })], spacing: { before: 0, after: 60 } }),
  new Paragraph({ children: [new TextRun({ text: "Proof of concept summary: Digital Credentials API with ISO 18013-7 Annex C", size: 28, color: "2E5597" })], spacing: { after: 160 } }),
  table([2200, 7114], ["Item", "Detail"], [
    ["Status", { t: "Verification built and confirmed against one real wallet. Not production ready.", fill: SKY }],
    ["Date", "December 2026"],
    ["Scope", "Request an mdoc from a wallet through the W3C Digital Credentials API using `org-iso-mdoc` (ISO 18013-7 Annex C), then decrypt and verify the response (ISO 18013-5)."],
    ["Based on", "Spec review documents 1.1 to 1.4 in `docs/spec-review`, the code in this repository, and the decision log in `docs/design-notes/response-verification-decisions.md`."],
  ]),
  gap(),
);

// ---------- 1 summary ----------
add(
  h1("1. Summary"),
  para("The PoC tests one question: can a Node.js backend library start a credential request, receive an encrypted mdoc from a mobile wallet through the browser, and verify it securely? The library is written in TypeScript. It has no HTTP code, so any service can call it from its own routes."),
  h2("Where we are"),
  bullet("**The whole flow works with a real wallet.** The Multipaz wallet accepted our request, and the response decrypted and passed every verification check. The server reported it as verified."),
  bullet("**Verification is complete for this scope.** It checks the issuer's certificate chain, the issuer's signature, the credential's validity, each returned element against the issuer's digests, and that the device signed this specific transaction. A policy step then checks the response against what was asked for."),
  bullet("**It was reproduced offline.** The saved response and transcript verify again. Changing one bit of the transcript, or of the response, or moving the date past the certificate's expiry, makes verification fail at the right check."),
  bullet("**272 automated tests pass.** As a further check, 33 safety checks were broken one at a time, and the tests caught every one."),
  bullet("**The evidence is narrow.** One wallet, one credential, one signature algorithm (ES256). The mDL data-model rules have only been run on synthetic data."),
  gap(),
  callout("What \"verified\" means", [
    "`completeTransaction()` returns data only if every check passed, and otherwise throws an error that names the failing check. Nothing unverified is ever returned.",
    "It means that an issuer **you configured as trusted** signed this data, and that the device holding the credential's key answered this transaction. It does not mean the issuer deserves trust. That list is the integrator's decision.",
  ], AMBER, "E0A800"),
);

// ---------- 2 scope ----------
add(
  h1("2. Scope and approach"),
  h2("In scope"),
  bullet("Annex C (`org-iso-mdoc`) request and response over the DC API."),
  bullet("Transaction handling: nonce, per-transaction key pair, single use, expiry."),
  bullet("Decryption (HPKE), verification of the DeviceResponse against ISO 18013-5, and a policy check against the request."),
  bullet("An example server and test page for trying the library against a real wallet."),
  h2("Not in scope yet"),
  bullet("The OpenID4VP path (spec review doc 1.4). Annex C was chosen first."),
  bullet("Reader authentication (`readerAuth`), which is optional in Annex C."),
  bullet("`deviceMac`, certificate chains with intermediates, and revocation checking."),
  bullet("Credential issuance, production hosting, and framework adapters."),
  h2("Approach"),
  bullet("**Library first.** The core has no HTTP. The integrating service supplies two things: where transactions are stored and which issuers it trusts. The trust list is a required option."),
  bullet("**Fail closed.** Anything unexpected is rejected, not tolerated. CBOR decoding rejects duplicate keys, trailing bytes and unknown tags. If any document in a response fails, the whole response is rejected."),
  bullet("**Server-side truth.** Everything used to rebuild the transcript and decrypt comes from the stored transaction, never from the page."),
  bullet("**Stack.** Node 22, TypeScript (strict), `cborg` for CBOR, `@hpke/core` for HPKE, `node:crypto` for keys, signatures and X.509, and Vitest for tests. The example server uses plain `node:http`."),
);

// ---------- 3 status ----------
add(
  h1("3. Status at a glance", { pageBreakBefore: true }),
  para("Step numbers follow `docs/spec-review/1.3-dc-api-annex-c.md`. Blue means the component is tested, but part of it has only met synthetic data."),
  table([2500, 800, 2400, 3614], ["Component", "Step", "Status", "Evidence"], [
    ["Transaction manager", "1", TESTED, "8 unit tests. Nonce of 32 bytes, P-256 key pair, single use, 5 minute expiry."],
    ["EncryptionInfo builder", "2", CONFIRMED, "5 unit tests. Accepted by Multipaz."],
    ["DeviceRequest builder", "3", CONFIRMED, "7 unit tests. Accepted by Multipaz, which returned the requested elements."],
    ["DC API call", "4", EXAMPLE, "`examples/index.html` calls `navigator.credentials.get`. Not part of the library, since it runs in the browser."],
    ["HPKE decryption", "5", CONFIRMED, "6 unit tests. Decrypted real Multipaz responses."],
    ["SessionTranscript builder", "6", CONFIRMED, "5 unit tests. Matched the wallet's transcript, since decryption and the device signature both succeeded."],
    ["Verify: parse and status", "7", CONFIRMED, "16 parser tests and 10 CBOR decoder tests."],
    ["Verify: certificate chain", "7", CONFIRMED, "35 validator tests and 8 trust anchor provider tests. Includes a forged CA with the real issuer's name."],
    ["Verify: IssuerAuth signature", "7", CONFIRMED, "43 COSE signature tests and 14 key conversion tests. ES256 confirmed live. ES384, ES512 and EdDSA tested with generated keys only."],
    ["Verify: MSO, digests, DeviceAuth", "7", CONFIRMED, "55 orchestrator tests, one per tampering case. The device signature over our transcript was confirmed live."],
    ["Policy checks", "8", PARTLY, "21 tests. Request satisfaction was confirmed live. The mDL data-model rules were not in the requested elements, so they have only run on synthetic data."],
    ["`Verifier` entry point", "all", TESTED, "17 tests of `createTransaction()` and `completeTransaction()`, using a fake wallet that returns a fully signed mdoc."],
    ["Result returned", "9", TESTED, "`completeTransaction()` returns a `VerificationResult` (documents, elements with a retention flag, issuer details, and what was not returned), or throws a typed error."],
    ["Reader authentication", "optional", NOT_BUILT, "Multipaz released data without it."],
  ]),
  gap(),
  para("In total: 272 tests in 16 files, all passing, and typecheck and build are clean."),
  h2("What an integrator provides"),
  table([2600, 6714], ["Interface", "Purpose"], [
    ["`TransactionStore`", "`save()` and an atomic `consume()`. Records contain a private key, so the store must protect them. An in-memory version exists for development only."],
    ["`TrustAnchorProvider`", "`getTrustAnchors()` returns the IACA certificates this deployment trusts. A `StaticTrustAnchorProvider` takes PEM text for a fixed list. Required by `Verifier`."],
  ]),
);

// ---------- 4 architecture ----------
add(
  h1("4. How the code is organised"),
  table([3400, 4714, 1200], ["File (under `src/`)", "Role", "Step"], [
    ["`verifier.ts`", "Entry point. `createTransaction()` runs steps 1 to 3. `completeTransaction()` runs steps 6, 5, 7 and 8 and returns verified data or throws.", "all"],
    ["`transaction/transaction-manager.ts`", "Creates the nonce, key pair and id. Consumes a transaction once and checks expiry.", "1"],
    ["`transaction/transaction-store.ts`, `in-memory-transaction-store.ts`", "Storage interface and a development implementation.", "1"],
    ["`request/encryption-info-builder.ts`, `device-request-builder.ts`", "Build the two request strings. `requested-items.ts` reads our stored request back.", "2, 3"],
    ["`response/session-transcript-builder.ts`, `response-decryptor.ts`", "Rebuild the transcript and run the HPKE open.", "6, 5"],
    ["`response/device-response-verifier.ts`", "Runs the checks below in order, per document.", "7"],
    ["`response/device-response-parser.ts`, `issuer-auth.ts`", "Strict parse and status check. Read IssuerAuth and its certificate chain.", "7"],
    ["`trust/certificate-chain-validator.ts`", "The DS certificate must be issued directly by a trusted IACA.", "7"],
    ["`encoding/cose-verify.ts`, `cose-key.ts`, `cose-sign1.ts`", "COSE signature verification (ES256, ES384, ES512, EdDSA), key conversion, and structure reading.", "7"],
    ["`response/mso.ts`, `issuer-signed-items.ts`, `device-auth.ts`", "MSO checks, element digests, and the device signature.", "7"],
    ["`response/policy-checker.ts`", "Compares the response with the request and applies the mDL data-model rules.", "8"],
    ["`encoding/cbor.ts` and helpers", "CBOR encode and strict decode, base64url.", "all"],
  ]),
  para("Other files: `examples/server.mjs` and `examples/index.html` (the test server and page), `examples/trust-anchors/` (the Multipaz test issuer certificate), and `docs/` (spec review, open questions and design notes). This document is built from `docs/poc-summary/`.", { before: 120 }),
);

// ---------- 5 flows ----------
add(
  h1("5. Flow diagrams", { pageBreakBefore: true }),
  h2("5.1 Starting a transaction and calling the DC API"),
  para("Only part of the stored transaction reaches the wallet. The private key, origin and expiry never leave the server.", { keepNext: true }),
  figure("1-create", 540, "Create transaction flow", "Sequence diagram: the page asks the backend to start a transaction, the backend builds the request and saves the transaction, and the page calls the DC API with the request."),
  caption("Figure 1. Creating a transaction (steps 1 to 4)."),
  h2("5.2 Handling the response", { pageBreakBefore: true }),
  para("The backend uses only values from its stored record. Nothing from the page is used to rebuild the transcript.", { keepNext: true }),
  figure("2-response", 500, "Response handling flow", "Sequence diagram: the wallet encrypts the response, the page posts it to the backend, and the backend consumes the transaction, rebuilds the transcript, decrypts, verifies, and returns a result or the failing check."),
  caption("Figure 2. Receiving, decrypting and verifying the response (steps 5 to 9)."),
  h2("5.3 Verification pipeline", { pageBreakBefore: true }),
  para("Green: built, tested, and confirmed on a real wallet. Blue: tested, with part of it seen only on synthetic data. A failure at any check rejects the whole response.", { keepNext: true }),
  figure("3-pipeline", 640, "Verification pipeline", "Flow chart of the six step 7 checks followed by step 8 policy checks and the verified result, coloured by what has been confirmed on a real wallet."),
  caption("Figure 3. The verification pipeline and what has been confirmed."),
);

// ---------- 6 results ----------
add(
  h1("6. Result of testing with a real wallet", { pageBreakBefore: true }),
  para("The example server and page were run against the Multipaz wallet on Android. The request asked for an mDL with `family_name`, `given_name` and `birth_date`, none flagged for retention. No `readerAuth` was sent. The server trusted a single issuer certificate: the Multipaz test IACA."),
  h2("Outcome"),
  bullet("The wallet accepted the request and returned exactly the three requested elements. The credential holds more: the MSO has digests for 18 elements in two namespaces, so only the requested ones were released."),
  bullet("The server reported the response as **verified**. Nothing was missing."),
  bullet("The wallet released data **without** `readerAuth`."),
  h2("Checks confirmed on the real response"),
  table([3200, 6114], ["Check", "Result"], [
    ["Decryption (HPKE)", "Passed. This confirms our encoding of the key, the EncryptionInfo string and the origin."],
    ["DS certificate chain", "Issued directly by the Multipaz test IACA, and inside its dates."],
    ["IssuerAuth signature (ES256)", "Valid."],
    ["MSO docType and dates", "Valid."],
    ["Element digests", "All three match. The wrapper bytes we rebuild are identical to Multipaz's."],
    ["Device signature (ES256) over our transcript", "Valid. This was the last check to be confirmed. It needs the exact transcript, which is why it needed a second run that saved it."],
    ["Policy", "Nothing extra and nothing missing."],
  ]),
  h2("Negative controls on the same real data"),
  para("The saved response and transcript were verified again offline, which reproduced the result. Then each of these was broken:"),
  table([5400, 3914], ["Change", "Rejected as"], [
    ["One bit of the transcript flipped", "`device_auth_invalid`"],
    ["One bit of the response flipped", "`issuer_signature_invalid`"],
    ["Date moved past the DS certificate's expiry", "`certificate_invalid`"],
  ]),
  h2("What the response contained"),
  para("Structure and certificate metadata only. No personal data is recorded in this document."),
  table([3300, 6014], ["Item", "Observed"], [
    ["DeviceResponse", "Version 1.0, status 0, one document of type `org.iso.18013.5.1.mDL`, no document errors. About 2.4 KB."],
    ["IssuerAuth", "COSE_Sign1, ES256, with an `x5chain` holding a single certificate: the DS certificate. The IACA is not included."],
    ["Device authentication", "`deviceSignature` with ES256, not `deviceMac`. `DeviceNameSpaces` empty. `keyAuthorizations` present in the MSO."],
    ["MSO", "SHA-256 digests, valid for about 30 days from when it was issued."],
    ["DS certificate", "`C=US, CN=OWF Multipaz TEST DS`, P-256, valid 15 Jun 2026 to 15 Jun 2027. Issued by `C=US, ST=MA, CN=Multipaz TEST IACA`."],
  ]),
  h2("The trust anchor"),
  para("The IACA is not in the response, so it has to come from elsewhere. It was found in the Multipaz public repository (`multipaz-tools`, `default_trusted_issuers.json`, entry `issuer.multipaz.org`). Of the five certificates in that file, four could be tested and only this one verified the real DS certificate's signature. The fifth could not be parsed by Node and was not looked at. It is stored at `examples/trust-anchors/multipaz-test-iaca.pem`."),
  table([3300, 6014], ["Property", "Value"], [
    ["Subject", "`C=US, ST=MA, CN=Multipaz TEST IACA`"],
    ["Valid", "15 Jun 2026 to 15 Jun 2031"],
    ["Constraints", "CA, path length 0, key usage certificate sign and CRL sign"],
    ["SHA-256 fingerprint", "`07:5C:66:AF:8B:60:EA:DD:47:84:96:92:E4:9E:98:C3:40:B7:6B:E6:49:38:E0:3F:3A:A9:38:37:C3:05:CF:C0`"],
  ]),
  para("The example server prints this fingerprint at start-up, so you can see exactly what it trusts. Whether to trust this anchor is a human decision. The checks show that this key signed the test credential, not that it deserves trust.", { before: 120 }),
  h2("Limits of this evidence"),
  bullet("One wallet, one credential, one Android setup, and only ES256. Other wallets may behave differently, for example by using `deviceMac` or requiring `readerAuth`."),
  bullet("The `issuing_country`, `issuing_jurisdiction` and `issue_date` rules were not in the request, so they have not met real data. They are the checks most likely to surprise us."),
  bullet("The tests play the wallet using our reading of the spec, so they cannot catch a misreading shared with the code. The real wallet run is what covers that, and it covers every check except those listed above."),
);

// ---------- 7 important points ----------
add(
  h1("7. Important points", { pageBreakBefore: true }),
  h2("Security"),
  numbered("**Decryption is not authentication.** The response is encrypted to a public key that anyone can see, so a forged response would also decrypt. That is why only `completeTransaction()` is public. It returns data only after the issuer and device signatures check out."),
  numbered("**Trust anchors are a policy decision.** Trusting an IACA means accepting everything that issuer signs. The integrator provides the list, and it is a required option."),
  numbered("**The page is not trusted.** The transcript, key and request all come from the stored record. The page supplies only the transaction id and the wallet's response."),
  numbered("**Transactions are single use.** `consume()` must be atomic so a replayed response cannot succeed twice. A failed attempt also uses the transaction up, so a retry needs a new one."),
  numbered("**The stored record holds a private key.** Stores must protect it. See the design note on key storage. The in-memory store never deletes abandoned records."),
  numbered("**Real responses contain personal data**, even from a test credential. Saving them is opt-in (`CAPTURE_DIR`), the folder is git-ignored, and files should be deleted after use. The `onDecrypted` hook receives unverified personal data and must not be used to log in production."),
  numbered("**The library keeps nothing.** Each returned element carries the `IntentToRetain` flag that was requested. 18013-5 says nothing may be retained unless it was flagged, so the integrator must store nothing else."),
  h2("Interoperability"),
  numbered("**The origin must match byte for byte.** Use scheme, host and port with no trailing slash. A mismatch shows up only as a generic decryption failure."),
  numbered("**The transcript hashes the EncryptionInfo string, not the decoded bytes.** The exact string sent must be stored and reused."),
  numbered("**CBOR library choice mattered.** `cbor-x` was dropped: it wrote byte strings as typed-array tags and used non-minimal map headers, which a wallet could reject. `cborg` writes plain byte strings and shortest-form lengths."),
  numbered("**Digests are checked on rebuilt bytes.** The element digest covers the tag 24 wrapper. We rebuild it with shortest-form lengths, so a wallet that encoded it differently would be rejected, never accepted wrongly. Multipaz matched."),
  numbered("**Some details come from RFCs, not the supplied specs.** Examples are the COSE header labels (such as 33 for `x5chain`) and the Sig_structure. The real wallet response confirms them."),
  numbered("**DC API support depends on the browser and device.** Version thresholds seen in web search results are unconfirmed (see question N15)."),
  h2("Decisions made during the build"),
  para("Twenty decisions were made without sign-off and are listed with reasons and alternatives in the decision log. The ones that change behaviour most:"),
  bullet("A document or element that was **not requested is rejected**. One that was requested and not returned is reported, not rejected, because a user may decline."),
  bullet("`deviceMac` and elements signed by the device are **rejected**, not supported."),
  bullet("The DS certificate must be **issued directly** by a trust anchor. Intermediates are rejected."),
  bullet("The first failure rejects the **whole response**, and the transaction is used up."),
  bullet("The mDL data-model rules are applied even where the spec words them for \"device retrieval\", as the stricter choice."),
  h2("Known limits of the verification"),
  bullet("No revocation check, and no check of the DS certificate against the 18013-5 Annex B profile."),
  bullet("Signature algorithms are ES256, ES384, ES512 and Ed25519 only. Anything else, including Brainpool curves, is rejected."),
  bullet("Only CBOR tags 0, 18, 24 and 1004 are accepted from a wallet. A credential element using another tag would reject the whole response."),
  bullet("The country and state rule is implemented strictly: both certificates must have exactly one `countryName`, and it must match. The clause itself has not been read."),
  bullet("The MSO window is not compared with the certificate window. Both are checked against the current time."),
);

// ---------- 8 questions ----------
const QUESTION_WIDTHS = [600, 3000, 1300, 4414];
add(
  h1("8. Questions from the spike", { pageBreakBefore: true }),
  para("Two sets. Section 8.1 lists the questions raised by the spec review, with what the PoC has shown about each. None has been answered or checked against the specifications. Section 8.2 lists decisions that came up while building, with their status."),
  h2("8.1 Open points from the spec review"),
  para("Source: `docs/open-questions/spec-review-questions.md`. A11 is a documentation format question and is omitted.", { size: 18, color: "444444" }),
  table([700, 4100, 4514], ["#", "Question", "What the PoC showed"], [
    ["A1", "Do the COSE_Key rules of 18013-5 §9.1.5.2 (only x, y, crv) apply to the Annex C recipient key?", "The PoC follows them. Multipaz accepted the key."],
    ["A2", "Do the \"device retrieval\" conditions in 18013-5 apply to Annex C?", "The PoC applies them, as the stricter choice, in the mDL data-model rules. Not yet seen on real data."],
    ["A3", "How does `deviceMac` work in Annex C, which has no reader ephemeral key?", "Multipaz used `deviceSignature`, and it verified live. The PoC rejects `deviceMac`. Still open for other wallets."],
    ["A4", "Fetch request data before or after the user's click? Activation lasts \"a few seconds\".", "The example page fetches after the click, in the same handler, and it worked. A slow backend is a risk."],
    ["A5", "Which error does a page see when a request is already in progress?", "Not tested."],
    ["A6", "How binding is the wording on response encryption?", "Annex C responses are always encrypted, so the PoC does not depend on it."],
    ["A7", "Which origin string form does the OID4VP transcript hash?", "OID4VP path not built. For Annex C, the configured origin (scheme, host, port, no trailing slash) matched the wallet's."],
    ["A8", "Must a wallet validate a signed request's signature over the DC API?", "OID4VP path not built."],
    ["A9", "Is `vp_formats_supported` always included, and is `aud` included?", "OID4VP path not built."],
    ["A10", "Which DeviceRequest version when `macKeys` is absent?", "The PoC sends `\"1.0\"`. Multipaz accepted it."],
  ]),
  gap(),
  table([700, 4100, 4514], ["#", "Gap in the specs", "What the PoC did or showed"], [
    ["B1", "May a recipient key be reused across transactions?", "A new key pair per transaction. See the key storage design note."],
    ["B2", "Transaction lifetime for Annex C.", "5 minutes. Our choice."],
    ["B3", "How the backend finds the transaction when a response arrives.", "The page keeps the transaction id and posts it back with the response."],
    ["B4", "\"One of\" or alternative semantics for documents or elements.", "Not defined. The PoC treats a request as \"all of these\"."],
    ["B5", "How the origin reaches the wallet, and which origin in a cross-origin frame.", "The browser supplies it, and Multipaz's matched ours. Cross-origin frames not tested."],
    ["B6", "What happens when decryption fails. Is there an Annex C error object?", "The PoC throws a typed error and uses the transaction up. No wallet-visible error."],
    ["B7", "What to do when requested elements are missing or extra ones arrive.", "Decided: extra ones are rejected, missing ones are reported in `missing`."],
    ["B8", "What the page receives, how failures are reported, what is stored.", "`completeTransaction()` returns a `VerificationResult` or throws a typed error with a code. The example returns that as JSON. What to store is the integrator's decision."],
    ["B9", "How a reader certificate is provisioned and made known to a wallet.", "Not addressed. No `readerAuth` sent."],
    ["B10", "Does the wallet refuse or continue when `readerAuth` fails?", "Not tested. Multipaz released data with no `readerAuth`."],
    ["B11", "Fallback when the API is missing or the protocol is unsupported.", "The example page shows a message if `DigitalCredential` is missing."],
    ["B12", "Default behaviour when the user agent does not support presentation requests.", "Not tested."],
    ["B13", "Exact duration of transient activation.", "Not measured. See A4."],
    ["B14", "Meaning of the `'self'` default allowlist for embedded frames.", "Not addressed. Frames not tested."],
    ["B15", "Retry and recovery after each page-visible error.", "The example page prints the failing check's code and message."],
    ["B16", "Endpoint, format and authentication of the call that hands the response to the backend.", "The example uses an unauthenticated POST from the page. Not suitable for production."],
    ["B17", "Which wallets and browsers support which protocol.", "Only Multipaz on Android was tested."],
    ["B18", "Annex C equivalents of `verifier_info`, an error structure and transaction binding.", "Not addressed."],
    ["B19", "Content of the high-assurance profile appendix.", "Not addressed."],
  ]),
  h2("8.2 Decisions and questions raised while building"),
  para("\"Decided in the PoC\" means the code does something specific, listed in the decision log (D numbers), that someone should confirm.", { size: 18, color: "444444" }),
  table(QUESTION_WIDTHS, ["#", "Question", "Status", "Detail"], [
    ["N1", "Where should the HPKE private key live?", OPEN, "Decryption needs it, so a secret must exist on the server until the response arrives. The PoC stores it in the transaction record. Four options are in `docs/design-notes/recipient-private-key-storage.md`."],
    ["N2", "Which issuers' IACAs does a deployment trust, and how are they distributed?", OPEN, "Trusting an anchor accepts everything that issuer signs. The PoC loads one Multipaz test IACA from a folder. Its fingerprint should be confirmed with the Multipaz maintainers. One early `openssl` run printed a different fingerprint that could not be reproduced, and later checks with both `openssl` and Node agree. The source file also marks the entry `test_only: false`, which is not understood."],
    ["N3", "Are intermediate certificates needed?", DECIDED, "Rejected (D5). The chain shape in 18013-5 Annex B should be confirmed."],
    ["N4", "How is revocation handled?", OPEN, "18013-5 §9.3.3 mentions revocation information. There is no source for it, so nothing is checked."],
    ["N5", "Which DS profile checks apply, and what exactly does the country and state rule require?", DECIDED, "A strict reading is implemented (D6, D7). The clause should be read and the code aligned."],
    ["N6", "What must the DeviceResponse `version` be?", OPEN, "Only checked to be text. The MSO version must be `\"1.0\"` (D8)."],
    ["N7", "Reject or support `deviceMac`? (A3)", DECIDED, "Rejected (D10). Multipaz does not use it. Supporting it needs a reader ephemeral key that Annex C does not define."],
    ["N8", "What to do with a non-empty `DeviceNameSpaces`?", DECIDED, "Rejected until the `KeyAuthorizations` rules are implemented (D10). The real response had it empty."],
    ["N9", "What if requested elements are missing, or extra ones arrive? (B7)", DECIDED, "Extras rejected, missing ones reported (D15)."],
    ["N10", "Should `decryptResponse()` stay public?", RESOLVED, "Removed. Only `completeTransaction()` is public, and it never returns unverified data (D1)."],
    ["N11", "Is 5 minutes right, and should a failed attempt use the transaction up?", DECIDED, "It is used up on any outcome (D4). The 5 minutes is our choice. Abandoned records stay in the in-memory store until restart."],
    ["N12", "What does the verifier return to the page, and what may be kept?", DECIDED, "A `VerificationResult` with a retention flag per element (D16). Logging and storage rules are the integrator's, and need writing down for integrators."],
    ["N13", "Is `readerAuth` required for the wallets we target?", OPEN, "Multipaz did not need it. Other wallets may withhold some elements without it. The trust path for reader certificates is unspecified (B9)."],
    ["N14", "How should invalid input be reported?", DECIDED, "Response failures carry typed codes (D20). Request validation is partly compile-time only, and its errors are plain `Error`s."],
    ["N15", "Which wallets, browsers and OS versions must work?", OPEN, "Only Multipaz on Android was tested. Search results suggested the DC API is on by default from Chrome 141 and needs a flag from Chrome 128. This is unverified. iOS is untested."],
    ["N16", "What does production need?", OPEN, "HTTPS origin configuration, a shared transaction store for multiple instances, authentication on the response endpoint, and framework adapters."],
    ["N17", "When to add the OpenID4VP path, and how much to share?", OPEN, "The mdoc verification (step 7) would be shared between both paths."],
    ["N18", "Should the mDL data-model rules apply to Annex C? (A2)", DECIDED, "Applied (D17). Not yet run on real data. Next live run should request `issuing_country`, `issuing_jurisdiction` and `issue_date`."],
    ["N19", "Are CBOR tags beyond 0, 18, 24 and 1004 needed in element values?", DECIDED, "Rejected (D14). A credential using another tag would be rejected whole."],
    ["N20", "Should the `onDecrypted` diagnostics hook stay?", DECIDED, "It exists for saving fixtures (D19). It receives unverified personal data, so it is documented as not for production logging."],
  ]),
);

// ---------- 9 next steps ----------
add(
  h1("9. Suggested next steps", { pageBreakBefore: true }),
  numbered("Review the 20 decisions in `docs/design-notes/response-verification-decisions.md`, starting with D1, D5, D10, D15 and D17."),
  numbered("Run once more with `issuing_country`, `issuing_jurisdiction` and `issue_date` in the request, to try the data-model rules on real data."),
  numbered("Keep the real response and transcript as a local regression test that is skipped when the files are absent. They hold personal data, so they cannot be committed."),
  numbered("Test a second wallet and a physical device, to see whether other wallets use `deviceMac`, need `readerAuth`, or sign with another algorithm."),
  numbered("Answer N1, N2, N3, N4, N12, N15 and N16, which shape what an integrator has to provide."),
  numbered("For production: framework adapters, a shared transaction store, HTTPS origin configuration, and authentication on the response endpoint."),
  numbered("Decide whether to build `readerAuth` and the OpenID4VP path."),
  h1("Appendix A. Running the PoC"),
  table([3300, 6014], ["Command", "Purpose"], [
    ["`npm install`", "Install dependencies."],
    ["`npm test`", "Run the automated tests."],
    ["`npm run typecheck`", "Typecheck source and tests."],
    ["`npm run example`", "Build, then start the example server on port 3000. It prints which issuer certificates it trusts."],
    ["`PORT`, `PUBLIC_ORIGIN`", "Environment variables for the example server. `PUBLIC_ORIGIN` must match the browser's origin exactly."],
    ["`TRUST_ANCHOR_DIR`", "Folder of trusted issuer certificates (`*.pem`). Default `examples/trust-anchors`. The server will not start with none."],
    ["`CAPTURE_DIR=captures`", "Optional. Saves each decrypted response and its transcript (personal data) for use as a test fixture."],
    ["`adb reverse tcp:3000 tcp:3000`", "For an Android emulator or device, so `http://localhost:3000` reaches the laptop. `adb` is in `~/Library/Android/sdk/platform-tools`."],
    ["`npm install && npm run build` in `docs/poc-summary`", "Rebuild this document. Needs Chrome for the diagrams (`CHROME_PATH` if it is not in the default place)."],
  ]),
  h1("Appendix B. Related documents"),
  bullet("`docs/spec-review/` : the spec review (1.1 to 1.4)."),
  bullet("`docs/open-questions/spec-review-questions.md` : the open questions summarised in 8.1."),
  bullet("`docs/design-notes/response-verification-decisions.md` : the decision log and review guide."),
  bullet("`docs/design-notes/recipient-private-key-storage.md` : options for storing the HPKE private key."),
  bullet("`docs/design-notes/create-transaction-flow.md` : the create transaction flow."),
  bullet("`docs/analysis/device-request/` : the DeviceRequest data model and the readerAuth analysis."),
);

// ---------- document ----------
const doc = new Document({
  creator: "Mobile wallet web verifier team",
  title: "Mobile wallet web verifier: PoC summary",
  description: "Summary of the DC API and ISO 18013-7 Annex C proof of concept",
  styles: {
    default: { document: { run: { font: "Calibri", size: 21 } } },
    paragraphStyles: [
      { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true, run: { size: 32, bold: true, color: BLUE, font: "Calibri" }, paragraph: { spacing: { before: 360, after: 140 }, outlineLevel: 0, keepNext: true } },
      { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true, run: { size: 25, bold: true, color: "2E5597", font: "Calibri" }, paragraph: { spacing: { before: 240, after: 100 }, outlineLevel: 1, keepNext: true } },
    ],
  },
  numbering: {
    config: [
      { reference: "bullets", levels: [{ level: 0, format: LevelFormat.BULLET, text: "\u2022", alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 270 } } } }] },
      { reference: "numbers", levels: [{ level: 0, format: LevelFormat.DECIMAL, text: "%1.", alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 360 } } } }] },
    ],
  },
  sections: [{
    properties: { page: { size: { width: 11906, height: 16838 }, margin: { top: 1296, bottom: 1296, left: 1296, right: 1296 } } },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER, children: [
      new TextRun({ text: "Mobile wallet web verifier PoC summary  |  Page ", size: 16, color: "666666" }),
      new TextRun({ children: [PageNumber.CURRENT], size: 16, color: "666666" }),
      new TextRun({ text: " of ", size: 16, color: "666666" }),
      new TextRun({ children: [PageNumber.TOTAL_PAGES], size: 16, color: "666666" }),
    ] })] }) },
    children,
  }],
});
fs.writeFileSync(OUT, await Packer.toBuffer(doc));
console.log("written", OUT);
