# Design note: response verification, decisions and review guide

Status: built and tested, **not yet reviewed**. The decisions below were made while building, without sign-off. Each one says where to change it. Date: December 2026.

Clause numbers (18013-5, 18013-7) are as summarised in `docs/spec-review/1.3-dc-api-annex-c.md`. The specification text itself was not available, so no clause below was read in full.

## 1. What `Verifier.completeTransaction()` does

It runs steps 6, 5, 7 and 8 on the response the page posts back. It returns data that passed every check, or throws. Nothing unverified is returned. A transaction is used up whatever the outcome.

| Order | Check | Code on failure | File |
|---|---|---|---|
| 1 | The transaction exists, is unused and is not expired | `TransactionNotFoundError`, `TransactionExpiredError` | `transaction/transaction-manager.ts` |
| 2 | Rebuild the transcript from stored values, decrypt (HPKE) | `ResponseDecryptionError` | `response/session-transcript-builder.ts`, `response/response-decryptor.ts` |
| 3 | Parse the DeviceResponse, status is 0, at least one document | `malformed`, `status` | `response/device-response-parser.ts` |
| 4 | DS certificate issued directly by a trusted IACA: signature, key usage, CA flag, dates, country and state | `certificate_malformed`, `certificate_untrusted`, `certificate_invalid` | `trust/certificate-chain-validator.ts` |
| 5 | IssuerAuth signature verifies with the DS key | `issuer_signature_invalid` | `encoding/cose-verify.ts` |
| 6 | MSO is for this docType and `now` is inside its dates | `mso_invalid` | `response/mso.ts` |
| 7 | Every returned element hashes to the digest the issuer signed | `digest_mismatch`, `malformed` | `response/issuer-signed-items.ts` |
| 8 | The device signed this transaction (our transcript) with the key in the MSO | `device_auth_invalid` | `response/device-auth.ts` |
| 9 | Acceptable for the request: nothing extra, mDL data model rules | `policy_violation` | `response/policy-checker.ts` |

Checks 3 to 8 run per document, in this order, and the first failure rejects the whole response. The MSO is only read after its signature has been checked. Orchestration is in `response/device-response-verifier.ts`, and the public entry point is `verifier.ts`.

## 2. Decisions made without sign-off

| # | Decision | Why | Alternative | Open question |
|---|---|---|---|---|
| D1 | The public `decryptResponse()` was removed. Only `completeTransaction()` is public. | It returned unverified bytes, which is easy to misuse. | Keep it, documented as unsafe. | N10 |
| D2 | `trustAnchors` is a required option. | Trusting an issuer is the integrator's decision. | A default list. | N2 |
| D3 | If any document fails, the whole response is rejected. | Fail closed. | Return the documents that passed. | |
| D4 | A transaction is used up on any outcome, including a failed decryption or verification. | Prevents retries and replays. A retry needs a new click. | Allow retry on decryption failure. | N11 |
| D5 | The DS certificate must be issued directly by a trust anchor. Intermediates are rejected. | The mdoc chain is believed to be IACA then DS. Path validation through intermediates is not implemented. | Support chains. | N3 |
| D6 | No revocation check and no check of the DS certificate against the Annex B profile. | No source for revocation information. Profile not read. | | N4, N5 |
| D7 | Both certificates must have exactly one `countryName`, and it must match. `stateOrProvinceName` must match if both have one. | A strict reading of 18013-5 9.3.3. | Allow a missing country. | N5 |
| D8 | The MSO version must be `"1.0"`. Digest algorithms: SHA-256, SHA-384, SHA-512. | Unknown versions fail closed. | | N6 |
| D9 | Signature algorithms: ES256, ES384, ES512 and EdDSA (Ed25519) only. Brainpool and others are rejected. The algorithm must be in the protected header only, and any `crit` header is rejected. | Fail closed on what we do not understand. | Add Brainpool. | |
| D10 | Only `deviceSignature` is accepted. `deviceMac` is rejected, and so are elements signed by the device (a non-empty `DeviceNameSpaces`). | `deviceMac` needs a reader ephemeral key that Annex C does not define. The `KeyAuthorizations` rules are not implemented. | Implement them. | A3, N7, N8 |
| D11 | MSO dates: `now` must be inside `validFrom` to `validUntil`, both ends included. The MSO window is not compared with the certificate window, and `signed` is not checked. | Those comparisons are not confirmed by the supplied text. | Add them if the clause requires. | |
| D12 | MSO dates must be strict RFC 3339 date-times. Text is accepted with or without CBOR tag 0, because the decoder drops tags. | `Date.parse` alone accepts many looser forms. | | |
| D13 | Element digests are computed over the item bytes rebuilt with shortest-form lengths. | The decoder does not keep the original bytes. A wallet that encoded the wrapper differently would be rejected, never accepted wrongly. Multipaz matched. | Keep the raw bytes while decoding. | |
| D14 | Only CBOR tags 0, 18, 24 and 1004 are accepted in anything from a wallet. | Fail closed. A credential with an element using another tag would reject the whole response. | Allow more tags. | |
| D15 | A document or element that was not requested is rejected. One that was requested and not returned is reported in `missing`, not rejected. A document type is accepted only as often as it was requested. | The specs give no rule. Extra data must not slip in, while a user may decline something. | Reject missing ones too. | N9, B7 |
| D16 | Retention flag: an element is marked `intentToRetain` only if every request for it said so. The library keeps nothing itself. | Retention rule in 18013-5 8.3.2.1.2.1. The caller must not store anything else. | | N12 |
| D17 | The mDL rules are applied to `org.iso.18013.5.1.mDL` elements: `issuing_country` equals the DS `countryName`, `issuing_jurisdiction` equals its `stateOrProvinceName` if it has one, `issue_date` is not after the MSO `validFrom` (compared as UTC dates). | From 18013-5 7.2.1. Two of them are written for "device retrieval". They are applied as the stricter choice. | Apply only `issuing_country`. | A2 |
| D18 | Element values are returned as plain objects (text-keyed maps), `Uint8Array` (byte strings), and text for dates. | Easy to use and serialise. | Keep CBOR types. | |
| D19 | `VerifierOptions.onDecrypted` exists for diagnostics. It receives the decrypted response before verification, including when verification then fails. | Needed to save real responses and transcripts as test fixtures. It carries personal data, so it is documented as not for production logging. | Remove it. | |
| D20 | Failures in the response are `DeviceResponseVerificationError` with a `code`. Faults in our own stored data or the integrator's configuration are plain `Error`s. | An HTTP layer can tell a bad response from a bug. | | N14 |

## 3. What has and has not been checked against a real wallet

Real wallet means the Multipaz capture from the test run, with the real Multipaz test IACA.

| | Real wallet | Synthetic only |
|---|---|---|
| Parse and status | Yes | |
| Certificate chain to the IACA | Yes (also rejected after the DS expiry date) | |
| IssuerAuth signature (ES256) | Yes, with a flipped bit rejected | ES384, ES512, EdDSA |
| MSO read, docType, dates | Yes | |
| Element digests (3 elements) | Yes. The wrapper bytes we rebuild matched Multipaz's | |
| DeviceAuth structure | Accepted. It failed only at the signature, using a made-up transcript | |
| **DeviceAuth signature** | **No.** The captured run did not save its transcript | Yes |
| Policy checks, data model rules | No. The requested elements did not include the rule-bound ones | Yes |
| A second wallet, other algorithms, intermediates, several documents | No | Partly |

## 4. Test evidence

- 272 automated tests, and typecheck and build pass.
- **Mutation check.** 33 safety checks were each broken in turn, and the full suite was run. All 33 were caught. The first run caught 26. The six that survived were closed as follows:
  - 3 real test gaps got new tests: the docType bound into DeviceAuth, MSO date formats, and extra members in `deviceAuth`.
  - 3 checks that duplicated another check now have tests that tell them apart, by asserting which message is raised.
- The mutation script was temporary and is not in the repository.
- The synthetic wallet in the tests is built from the same reading of the spec as the code. It cannot catch a shared misreading. The real Multipaz run is what covers that, and it is complete only for the rows marked Yes above.

## 5. Not implemented

- Intermediate certificates, revocation, the DS certificate profile check.
- `deviceMac`, device-signed elements and `KeyAuthorizations`.
- `readerAuth` (optional in Annex C).
- Algorithms beyond ES256, ES384, ES512 and Ed25519.
- The OpenID4VP path (spec review 1.4).

## 6. Suggested review order

1. `src/verifier.ts`: the public surface and what it promises.
2. `src/response/device-response-verifier.ts`: the order of checks.
3. `src/trust/certificate-chain-validator.ts` and `src/encoding/cose-verify.ts`: the cryptographic core.
4. `src/response/mso.ts`, `issuer-signed-items.ts`, `device-auth.ts`.
5. `src/response/policy-checker.ts`: the decisions D15 to D17.
6. `examples/server.mjs`: how a service uses it.

## 7. Finishing the real-wallet check

1. Start the example with capture on: `CAPTURE_DIR=captures npm run example`. It trusts the Multipaz test IACA in `examples/trust-anchors`.
2. Open the page, click "Request mDL" and approve in the wallet.
3. The page shows `VERIFIED` or `NOT VERIFIED` with a code. A rejection names the failing check.
4. The server saves `<id>.cbor` and `<id>.transcript.cbor` in `captures/`. They contain personal data. They are git-ignored, so delete them when done.

If it is verified, DeviceAuth is confirmed against a real wallet, and the capture can become a regression fixture. If it is rejected, the code says where, and the two saved files are enough to find out why.

## 8. Documents that are out of date

`docs/poc-summary.docx` predates this work. It still describes certificate chain checking as untested and verification as mostly unbuilt.
