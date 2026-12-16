# Design note — storing the HPKE recipient private key

Status: open, to revisit. No decision has been made. The code currently uses option A.

## Background

For Annex C (`org-iso-mdoc`), step 1 creates a P-256 key pair. The public half goes into `EncryptionInfo` (step 2) and is sent to the wallet. The wallet encrypts its response to it. The private half (`skR`) is needed to decrypt the response (step 5, 18013-7 §C.4 Table C.3). Some secret has to exist on the server when the response arrives. The open question is how and where it is held.

## Current behaviour (option A)

- `TransactionManager.create` generates a fresh key pair per transaction.
- The private key is saved as a JWK inside the `Transaction` record, through the `TransactionStore`.
- `TransactionStore.consume` returns the record and deletes it, so the key is removed once the transaction is used.
- The record has a 5 minute expiry, checked in `TransactionManager.consume`. The in-memory store does not delete expired records, so abandoned transactions keep their key until the process restarts. A real store should expire records itself.

## Options

| Option | How it works | Trade-off |
|---|---|---|
| A. Store it in the record (current) | A fresh key pair per transaction, saved with the record, deleted on `consume`. | Simplest. A fresh key per transaction limits the effect of one leak. The store becomes sensitive and holds the key for up to the TTL. |
| B. Encrypt it before storing | Encrypt the private key with a master key from a KMS or secret manager, and decrypt it on `consume`. | Same flow as A, but a leaked database dump does not expose usable keys. Adds a dependency on the master key. |
| C. Derive it, do not store it | Compute the key pair from a master secret and the transaction id (for example with HKDF). | No per-transaction secret at rest. Needs care to produce a valid P-256 scalar. The master secret becomes very high value. |
| D. One long-lived key | One recipient key pair held in a KMS, HSM or secret store, reused for every transaction. | Simplest key management. One leak affects every transaction. Loses per-transaction isolation. Not confirmed that a KMS can perform the HPKE open. |

## What the spec says

Nothing that settles it.

- Whether a recipient key may be reused across transactions is not specified. 18013-7 §C.2 requires only a new nonce per transaction. (Open questions B1.)
- 18013-5 §E.8.3 says ephemeral keys should be destroyed after use. It is informative and written for device retrieval. Annex C does not call the recipient key ephemeral. (Open questions B1.)
- Transaction lifetime for Annex C is not specified. (Open questions B2.)

## Points to settle

1. Is key reuse (option D) acceptable for this verifier, or must keys be per transaction?
2. Should the library offer a hook for encrypting the private key, or leave that to each `TransactionStore` implementation? `Transaction` currently holds the key as a plain JWK, and the store only sees the whole record, so option B would need a library hook or store-side handling.
3. Should the `TransactionStore` doc comment make "protect the private key at rest" an explicit requirement for implementers?
4. Should records expire in the store itself (for example a TTL in Redis), and should the in-memory store sweep expired records?

## Suggested default

Keep option A with short-lived records. State in the `TransactionStore` contract that implementations must protect the private key at rest, so integrators can add option B inside their own store. Revisit the others if a deployment needs them.

## Related

- `docs/open-questions/spec-review-questions.md`, items B1 and B2.
- `docs/spec-review/1.3-dc-api-annex-c.md`, step 1.
