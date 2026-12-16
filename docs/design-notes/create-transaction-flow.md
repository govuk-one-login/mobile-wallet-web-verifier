# Create transaction flow (Annex C, steps 1 to 4)

Describes what the code does today when a transaction is created, from the click on the verifier page to the call to the DC API. It follows `Verifier.createTransaction` in `src/verifier.ts`. Step numbers refer to `docs/spec-review/1.3-dc-api-annex-c.md`.

Response handling (steps 5 to 9) is not built yet and is not covered here.

## Sequence

```mermaid
sequenceDiagram
  participant P as Verifier page
  participant S as Example server
  participant V as Verifier
  participant D as DeviceRequestBuilder
  participant M as TransactionManager
  participant E as EncryptionInfoBuilder
  participant T as TransactionStore
  participant B as Browser (DC API)

  P->>S: POST /transactions
  S->>V: createTransaction(mdlRequest)

  V->>D: build(request)
  Note over D: Step 3. Rejects empty requests before anything is stored.<br/>Version "1.0", itemsRequest wrapped as #6.24(bstr),<br/>CBOR then base64url
  D-->>V: deviceRequest (string)

  V->>M: create({ origin })
  Note over M: Step 1. 32-byte nonce, P-256 key pair (JWK),<br/>UUID id, expiresAt = now + 5 min
  M->>T: save(transaction)
  Note over T: First save. No encryptionInfo or deviceRequest yet
  M-->>V: transaction

  V->>E: build(nonce, recipientPublicKey)
  Note over E: Step 2. ["dcapi", { nonce, COSE_Key }]<br/>CBOR then base64url
  E-->>V: encryptionInfo (string)

  V->>T: save({ ...transaction, encryptionInfo, deviceRequest })
  Note over T: Second save (upsert). The full record stays on the server,<br/>including the private key, origin and expiry

  V-->>S: { transactionId, deviceRequest, encryptionInfo }
  S-->>P: 201 + the same three values

  Note over P: The page keeps transactionId.<br/>Only deviceRequest and encryptionInfo go to the wallet.
  P->>B: navigator.credentials.get(protocol "org-iso-mdoc",<br/>data { deviceRequest, encryptionInfo })
  Note over B: Step 4. Needs a user click.<br/>The browser passes the origin to the wallet itself
```

## What is stored and what leaves the server

```mermaid
flowchart LR
  subgraph Server["Stored on the server (Transaction record)"]
    id[id]
    nonce[nonce]
    priv[recipientPrivateKey]
    pub[recipientPublicKey]
    origin[origin]
    exp[createdAt / expiresAt]
    ei[encryptionInfo string]
    dr[deviceRequest string]
  end

  subgraph Sent["Returned to the page"]
    tid[transactionId]
    dr2[deviceRequest]
    ei2[encryptionInfo]
  end

  id --> tid
  dr --> dr2
  ei --> ei2
  nonce -. inside .-> ei
  pub -. inside .-> ei

  ei2 --> W[Wallet via DC API]
  dr2 --> W
  tid -. kept by the page, not sent to the wallet .-> Page[Verifier page]

  priv:::secret
  classDef secret fill:#fdd,stroke:#c00
```

## Notes

- The `DeviceRequest` is built first, so an invalid request is rejected before any transaction is stored.
- The record is saved twice with the same `id`, so `TransactionStore.save` must be an upsert. If the second save fails, a record without the two strings remains until the store expires it.
- The private key, origin and expiry never leave the server. The wallet gets the origin from the browser, not from us.
- The page sends back only the `transactionId` and the wallet's response. The server looks up everything else from the stored record.
- The in-memory store does not remove expired records. See `recipient-private-key-storage.md`.

## Related

- `recipient-private-key-storage.md`
- `docs/spec-review/1.3-dc-api-annex-c.md`, steps 1 to 4
- `docs/analysis/device-request/1.0-device-request-data-model.md`
