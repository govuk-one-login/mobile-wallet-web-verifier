# Running the demo on an Android emulator

The demo is a small web page and server. You click a button, the page asks your wallet for an mDL through the Digital Credentials API, and the server checks what comes back and tells you whether it passed.

How much of this has been checked: the steps below are written from the run that worked (a Multipaz wallet on Android, against this server). Anything marked **(check)** was not verified here, and you may need to adjust it for your setup.

## 1. What you need

- Node 22 or newer, and `npm`.
- Android Studio, with an emulator.
- Google Chrome on the emulator.
- A wallet app on the emulator that holds an mDL. The demo was run with the [Multipaz Wallet Dev](https://apps.multipaz.org/).

## 2. Set up the emulator and the wallet

**The emulator.** Create one in Android Studio's Device Manager using an image with the **Google Play** logo. The Digital Credentials API goes through Google Play services, so an image without Play may not work **(check)**. Sign in to a Google account, then update Google Play services and Chrome from the Play Store.

**Chrome.** The API is on by default from Chrome 141, according to Chrome's announcements. Older versions, back to 128, need the flag `chrome://flags#web-identity-digital-credentials` **(check)**. You can see your version at `chrome://version`.

**The wallet.** The demo was run with **Multipaz Wallet Dev**. Download its APK from <https://apps.multipaz.org/> ("Download Multipaz Wallet Dev APK for Android") in the emulator's browser, or download it on your laptop and install it with `adb install <file>.apk`.
- Use the Dev wallet, not the regular "Multipaz Wallet". That page says the regular one requires the device to be in a GREEN integrity state, which an emulator is unlikely to pass. It says the Dev one can be installed on devices with an unlocked bootloader.
- Open the app and add a credential from inside it. That is all that was done for the demo run, with no other set-up. The credential that worked was an mDL issued under the Multipaz test issuer (`Multipaz TEST IACA`). The demo asks for an mDL (`org.iso.18013.5.1.mDL`), so make sure the credential you add is one.

**Which issuer the credential comes from matters.** The demo only accepts credentials issued under the certificates in `examples/trust-anchors/`, which holds the Multipaz test issuer's certificate. A credential from a different issuer is rejected as `certificate_untrusted`. See Troubleshooting.

## 3. Put `adb` on your PATH

`adb` comes with Android Studio, but it is usually not on your PATH. On macOS it is at `~/Library/Android/sdk/platform-tools`:

```
export PATH="$PATH:$HOME/Library/Android/sdk/platform-tools"
adb devices
```

`adb devices` should list your emulator, for example `emulator-5554   device`. To make the change permanent, add the `export` line to `~/.zshrc`.

## 4. Start the demo server

From the repository root, with the emulator already running:

```
npm install
npm run example
```

The server builds the library, then prints which issuer certificates it trusts:

```
Trusting 1 issuer certificate(s) from .../examples/trust-anchors:
  multipaz-test-iaca.pem: C=US, ST=MA, CN=Multipaz TEST IACA  sha256 07:5C:66:AF:...
Listening on port 3000
Open http://localhost:3000 in the browser (transactions are issued for this origin)
```

Leave it running. The server will not start if the trust anchor folder has no `.pem` files.

## 5. Connect the emulator to your laptop

On the emulator, `localhost` means the emulator itself, not your laptop. This forwards the emulator's port 3000 to your laptop's:

```
adb reverse tcp:3000 tcp:3000
```

You can check it with `adb reverse --list`. The forwarding is lost when the emulator or the adb server restarts, so run it again after a restart.

## 6. Run it

1. In Chrome **on the emulator**, open `http://localhost:3000`.
2. Tap **Request mDL**. The page asks for the family name, given name and birth date.
3. Your wallet should show a request. Approve it.
4. The page shows the result, and so does the server's terminal.

| Result | Meaning |
|---|---|
| `VERIFIED: every check passed` | The response was decrypted, the issuer was trusted, every signature and digest matched, and the device signed this transaction. The page lists what was shared. |
| `NOT VERIFIED: <code>` | Something failed. The code says which check. See below. |

The server's terminal also prints `VERIFIED response for ...` or `REJECTED response for ...: <code>: <reason>`.

## 7. Troubleshooting

| What you see | Likely cause |
|---|---|
| The page says "This browser does not support the Digital Credentials API." | Chrome is too old or the flag is off. Check `chrome://version`. |
| The page can't load, or says "Start failed" | The server isn't running, or `adb reverse` hasn't been run (or was lost after a restart). |
| The wallet doesn't appear | The wallet may not have registered its credentials with Android, or Google Play services is missing or old. Re-add the test credential in the app, and update Play services **(check)**. |
| `decryption_failed` | Usually the origin. The wallet used a different origin than the server expects, so the response can't be decrypted. Open the page at exactly `http://localhost:3000`. If you serve it elsewhere, set `PUBLIC_ORIGIN` to the exact address, with no trailing slash. It can also mean the response belongs to a different transaction. |
| `certificate_untrusted` | The credential was issued by an issuer that isn't in `examples/trust-anchors/`. Put that issuer's certificate (PEM) in the folder, or set `TRUST_ANCHOR_DIR`, then restart. Only add certificates you actually intend to trust. |
| `certificate_invalid` | The issuer is trusted, but a certificate has expired or is not valid yet. Check the emulator's date and time as well. |
| `mso_invalid` | The credential is expired, not valid yet, or is for another document type. Check the emulator's clock. |
| `digest_mismatch` | A returned element doesn't match what the issuer signed. If the data is genuine, this may mean the wallet encodes something differently, so report it. |
| `device_auth_invalid` | The device signature didn't verify for this transaction. |
| `policy_violation` | The wallet returned something we didn't ask for. |
| `unknown_transaction` or `expired_transaction` | The transaction was already used or has expired (5 minutes). Every failed attempt also uses it up, so click the button again. |

The full list of codes and what each check does is in [design-notes/response-verification-decisions.md](design-notes/response-verification-decisions.md).

## 8. Options

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3000` | The port the server listens on. |
| `PUBLIC_ORIGIN` | `http://localhost:<PORT>` | The origin the browser uses. It must match exactly: scheme, host and port, no trailing slash. |
| `TRUST_ANCHOR_DIR` | `examples/trust-anchors` | Folder of trusted issuer certificates (`*.pem`). |
| `CAPTURE_DIR` | not set | If set, each decrypted response and its transcript are saved there. **They contain personal data**, even from a test credential. The `captures/` folder is git-ignored. Delete the files when you're done. |

The demo is for trying the library, not for production. Its routes aren't authenticated, and it logs the values the wallet returns.

## 9. Related

- [design-notes/response-verification-decisions.md](design-notes/response-verification-decisions.md): what is checked, and why.
- [design-notes/create-transaction-flow.md](design-notes/create-transaction-flow.md): how a transaction starts.
- [poc-summary-v2.docx](poc-summary-v2.docx): a summary of the proof of concept.
