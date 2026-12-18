# Running the Multipaz wallet on an Android emulator behind Zscaler

This note covers running the Multipaz dev wallet (`org.multipaz.wallet.android.dev`) on an API 37 emulator on a machine where Zscaler inspects TLS traffic.

## Symptom

The wallet can't connect to its backend (`https://dev.wallet.multipaz.org`). Logcat for the wallet shows:

```
java.lang.IllegalStateException: Error creating key
Caused by: java.security.ProviderException: Failed to generate key pair.
Caused by: android.security.KeyStoreException: ... Trying to get attestation key from RKPD.
  GetKeyCallback failed: ERROR_PENDING_INTERNET_CONNECTIVITY "No network detected."
```

Check with:

```sh
adb logcat -d --pid=$(adb shell pidof org.multipaz.wallet.android.dev) | grep -A20 "Error creating key"
```

## Cause

1. The wallet creates a hardware-backed key with attestation. On API 37, keystore gets the attestation key from RKPD (Remote Key Provisioning, `com.google.android.rkpdapp`), which downloads certificates from Google.
2. RKPD only runs on a network that Android has marked `VALIDATED`.
3. Zscaler replaces the TLS certificates for Google's sites with its own, signed by "Zscaler Root CA". The emulator doesn't trust that CA. Android's HTTPS validation probe fails with `Trust anchor for certification path not found`, so the network stays at `PARTIAL_CONNECTIVITY`.

You can see this with:

```sh
adb shell dumpsys connectivity | grep -oE "PARTIAL_CONNECTIVITY|&VALIDATED" | head -1
adb logcat -d | grep PROBE_HTTPS | tail -1
```

Installing the CA through Settings doesn't help. That puts it in the user store, and the network stack and RKPD only trust the system store.

## Fix

The Zscaler root CA has to go into the emulator's system CA store.

### 1. Create a suitable emulator

Use an API 37 image that allows `adb root`. "Google Play" images don't allow it, so use a "Google APIs" image. The current AVD is `cinnamon_bun_sans_play`. Check it with:

```sh
adb root   # must print "restarting adbd as root", not "cannot run as root in production builds"
```

### 2. Get the Zscaler root CA

Export "Zscaler Root CA" from Keychain Access as PEM and save it as `zscaler-root-ca.pem` in the repo root. Don't commit it. Check it's the right certificate by comparing it with the top of the chain Zscaler serves:

```sh
echo | openssl s_client -connect www.google.com:443 -servername www.google.com -CAfile zscaler-root-ca.pem 2>/dev/null | grep "Verify return code"
# Verify return code: 0 (ok)
```

### 3. Install it on the emulator

With the emulator running:

```sh
scripts/emulator-install-ca.sh zscaler-root-ca.pem
```

The script:

1. Names the certificate file by the old OpenSSL subject hash (`openssl x509 -subject_hash_old`), which is the name Android looks up. For Zscaler Root CA this is `711d79cc.0`. A file named by the current hash (`9d934b85.0`) is ignored.
2. Copies the existing system CAs and the new one into a tmpfs mounted over `/system/etc/security/cacerts`.
3. Bind-mounts that directory over `/apex/com.android.conscrypt/cacerts` and the versioned `/apex/com.android.conscrypt@<version>/cacerts`. It does this in the init namespace and the zygote namespaces, so new app processes see it.
4. Restarts `com.android.networkstack.process` so network validation runs again.
5. Waits until the network is `VALIDATED`.

### 4. Start the wallet

```sh
adb shell am force-stop org.multipaz.wallet.android.dev
adb shell monkey -p org.multipaz.wallet.android.dev -c android.intent.category.LAUNCHER 1
```

The wallet logs `Using wallet backend URL https://dev.wallet.multipaz.org`, and the `Error creating key` exception no longer appears.

## Persistence and the snapshot

The mounts live in memory, so a cold boot removes them. Re-run step 3 after a cold boot.

A snapshot called `multipaz-zscaler-ca` was saved with the CA installed, the network validated and the wallet installed. To start from it:

```sh
emulator -avd cinnamon_bun_sans_play -snapshot multipaz-zscaler-ca
```

Or, with the emulator already running:

```sh
adb emu avd snapshot load multipaz-zscaler-ca
```

To save a new snapshot after more setup (for example, after provisioning a credential):

```sh
adb emu avd snapshot save <name>
adb emu avd snapshot list
```

After loading a snapshot, check the network is still validated:

```sh
adb shell dumpsys connectivity | grep -c "&VALIDATED"   # should be greater than 0
```

If it isn't, run `scripts/emulator-install-ca.sh` again.
