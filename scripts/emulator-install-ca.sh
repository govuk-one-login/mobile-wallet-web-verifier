#!/usr/bin/env bash
# Adds a CA certificate to the system trust store of a running Android emulator.
# Needs an emulator image that allows `adb root` (not a "Google Play" image).
# The change lasts until the emulator cold boots. See docs/android-emulator-setup.md.
#
# Usage: scripts/emulator-install-ca.sh [path/to/ca.pem]   (default: ./zscaler-root-ca.pem)
# Set ANDROID_SERIAL to choose the emulator if more than one is running.
set -euo pipefail

CERT="${1:-zscaler-root-ca.pem}"
[ -f "$CERT" ] || { echo "Certificate not found: $CERT" >&2; exit 1; }

# Android names system CA files by the OLD OpenSSL subject hash (MD5-based).
HASH="$(openssl x509 -in "$CERT" -noout -subject_hash_old)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
openssl x509 -in "$CERT" -out "$TMP/$HASH.0"
echo "Certificate: $(openssl x509 -in "$CERT" -noout -subject)"
echo "File name on device: $HASH.0"

adb root >/dev/null
adb wait-for-device
adb push "$TMP/$HASH.0" "/data/local/tmp/$HASH.0" >/dev/null

adb shell "HASH=$HASH" sh <<'EOF'
set -e
STORE=/system/etc/security/cacerts
if ! mount | grep -q " $STORE type tmpfs"; then
  rm -rf /data/local/tmp/certs
  mkdir -p /data/local/tmp/certs
  cp /apex/com.android.conscrypt/cacerts/* /data/local/tmp/certs/
  mount -t tmpfs tmpfs "$STORE"
  cp /data/local/tmp/certs/* "$STORE/"
fi
cp "/data/local/tmp/$HASH.0" "$STORE/$HASH.0"
chown root:root "$STORE"/*
chmod 644 "$STORE"/*
chcon u:object_r:system_security_cacerts_file:s0 "$STORE"/*

# Bind the store over the conscrypt APEX paths (plain and versioned) in the
# init namespace and the zygote namespaces, so new app processes see it.
for p in 1 $(pidof zygote64 zygote zygote_secondary 2>/dev/null); do
  for d in /apex/com.android.conscrypt/cacerts /apex/com.android.conscrypt@*/cacerts; do
    [ -d "$d" ] || continue
    nsenter --mount=/proc/$p/ns/mnt -- /bin/mount --bind "$STORE" "$d" 2>/dev/null || true
  done
done

if [ -f "/apex/com.android.conscrypt/cacerts/$HASH.0" ]; then
  echo "Installed in the conscrypt store."
else
  echo "Certificate is not visible in /apex/com.android.conscrypt/cacerts" >&2
  exit 1
fi

# Restart the network stack so it re-runs network validation with the new CA.
kill $(pidof com.android.networkstack.process) 2>/dev/null || true
EOF

echo "Waiting for network validation..."
for _ in $(seq 1 20); do
  if adb shell dumpsys connectivity | grep -q "Capabilities: [A-Z_&]*&VALIDATED"; then
    echo "Network is VALIDATED."
    exit 0
  fi
  sleep 3
done
echo "Network did not validate within 60 seconds. Check: adb logcat -d | grep PROBE_HTTPS" >&2
exit 1
