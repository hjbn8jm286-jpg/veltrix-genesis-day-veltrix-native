#!/usr/bin/env bash
# Generate ephemeral synthetic X.509 test certificates and PKCS#8 keys in crates/tls/testdata/
# Never committed to git (crates/tls/testdata/.gitignore excludes *.der and *.pem).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="$ROOT/crates/tls/testdata"
FORCE="${1:-}"
mkdir -p "$DIR"

if [ "$FORCE" != "--force" ] && \
   [ -f "$DIR/ca_ed25519.der" ] && \
   [ -f "$DIR/srv_ed25519.der" ] && [ -f "$DIR/srv_ed25519.key.der" ] && \
   [ -f "$DIR/ca_p256.der" ] && \
   [ -f "$DIR/srv_p256.der" ] && [ -f "$DIR/srv_p256.key.der" ] && \
   [ -f "$DIR/wronghost.der" ] && [ -f "$DIR/wronghost.key.der" ] && \
   [ -f "$DIR/rogue.der" ] && [ -f "$DIR/rogue.key.der" ] && \
   [ -f "$DIR/expired.der" ] && [ -f "$DIR/expired.key.der" ]; then
    exit 0
fi

OPENSSL_BIN="$(command -v openssl)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/veltrix-tls-certs.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/ca.ext" <<'EOF'
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
EOF

cat > "$TMP/srv.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:vos-peer.local,DNS:localhost,IP:127.0.0.1,IP:10.0.2.2,IP:10.0.2.15,IP:10.0.2.16,IP:10.9.0.1,IP:10.9.0.2
EOF

cat > "$TMP/wrong.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:evil-impostor.local
EOF

# 1. Ed25519 Test CA + Server (valid 2026-12-01..2027-12-31)
"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$TMP/ca_ed.key.pem"
"$OPENSSL_BIN" req -new -key "$TMP/ca_ed.key.pem" -subj "/CN=Veltrix Test Root CA" -out "$TMP/ca_ed.csr"
"$OPENSSL_BIN" x509 -req -in "$TMP/ca_ed.csr" -signkey "$TMP/ca_ed.key.pem" \
    -not_before 20261201000000Z -not_after 20361201000000Z -set_serial 1 \
    -extfile "$TMP/ca.ext" -out "$TMP/ca_ed.crt.pem"
"$OPENSSL_BIN" x509 -in "$TMP/ca_ed.crt.pem" -outform DER -out "$DIR/ca_ed25519.der"

"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$TMP/srv_ed.key.pem"
"$OPENSSL_BIN" pkcs8 -topk8 -nocrypt -in "$TMP/srv_ed.key.pem" -outform DER -out "$DIR/srv_ed25519.key.der"
"$OPENSSL_BIN" req -new -key "$TMP/srv_ed.key.pem" -subj "/CN=vos-peer.local" -out "$TMP/srv_ed.csr"
"$OPENSSL_BIN" x509 -req -in "$TMP/srv_ed.csr" -CA "$TMP/ca_ed.crt.pem" -CAkey "$TMP/ca_ed.key.pem" \
    -not_before 20261201000000Z -not_after 20271231000000Z -set_serial 2 \
    -extfile "$TMP/srv.ext" -outform DER -out "$DIR/srv_ed25519.der"

# 2. Wrong-hostname cert signed by trusted Ed25519 CA
"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$TMP/wrong.key.pem"
"$OPENSSL_BIN" pkcs8 -topk8 -nocrypt -in "$TMP/wrong.key.pem" -outform DER -out "$DIR/wronghost.key.der"
"$OPENSSL_BIN" req -new -key "$TMP/wrong.key.pem" -subj "/CN=evil-impostor.local" -out "$TMP/wrong.csr"
"$OPENSSL_BIN" x509 -req -in "$TMP/wrong.csr" -CA "$TMP/ca_ed.crt.pem" -CAkey "$TMP/ca_ed.key.pem" \
    -not_before 20261201000000Z -not_after 20271231000000Z -set_serial 3 \
    -extfile "$TMP/wrong.ext" -outform DER -out "$DIR/wronghost.der"

# 3. Expired cert signed by trusted Ed25519 CA (2024-01-01..2025-01-01)
"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$TMP/exp.key.pem"
"$OPENSSL_BIN" pkcs8 -topk8 -nocrypt -in "$TMP/exp.key.pem" -outform DER -out "$DIR/expired.key.der"
"$OPENSSL_BIN" req -new -key "$TMP/exp.key.pem" -subj "/CN=vos-peer.local" -out "$TMP/exp.csr"
"$OPENSSL_BIN" x509 -req -in "$TMP/exp.csr" -CA "$TMP/ca_ed.crt.pem" -CAkey "$TMP/ca_ed.key.pem" \
    -not_before 20240101000000Z -not_after 20250101000000Z -set_serial 4 \
    -extfile "$TMP/srv.ext" -outform DER -out "$DIR/expired.der"

# 4. Rogue untrusted CA + leaf cert
"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$TMP/rogue_ca.key.pem"
"$OPENSSL_BIN" req -new -key "$TMP/rogue_ca.key.pem" -subj "/CN=Rogue Untrusted CA" -out "$TMP/rogue_ca.csr"
"$OPENSSL_BIN" x509 -req -in "$TMP/rogue_ca.csr" -signkey "$TMP/rogue_ca.key.pem" \
    -not_before 20261201000000Z -not_after 20361201000000Z -set_serial 5 \
    -extfile "$TMP/ca.ext" -out "$TMP/rogue_ca.crt.pem"

"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$TMP/rogue.key.pem"
"$OPENSSL_BIN" pkcs8 -topk8 -nocrypt -in "$TMP/rogue.key.pem" -outform DER -out "$DIR/rogue.key.der"
"$OPENSSL_BIN" req -new -key "$TMP/rogue.key.pem" -subj "/CN=vos-peer.local" -out "$TMP/rogue.csr"
"$OPENSSL_BIN" x509 -req -in "$TMP/rogue.csr" -CA "$TMP/rogue_ca.crt.pem" -CAkey "$TMP/rogue_ca.key.pem" \
    -not_before 20261201000000Z -not_after 20271231000000Z -set_serial 6 \
    -extfile "$TMP/srv.ext" -outform DER -out "$DIR/rogue.der"

# 5. ECDSA P-256 CA + Server
"$OPENSSL_BIN" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$TMP/ca_p256.key.pem"
"$OPENSSL_BIN" req -new -key "$TMP/ca_p256.key.pem" -subj "/CN=Veltrix Test P256 Root CA" -out "$TMP/ca_p256.csr"
"$OPENSSL_BIN" x509 -req -in "$TMP/ca_p256.csr" -signkey "$TMP/ca_p256.key.pem" \
    -not_before 20261201000000Z -not_after 20361201000000Z -set_serial 7 \
    -extfile "$TMP/ca.ext" -out "$TMP/ca_p256.crt.pem"
"$OPENSSL_BIN" x509 -in "$TMP/ca_p256.crt.pem" -outform DER -out "$DIR/ca_p256.der"

"$OPENSSL_BIN" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$TMP/srv_p256.key.pem"
"$OPENSSL_BIN" pkcs8 -topk8 -nocrypt -in "$TMP/srv_p256.key.pem" -outform DER -out "$DIR/srv_p256.key.der"
"$OPENSSL_BIN" req -new -key "$TMP/srv_p256.key.pem" -subj "/CN=vos-peer.local" -out "$TMP/srv_p256.csr"
"$OPENSSL_BIN" x509 -req -in "$TMP/srv_p256.csr" -CA "$TMP/ca_p256.crt.pem" -CAkey "$TMP/ca_p256.key.pem" \
    -not_before 20261201000000Z -not_after 20271231000000Z -set_serial 8 \
    -extfile "$TMP/srv.ext" -outform DER -out "$DIR/srv_p256.der"
