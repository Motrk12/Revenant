#!/usr/bin/env bash
# Generates the local PKI for mTLS plus the Ed25519 command-signing keypair.
# Output goes to infra/certs/ (gitignored). Re-running reuses the existing CA and signing key and
# re-issues the leaf certs; set FORCE=1 to regenerate everything (all certs must then be redeployed).
#
#   BACKEND_HOSTS  SANs for the backend server cert (add the management server's LAN IP before deploying),
#                  default "DNS:localhost,DNS:vault,IP:127.0.0.1". The vault serves TLS with this
#                  same certificate; "vault" is its name inside the Docker network.
#   AGENT_ID       CN of the agent client cert, default "agent-pc01"
#   DAYS           leaf cert validity in days, default 397
set -euo pipefail
# Git Bash on Windows: stop MSYS rewriting "/CN=..." into a file path, and hand the (native Windows)
# openssl binary Windows-style paths via `pwd -W`, since automatic path conversion is now off.
export MSYS_NO_PATHCONV=1

BACKEND_HOSTS="${BACKEND_HOSTS:-DNS:localhost,DNS:vault,IP:127.0.0.1}"
AGENT_ID="${AGENT_ID:-agent-pc01}"
DAYS="${DAYS:-397}"
OUT="$(cd "$(dirname "$0")/.." && (pwd -W 2>/dev/null || pwd))/certs"

if [[ "${FORCE:-0}" == "1" ]]; then
  rm -rf "$OUT"
fi
mkdir -p "$OUT/ca" "$OUT/backend" "$OUT/agent" "$OUT/signing"
umask 077

if [[ ! -f "$OUT/ca/ca.key" ]]; then
  echo "==> creating local CA"
  openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$OUT/ca/ca.key" -out "$OUT/ca/ca.crt" -days 3650 \
    -subj "/CN=Revenant Local CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
fi

# issue <name> <dir> <subject> <extensions>
issue() {
  local name="$1" dir="$2" subject="$3" ext="$4"
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$dir/$name.key" -out "$dir/$name.csr" -subj "$subject"
  printf '%b\n' "$ext" > "$dir/$name.ext"
  openssl x509 -req -in "$dir/$name.csr" -CA "$OUT/ca/ca.crt" -CAkey "$OUT/ca/ca.key" \
    -CAcreateserial -out "$dir/$name.crt" -days "$DAYS" -sha256 -extfile "$dir/$name.ext"
  rm -f "$dir/$name.csr" "$dir/$name.ext"
}

echo "==> issuing backend server cert ($BACKEND_HOSTS)"
issue backend "$OUT/backend" "/CN=revenant-backend" \
  "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=$BACKEND_HOSTS"

echo "==> issuing agent client cert (CN=$AGENT_ID)"
issue agent "$OUT/agent" "/CN=$AGENT_ID" \
  "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth"
cp "$OUT/ca/ca.crt" "$OUT/agent/ca.crt"

# The agent is .NET and loads its client certificate with X509Certificate2(path, password), which
# needs a PKCS#12 bundle — it cannot read a PEM cert plus a separate key file. Without this the
# agent starts, finds no certificate, and is refused by the mTLS handshake with no obvious cause.
# Password-less on purpose: a password here would have to be deployed beside the file it protects.
echo "==> bundling agent.pfx for the .NET agent"
openssl pkcs12 -export -inkey "$OUT/agent/agent.key" -in "$OUT/agent/agent.crt"   -certfile "$OUT/ca/ca.crt" -name "$AGENT_ID" -passout pass: -out "$OUT/agent/agent.pfx"

if [[ ! -f "$OUT/signing/command-signing.key" ]]; then
  echo "==> creating Ed25519 command-signing keypair"
  openssl genpkey -algorithm ed25519 -out "$OUT/signing/command-signing.key"
fi
openssl pkey -in "$OUT/signing/command-signing.key" -pubout -out "$OUT/agent/command-signing.pub"

cat <<EOF

Done. Output in $OUT
  server only : ca/ca.key  backend/backend.key  signing/command-signing.key
  copy to PC  : agent/agent.pfx  agent/ca.crt  agent/command-signing.pub

  The PC needs agent.pfx (not the .crt/.key pair) and must NEVER receive ca.key,
  command-signing.key, or the vault's backend token. See docs/two-machine-setup.md.
EOF
