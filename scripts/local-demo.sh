#!/usr/bin/env bash
# ARES-EDGE live local demo: dev PKI + keys via ares-acc, ares-edge in the
# background, one HITL-approved ares-cli -dispatch, offline evidence
# verification and export. Local-only; non-production material.
set -euo pipefail

ROOT="$(pwd)"
WORK="${ROOT}/.local-demo"
PORT="${ARES_DEMO_PORT:-7911}"

echo "==> [NON-PRODUCTION] building binaries"
mkdir -p "${WORK}/keys" "${WORK}/approvals"
go build -o "${WORK}/ares-acc" ./cmd/ares-acc
go build -o "${WORK}/ares-cli" ./cmd/ares-cli
go build -o "${WORK}/ares-edge" ./cmd/ares-edge

echo "==> [NON-PRODUCTION] provisioning dev PKI and keys"
"${WORK}/ares-acc" dev-pki -out-dir "${WORK}/pki"
"${WORK}/ares-acc" keygen -out-priv "${WORK}/keys/operator.pem" -out-pub "${WORK}/keys/operator.pub"
"${WORK}/ares-acc" keygen -out-priv "${WORK}/keys/approver.pem" -out-pub "${WORK}/keys/approver.pub"
cat > "${WORK}/profile.json" <<'EOF'
{"allowed_capabilities": ["dns"], "max_requests_per_sec": 100}
EOF

echo "==> starting ares-edge on 127.0.0.1:${PORT}"
"${WORK}/ares-edge" -listen "127.0.0.1:${PORT}" -server-id edge-demo \
  -ca-file "${WORK}/pki/ca.pem" \
  -cert-file "${WORK}/pki/server-cert.pem" \
  -key-file "${WORK}/pki/server-key.pem" \
  -allowed-caps dns \
  -issuer-pubkey-file "operator-key-1=${WORK}/keys/operator.pub" > "${WORK}/edge.log" 2>&1 &
EDGE_PID=$!
cleanup() {
  kill "${EDGE_PID}" 2>/dev/null || true
  wait "${EDGE_PID}" 2>/dev/null || true
}
trap cleanup EXIT

for _ in $(seq 1 50); do
  grep -q "serving on" "${WORK}/edge.log" 2>/dev/null && break
  kill -0 "${EDGE_PID}" 2>/dev/null || { echo "ares-edge exited early:"; cat "${WORK}/edge.log"; exit 1; }
  sleep 0.1
done
grep -q "serving on" "${WORK}/edge.log" || { echo "ares-edge never announced its address:"; cat "${WORK}/edge.log"; exit 1; }

echo "==> signing ARES-ACC HITL approval"
"${WORK}/ares-acc" approve -key-file "${WORK}/keys/approver.pem" \
  -approver-key-id acc-approver-1 -approval-id appr-001 \
  -intent-id intent-demo -scope-id scope-demo -cap dns \
  -execution-id exec-demo -ttl-seconds 600 \
  -out "${WORK}/approvals/appr-001.json"

echo "==> dispatching with HITL approval and evidence recording"
"${WORK}/ares-cli" -config "${WORK}/profile.json" \
  -key-file "${WORK}/keys/operator.pem" -issuer-key-id operator-key-1 \
  -cap dns -target localhost -allow-targets localhost -ttl-seconds 600 \
  -scope-id scope-demo -intent-id intent-demo -execution-id exec-demo \
  -hitl dns \
  -hitl-approval "${WORK}/approvals/appr-001.json" \
  -hitl-pubkey-file "${WORK}/keys/approver.pub" \
  -dispatch \
  -pipe-addr "127.0.0.1:${PORT}" -pipe-server-name localhost \
  -pipe-ca-file "${WORK}/pki/ca.pem" \
  -pipe-cert-file "${WORK}/pki/client-cert.pem" \
  -pipe-key-file "${WORK}/pki/client-key.pem" \
  -pipe-client-id planner-demo \
  -reverify -verify-evidence -evidence-dir "${WORK}/evidence"

echo "==> offline evidence verification and export"
"${WORK}/ares-cli" -verify-evidence-dir "${WORK}/evidence"
"${WORK}/ares-cli" -verify-evidence-dir "${WORK}/evidence" -export-evidence "${WORK}/evidence-export.tar.gz"

echo "==> demo complete; artifacts under ${WORK}"
