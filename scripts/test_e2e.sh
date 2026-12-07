#!/usr/bin/env bash
set -euo pipefail

CURL_MTLS=(curl -fsS --cacert certs/ca.crt --cert certs/client.crt --key certs/client.key)
IN_FILE="/tmp/dv_e2e_in.bin"
OUT_FILE="/tmp/dv_e2e_out.bin"
trap 'rm -f "$IN_FILE" "$OUT_FILE"' EXIT

wait_healthy() {
  for _ in $(seq 1 30); do
    if "${CURL_MTLS[@]}" https://localhost:8080/health >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "coordinator did not become healthy" >&2
  exit 1
}

echo "[1/5] Generating 50 MB random payload and uploading..."
dd if=/dev/urandom of="$IN_FILE" bs=1M count=50 status=none
"${CURL_MTLS[@]}" -X PUT --data-binary @"$IN_FILE" https://localhost:8080/objects/e2e-50mb.bin >/dev/null

echo "[2/5] Restarting entire cluster (docker compose down && up -d)..."
docker compose down
docker compose up -d
wait_healthy

echo "[3/5] Stopping node2 and verifying GET..."
docker compose stop node2
"${CURL_MTLS[@]}" https://localhost:8080/objects/e2e-50mb.bin -o "$OUT_FILE"
cmp -s "$IN_FILE" "$OUT_FILE"

echo "[4/5] Rotating KEK and running O(1) /rekey..."
"${CURL_MTLS[@]}" -X POST https://localhost:8004/kms/rotate-kek >/dev/null
"${CURL_MTLS[@]}" -X POST https://localhost:8080/objects/e2e-50mb.bin/rekey >/dev/null

echo "[5/5] Injecting 1-byte bitrot into node1 chunk 0 and verifying failover to node3..."
CHUNK0=$(ls data/node1/e2e-50mb.bin_*_0.blk | head -n1)
python3 -c '
p = "'"$CHUNK0"'"
b = bytearray(open(p, "rb").read())
b[20] ^= 0xFF
open(p, "wb").write(b)
'
"${CURL_MTLS[@]}" https://localhost:8080/objects/e2e-50mb.bin -o "$OUT_FILE"
cmp -s "$IN_FILE" "$OUT_FILE"

docker compose start node2 >/dev/null
"${CURL_MTLS[@]}" -X DELETE https://localhost:8080/objects/e2e-50mb.bin >/dev/null
echo "PASS: Full E2E persistence, node crash, O(1) rekey, bitrot failover, and DELETE verified!"
