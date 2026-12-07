#!/usr/bin/env bash
set -euo pipefail

TS="$(date +%Y%m%d-%H%M%S)"
OUT_DIR="logs/bundle-${TS}"
mkdir -p "$OUT_DIR"

echo "Collecting DistriVault cluster logs into ${OUT_DIR}..."
docker compose ps > "${OUT_DIR}/compose-ps.txt" 2>&1 || true

for svc in kms coordinator node1 node2 node3 ui; do
  docker compose logs --no-color --timestamps "$svc" > "${OUT_DIR}/${svc}.log" 2>&1 || true
done

curl -fsS http://localhost:8090/api/cluster > "${OUT_DIR}/cluster-status.json" 2>/dev/null || true
curl -fsS http://localhost:8090/api/audit > "${OUT_DIR}/ui-audit.json" 2>/dev/null || true

ARCHIVE="logs/distrivault-logs-${TS}.tar.gz"
tar -czf "$ARCHIVE" -C logs "bundle-${TS}"
rm -rf "$OUT_DIR"

echo "Saved log bundle: ${ARCHIVE}"
