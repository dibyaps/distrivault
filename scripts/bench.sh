#!/usr/bin/env bash
set -euo pipefail

CURL_MTLS=(curl -fsS --cacert certs/ca.crt --cert certs/client.crt --key certs/client.key)
BENCH_FILE="/tmp/dv_bench_100mb.bin"
OUT_FILE="/tmp/dv_bench_out.bin"
trap 'rm -f "$BENCH_FILE" "$OUT_FILE"' EXIT

echo "=== 1. Go Microbenchmark (sync.Pool vs make 64KB) ==="
go test -bench=. -benchmem ./internal/pool/...

echo ""
echo "=== 2. 100 MB Streaming PUT / GET & O(1) Rekey Benchmark ==="
dd if=/dev/urandom of="$BENCH_FILE" bs=1M count=100 status=none

PUT_TIME=$("${CURL_MTLS[@]}" -o /dev/null -w "%{time_total}" -X PUT --data-binary @"$BENCH_FILE" https://localhost:8080/objects/bench-100mb.bin)
PUT_MBPS=$(python3 -c "print(f'{100.0 / float($PUT_TIME):.2f}')")
echo "100 MB PUT:   ${PUT_TIME}s (${PUT_MBPS} MB/s)"

GET_TIME=$("${CURL_MTLS[@]}" -o "$OUT_FILE" -w "%{time_total}" https://localhost:8080/objects/bench-100mb.bin)
cmp -s "$BENCH_FILE" "$OUT_FILE"
GET_MBPS=$(python3 -c "print(f'{100.0 / float($GET_TIME):.2f}')")
echo "100 MB GET:   ${GET_TIME}s (${GET_MBPS} MB/s)"

"${CURL_MTLS[@]}" -X POST https://localhost:8004/kms/rotate-kek >/dev/null
REKEY_TIME=$("${CURL_MTLS[@]}" -o /dev/null -w "%{time_total}" -X POST https://localhost:8080/objects/bench-100mb.bin/rekey)
REKEY_MS=$(python3 -c "print(f'{float($REKEY_TIME) * 1000:.2f}')")
echo "O(1) Rekey:   ${REKEY_MS} ms"

"${CURL_MTLS[@]}" -X DELETE https://localhost:8080/objects/bench-100mb.bin >/dev/null
