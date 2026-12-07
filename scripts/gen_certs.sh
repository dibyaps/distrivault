#!/usr/bin/env bash
set -euo pipefail

mkdir -p certs

# 1. CA key + self-signed cert
openssl genrsa -out certs/ca.key 4096
openssl req -x509 -new -nodes -key certs/ca.key -sha256 -days 365 \
    -subj "/CN=DistriVault-CA" -out certs/ca.crt

# 2. Multie-SAN service cert (serverAuth + clientAuth for kms, coordinator, node1..3)

openssl genrsa -out certs/service.key 2048
openssl req -new -key certs/service.key -subj "/CN=distrivault-service" -out certs/service.csr
SAN="DNS:localhost,DNS:kms,DNS:coordinator,DNS:node1,DNS:node2,DNS:node3,IP:127.0.0.1"
if [[ -n "${EXTRA_SAN:-}" ]]; then
  SAN="${SAN},${EXTRA_SAN}"
fi

cat > certs/service.ext <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=${SAN}
EOF
openssl x509 -req -in certs/service.csr -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial \
  -out certs/service.crt -days 365 -sha256 -extfile certs/service.ext

# 3. Client cert (for curl / E2E / bench)
openssl genrsa -out certs/client.key 2048
openssl req -new -key certs/client.key -subj "/CN=distrivault-client" -out certs/client.csr
cat > certs/client.ext <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=clientAuth
EOF
openssl x509 -req -in certs/client.csr -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial \
  -out certs/client.crt -days 365 -sha256 -extfile certs/client.ext

rm -f certs/*.csr certs/*.ext certs/*.srl
chmod 600 certs/*.key