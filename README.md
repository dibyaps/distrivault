# DistriVault

[![CI & Publish](https://github.com/dibyaps/distrivault/actions/workflows/ci.yml/badge.svg)](https://github.com/dibyaps/distrivault/actions/workflows/ci.yml)
[![Dashboard](https://img.shields.io/badge/Dashboard-Live%20Report-brightgreen.svg)](https://dibyaps.github.io/distrivault/)

A lean, zero-trust **distributed encrypted object store** written in Go (`1.22+` stdlib + `go.etcd.io/bbolt`).

DistriVault streams large files in fixed **4 MB chunks**, encrypts each chunk in memory with a per-object **AES-256-GCM** Data Encryption Key (DEK), replicates encrypted `.blk` chunks across 3 storage nodes (`W=2` write quorum) over **mTLS 1.3**, and isolates all Master Keys (`KEK_v1`, `KEK_v2`, ...) inside an **AES-256-GCM sealed KMS** (`-mode=kms`).

---

## Architecture

> **Deep Dive — [DESIGN.md](./DESIGN.md):** Full **High-Level Design (HLD)**, **Low-Level Design (LLD)**, on-disk `.blk` & `bbolt` schemas, and **Mermaid sequence diagrams** (`PUT`, `GET` + bitrot failover, and $O(1)$ `rekey`).

```mermaid
flowchart LR
    Client["Client (curl / bench / tests)"]
    Coord["Coordinator (:8080) - Streaming 4MB AEAD + bbolt metadata.db"]
    KMS["KMS (:8004) - Sealed kms.vault.enc + KEKs in RAM"]
    N1["Storage Node 1 (:8001) - .blk chunks"]
    N2["Storage Node 2 (:8002) - .blk chunks"]
    N3["Storage Node 3 (:8003) - .blk chunks"]

    Client -->|"HTTPS / mTLS"| Coord
    Coord -->|"mTLS 1.3"| KMS
    Coord -->|"mTLS 1.3 (W=2 Quorum)"| N1
    Coord -->|"mTLS 1.3 (W=2 Quorum)"| N2
    Coord -->|"mTLS 1.3 (W=2 Quorum)"| N3
```

---

## Security & Design Highlights

* **Strict Separation of Duties (Zero-Trust Storage):**
  * **KMS (`-mode=kms`):** The only component holding `KMS_SEAL_KEY` and versioned Master Keys (`KEK_v1`, `KEK_v2`, ...) inside an AES-256-GCM sealed vault (`kms.vault.enc`). Never touches object data.
  * **Coordinator (`-mode=coordinator`):** Holds zero KEKs. Requests/unwraps DEKs from KMS over mTLS, wipes plaintext DEKs via `clear(dek)` after each request, and persists manifests (`wrapped_dek`, `chunk_hashes`, `upload_id`) in `bbolt`.
  * **Storage Nodes (`-mode=node`):** Hold zero KEKs, zero DEKs, and zero manifests—only opaque encrypted `.blk` chunks written atomically (`temp -> Sync -> Rename`).
* **3-Tier Envelope Encryption & $O(1)$ Rekey:**
  * `KMS_SEAL_KEY` $\rightarrow$ seals `kms.vault.enc` (`KEK_v1`, `KEK_v2`, ...) $\rightarrow$ wraps per-object `DEK` $\rightarrow$ encrypts 4 MB chunks.
  * Rotating Master Keys (`v1` $\rightarrow$ `v2`) and calling `POST /objects/{id}/rekey` only re-wraps the 32-byte `DEK` in KMS and updates `bbolt`—**zero storage-node chunk re-encryption**.
* **Bounded Memory Streaming:**
  * Fixed `4 MB` chunking backed by `sync.Pool` keeps RSS flat on `100 MB–1 GB+` uploads.
* **Crash, Overwrite & Bitrot Resilience:**
  * `upload_id` (8-byte hex) in `.blk` filenames and chunk AAD prevents interrupted overwrites from clobbering live objects until `bbolt` commits atomically.
  * Every chunk carries `[12B Nonce][AES-256-GCM Ciphertext + 16B Tag][32B SHA-256 Trailer]`; corrupted or dead replicas transparently fail over to healthy nodes on `GET`.
* **Transport Security & mTLS Authorization:**
  * Mutual TLS 1.3 (`RequireAndVerifyClientCert`) with connection reuse (`MaxIdleConnsPerHost: 32`) across all internal services.
  * **CN-Based Access Control (`RequireClientCN`):** KMS DEK endpoints (`/kms/generate-dek`, `/kms/unwrap-dek`, `/kms/rewrap-dek`) and Storage Node chunk operations (`/chunks/{name}`) accept only `CN=distrivault-service` (Coordinator), blocking `CN=distrivault-client` with `403 Forbidden`.
* **Container & Web Console Hardening:**
  * All containers run with `cap_drop: [ALL]` and `security_opt: [no-new-privileges:true]`; the Web Console (`-mode=ui`) runs with `read_only: true` and binds exclusively to `127.0.0.1:8090`.
  * UI proxy validates object IDs via `storage.ValidateID`, URL-escapes `prefix` queries, sets `X-Content-Type-Options`, `X-Frame-Options`, and `Content-Security-Policy` headers, and HTML-escapes rendered values.

---

## Repository Layout

```text
distrivault/
├── cmd/distrivault/       # Single binary (-mode=kms|coordinator|node)
├── internal/
│   ├── config/            # mTLS 1.3 config & pooled HTTP transport
│   ├── kms/               # Sealed vault (kms.vault.enc), KEK rotation, DEK wrap/unwrap/rewrap
│   ├── crypto/            # 4 MB AES-256-GCM + AAD + SHA-256 chunking
│   ├── pool/              # sync.Pool 4 MB buffer allocator
│   ├── storage/           # ValidateID, bbolt MetadataStore, atomic .blk disk I/O
│   ├── cluster/           # mTLS quorum client (W=2 Put, failover Get)
│   └── server/            # Go 1.22 ServeMux handlers (KMS, Coordinator, Node)
├── scripts/
│   ├── gen_certs.sh       # 3-cert OpenSSL PKI (ca, multi-SAN service, client)
│   ├── test_e2e.sh        # Persistence, node-stop, bitrot failover & O(1) rekey E2E
│   └── bench.sh           # 100 MB PUT/GET throughput & rekey latency benchmark
├── docs/TECH_DOC.md       # Detailed Technical Design Doc & Mermaid diagrams
├── Dockerfile
├── docker-compose.yml     # 5-container cluster (kms, coordinator, node1..3)
└── go.mod
```

---

## Quick Start (Current Progress)

### 1. Generate mTLS Certificates
```bash
chmod +x scripts/gen_certs.sh
./scripts/gen_certs.sh
openssl verify -CAfile certs/ca.crt certs/service.crt certs/client.crt
```

### 2. Run Unit & Integration Tests (with Race Detector)
```bash
go test -v -race ./...
```

### 3. Start 5-Container Cluster, E2E Fault Tests & Benchmarks
```bash
docker compose up -d --build
./scripts/test_e2e.sh
./scripts/bench.sh
```

To open the Web Console from a remote machine (bound to `127.0.0.1:8090` on the host):
```bash
ssh -N -L 8090:127.0.0.1:8090 <user>@<vm-ip>
# Then open http://localhost:8090
```

---

## Build Status

* [x] **Milestone 1:** Repo init (`bbolt`), `.gitignore`, and 3-cert multi-SAN mTLS PKI (`scripts/gen_certs.sh`)
* [x] **Milestone 2 — T1–T4:** Sealed KMS Vault (`internal/kms`), Chunk AEAD + SHA-256 (`internal/crypto`), `sync.Pool` (`internal/pool`), `bbolt` & atomic chunk storage (`internal/storage`)
* [x] **Milestone 3 — T1–T4:** TLS 1.3 mTLS transport (`internal/config`), KMS/Node/Coordinator HTTP servers (`internal/server`), quorum/failover client (`internal/cluster`), CLI (`cmd/distrivault`)
* [x] **Milestone 4 — T1–T3:** 5-container Docker Compose cluster (with Rocky Linux SELinux `:Z` mounts), E2E fault/bitrot tests (`scripts/test_e2e.sh`) & benchmarks (`scripts/bench.sh`)

---

## Docker Compose to Kubernetes Migration Path

DistriVault runs as 5 isolated containers (`kms`, `coordinator`, `node1..3`) with `/health` probes, read-only cert mounts, and persistent `/data/*` volumes. Moving to Kubernetes requires no application rewrites:
* `kms` & `coordinator` $\rightarrow$ `Deployment` + `Secret` (`KMS_SEAL_KEY`, TLS certs) + `PersistentVolumeClaim` (`kms.vault.enc`, `metadata.db`)
* `node1..3` $\rightarrow$ `StatefulSet` (`replicas: 3`) with per-pod `volumeClaimTemplates` and headless `Service` DNS (`node-0`, `node-1`, `node-2`)

---

## Benchmarks *(Measured on Rocky Linux VM, 4 vCPUs, Intel Core Ultra 7 155H)*

| Metric | Result |
| :--- | :--- |
| `sync.Pool` vs `make([]byte, 4MB)` | `44.57 ns/op` (`0 B/op`, `0 allocs/op`) vs `10.20 ms/op` (`4.19 MB/op`) |
| 100 MB Streaming `PUT` Throughput (W=2, `fsync` per chunk) | **`5.47 MB/s`** (`18.29 s`) |
| 100 MB Streaming `GET` Throughput | **`16.70 MB/s`** (`5.99 s`) |
| `POST /objects/{id}/rekey` Latency on 100 MB Object ($O(1)$) | **`253.34 ms`** |
