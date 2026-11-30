# DistriVault

A lean, zero-trust **distributed encrypted object store** written in Go (`1.22+` stdlib + `go.etcd.io/bbolt`).

DistriVault streams large files in fixed **64 KB chunks**, encrypts each chunk in memory with a per-object **AES-256-GCM** Data Encryption Key (DEK), replicates encrypted `.blk` chunks across 3 storage nodes (`W=2` write quorum) over **mTLS 1.3**, and isolates all Master Keys (`KEK_v1`, `KEK_v2`, ...) inside an **AES-256-GCM sealed KMS** (`-mode=kms`).

---

## Architecture

```mermaid
flowchart LR
    Client["Client (curl / bench / tests)"]
    Coord["Coordinator (:8080) - Streaming 64KB AEAD + bbolt metadata.db"]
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
  * `KMS_SEAL_KEY` $\rightarrow$ seals `kms.vault.enc` (`KEK_v1`, `KEK_v2`, ...) $\rightarrow$ wraps per-object `DEK` $\rightarrow$ encrypts 64 KB chunks.
  * Rotating Master Keys (`v1` $\rightarrow$ `v2`) and calling `POST /objects/{id}/rekey` only re-wraps the 32-byte `DEK` in KMS and updates `bbolt`—**zero storage-node chunk re-encryption**.
* **Bounded Memory Streaming:**
  * Fixed `64 KB` chunking backed by `sync.Pool` keeps RSS flat on `100 MB–1 GB+` uploads.
* **Crash, Overwrite & Bitrot Resilience:**
  * `upload_id` (8-byte hex) in `.blk` filenames and chunk AAD prevents interrupted overwrites from clobbering live objects until `bbolt` commits atomically.
  * Every chunk carries `[12B Nonce][AES-256-GCM Ciphertext + 16B Tag][32B SHA-256 Trailer]`; corrupted or dead replicas transparently fail over to healthy nodes on `GET`.
* **Transport Security:**
  * Mutual TLS 1.3 (`RequireAndVerifyClientCert`) with connection reuse (`MaxIdleConnsPerHost: 32`) across all internal services.

---

## Repository Layout

```text
distrivault/
├── cmd/distrivault/       # Single binary (-mode=kms|coordinator|node)
├── internal/
│   ├── config/            # mTLS 1.3 config & pooled HTTP transport
│   ├── kms/               # Sealed vault (kms.vault.enc), KEK rotation, DEK wrap/unwrap/rewrap
│   ├── crypto/            # 64 KB AES-256-GCM + AAD + SHA-256 chunking
│   ├── pool/              # sync.Pool 64 KB buffer allocator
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

### 2. Run Unit Tests (with Race Detector)
```bash
go test -v -race ./internal/kms/...
```

### 3. Docker Cluster & Benchmarks *(Coming in Milestone 4)*
```bash
# Planned:
# docker compose up -d --build
# ./scripts/test_e2e.sh
# ./scripts/bench.sh
```

---

## Build Status

* [x] **Milestone 1:** Repo init (`bbolt`), `.gitignore`, and 3-cert multi-SAN mTLS PKI (`scripts/gen_certs.sh`)
* [x] **Milestone 2 — T1:** Sealed Vault & Envelope KMS (`internal/kms/vault.go`, `vault_test.go`)
* [ ] **Milestone 2 — T2–T4:** Chunk AEAD + SHA-256 (`internal/crypto`), `sync.Pool` (`internal/pool`), `bbolt` & atomic chunk storage (`internal/storage`)
* [ ] **Milestone 3:** mTLS transport, KMS/Node/Coordinator HTTP servers & quorum client
* [ ] **Milestone 4:** 5-container Docker Compose cluster (with Rocky Linux SELinux `:Z` mounts), E2E fault/bitrot tests & benchmarks

---

## Docker Compose to Kubernetes Migration Path

DistriVault runs as 5 isolated containers (`kms`, `coordinator`, `node1..3`) with `/health` probes, read-only cert mounts, and persistent `/data/*` volumes. Moving to Kubernetes requires no application rewrites:
* `kms` & `coordinator` $\rightarrow$ `Deployment` + `Secret` (`KMS_SEAL_KEY`, TLS certs) + `PersistentVolumeClaim` (`kms.vault.enc`, `metadata.db`)
* `node1..3` $\rightarrow$ `StatefulSet` (`replicas: 3`) with per-pod `volumeClaimTemplates` and headless `Service` DNS (`node-0`, `node-1`, `node-2`)

---

## Benchmarks *(To Be Recorded in Milestone 4)*

| Metric | Result (Rocky Linux VM) |
| :--- | :--- |
| `sync.Pool` vs `make([]byte, 65536)` | *Pending M2-T3* |
| 100 MB Streaming `PUT` Throughput | *Pending M4-T3* |
| 100 MB Streaming `GET` Throughput | *Pending M4-T3* |
| `POST /objects/{id}/rekey` Latency ($O(1)$) | *Pending M4-T3* |
