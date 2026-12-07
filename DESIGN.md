# DistriVault — System Design (HLD & LLD)

> Concise architectural overview of **DistriVault**: a zero-trust, streaming encrypted object store in Go with 3-tier envelope encryption, $O(1)$ key rotation, `W=2` quorum replication, and mTLS 1.3 + CN-based authorization.

---

## 1. High-Level Design (HLD)

### Core Design Principles
- **Separation of Duties:** No single service holds both plaintext object data and Master Keys (`KEK`s):
  - **KMS (`-mode=kms`, `:8004`):** Holds `KMS_SEAL_KEY` and versioned `KEK`s inside an AES-256-GCM sealed vault (`kms.vault.enc`). Never touches object data.
  - **Coordinator (`-mode=coordinator`, `:8080`):** Streams `4 MB` chunks, encrypts/decrypts in memory with a per-object `DEK`, wipes the `DEK` via `clear(dek)` after each request, and commits manifests atomically in `bbolt`.
  - **Storage Nodes (`-mode=node`, `:8001–:8003`):** Hold only opaque encrypted `.blk` chunks written atomically (`temp -> Sync -> Close -> Rename`). Zero keys, zero manifests.
  - **Web Console (`-mode=ui`, `127.0.0.1:8090`):** Localhost-bound dashboard proxying mTLS requests to the cluster.

### System Architecture & Trust Boundaries

```mermaid
flowchart LR
    Client["Client (curl / bench / tests)\nclient.crt (CN=distrivault-client)"]
    UI["Web Console (127.0.0.1:8090)\nread_only + CSP + ValidateID"]
    Coord["Coordinator (:8080)\n4 MB sync.Pool + bbolt metadata.db"]
    KMS["KMS (:8004)\nkms.vault.enc + KEKs in RAM"]
    N1["Node 1 (:8001)\n.blk chunks"]
    N2["Node 2 (:8002)\n.blk chunks"]
    N3["Node 3 (:8003)\n.blk chunks"]

    Client -->|"mTLS 1.3 (PUT/GET/POST/DELETE)"| Coord
    UI -->|"mTLS 1.3 (upload / download / rekey / delete)"| Coord
    UI -->|"mTLS 1.3 (status / rotate-kek)"| KMS
    UI -->|"mTLS 1.3 (GET /chunks status)"| N1
    UI -->|"mTLS 1.3 (GET /chunks status)"| N2
    UI -->|"mTLS 1.3 (GET /chunks status)"| N3
    Coord -->|"mTLS 1.3 (CN=distrivault-service)"| KMS
    Coord -->|"mTLS 1.3 W=2 Quorum"| N1
    Coord -->|"mTLS 1.3 W=2 Quorum"| N2
    Coord -->|"mTLS 1.3 W=2 Quorum"| N3
```

### 3-Tier Envelope Key Hierarchy

```mermaid
flowchart TD
    Seal["KMS_SEAL_KEY (32B env var, KMS only)"]
    Vault["kms.vault.enc (AES-256-GCM, AAD: kms-vault-v1)"]
    KEK1["KEK v1 (32B in KMS RAM)"]
    KEK2["KEK v2 (32B in KMS RAM, active)"]
    WDEK["wrapped_dek in bbolt Manifest (AAD: dek:v1 | dek:v2)"]
    DEK["Plaintext DEK (32B in Coordinator RAM, wiped via defer clear)"]
    Chunk["4 MB Encrypted .blk Chunks on Storage Nodes"]

    Seal -->|"Seals / Unseals"| Vault
    Vault -->|"Loads into RAM"| KEK1
    Vault -->|"Loads into RAM"| KEK2
    KEK1 -->|"Wraps / Unwraps"| WDEK
    KEK2 -->|"Re-wraps in O(1)"| WDEK
    WDEK -->|"Unwrapped per request"| DEK
    DEK -->|"AES-256-GCM + AAD"| Chunk
```

---

## 2. Low-Level Design (LLD)

### Package & Module Map

| Package | Responsibility | Key Primitives |
| :--- | :--- | :--- |
| `internal/kms` | Sealed key vault, KEK rotation, DEK wrap/unwrap/rewrap | `Vault` (`sync.RWMutex`), `OpenVault`, `RotateKEK`, `RewrapDEK`, `ZeroBytes` |
| `internal/crypto` | Chunk AEAD encryption + SHA-256 integrity trailer | `EncryptChunk`, `DecryptChunk`, `subtle.ConstantTimeCompare` |
| `internal/pool` | Bounded-memory `4 MB` buffer reuse | `ChunkPool` (`sync.Pool`, `ChunkSize = 4 MB`) |
| `internal/storage` | Manifest persistence & atomic `.blk` disk I/O | `BoltMetadataStore` (`bbolt`), `ChunkStore`, `ValidateID`, `WriteFileAtomic` |
| `internal/cluster` | Parallel `W=2` quorum writes & failover reads | `PutChunkQuorum` (`atomic.Int32` + `wg.Wait()`), `GetChunkQuorum` |
| `internal/config` | TLS 1.3 mTLS server/client configs & HTTP/2 pooling | `ServerTLSConfig` (`RequireAndVerifyClientCert`), `NewMTLSClient`, `ReadHeaderTimeout: 5s` |
| `internal/server` | HTTP handlers + CN-based mTLS auth + Web UI proxy | `RequireClientCN`, `NewKMSHandler`, `NewCoordinatorHandler`, `NewNodeHandler`, `NewUIHandler` |

### On-Disk Data Formats

1. **Encrypted Chunk Blob (`<objectID>_<uploadID>_<chunkIdx>.blk`)**
   ```text
   +------------+-----------------------------+--------------+--------------------+
   | 12B Nonce  | AES-256-GCM Ciphertext      | 16B GCM Tag  | 32B SHA-256 Trailer|
   | (CSPRNG)   | AAD: chunk:<id>:<up>:<idx>  | (AEAD Auth)  | SHA256(nonce||ct)  |
   +------------+-----------------------------+--------------+--------------------+
   ```
   - `upload_id` (8-byte hex) in both the filename and GCM AAD prevents interrupted overwrites or cross-upload chunk replay from corrupting live objects.

2. **`bbolt` Manifest (`objects` bucket, keyed by `ObjectID`)**
   ```json
   {
     "object_id": "report.pdf",
     "upload_id": "a1b2c3d4e5f60708",
     "key_version": "v2",
     "wrapped_dek": "<base64>",
     "chunk_size": 4194304,
     "total_chunks": 25,
     "total_bytes": 104857600,
     "chunk_hashes": ["<sha256_hex>", "..."]
   }
   ```

### Security & Hardening Controls

| Control | Enforcement |
| :--- | :--- |
| **mTLS `CN` Authorization (`RequireClientCN`)** | `CN=distrivault-client` is blocked (`403`) from KMS DEK ops (`/kms/generate-dek`, `/kms/unwrap-dek`, `/kms/rewrap-dek`) and Storage Node `/chunks/{name}`; only `CN=distrivault-service` is permitted. |
| **Path & XSS Safety** | `ValidateID` (`^[a-zA-Z0-9._-]{1,128}$`) enforced on both Coordinator and UI proxy; UI escapes `prefix` (`url.QueryEscape`), HTML-escapes all DOM output (`esc()`), and sets `CSP` + `X-Frame-Options: DENY` + `nosniff`. |
| **Key Material Hygiene** | `clear(dek)` / `ZeroBytes` on Coordinator & KMS; `chmod 600 certs/*.key`. |
| **Container Hardening** | `cap_drop: [ALL]` and `no-new-privileges:true` on all 6 containers; `read_only: true` and `127.0.0.1:8090` binding on `ui`. |

---

## 3. Request Flows

### Upload Flow (`PUT /objects/{id}`)

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant Co as Coordinator
    participant K as KMS
    participant N as Nodes (1..3)
    participant DB as bbolt

    C->>Co: PUT /objects/{id} (stream body)
    Co->>Co: ValidateID(id) + newUploadID()
    Co->>K: POST /kms/generate-dek (mTLS, CN=service)
    K-->>Co: {key_version, wrapped_dek, dek}
    loop Each 4 MB Chunk (via sync.Pool)
        Co->>Co: EncryptChunk(dek, chunk, AAD)
        Co->>N: Parallel PUT /chunks/{id}_{upload}_{i}.blk
        N-->>Co: Wait for W >= 2 ACKs (200 OK)
    end
    Co->>DB: PutManifest (atomic tx)
    Co->>N: DeleteChunk (superseded upload_id, if overwrite)
    Co->>Co: defer clear(dek)
    Co-->>C: 200 OK (Manifest JSON)
```

### Download & Bitrot Failover Flow (`GET /objects/{id}`)

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant Co as Coordinator
    participant DB as bbolt
    participant K as KMS
    participant N1 as Primary Node
    participant N2 as Failover Node

    C->>Co: GET /objects/{id}
    Co->>DB: GetManifest(id)
    Co->>K: POST /kms/unwrap-dek (key_version, wrapped_dek)
    K-->>Co: {dek}
    loop Chunk i = 0 .. TotalChunks-1
        Co->>N1: GET /chunks/{id}_{upload}_{i}.blk
        N1-->>Co: blob (or error/corrupt)
        Co->>Co: DecryptChunk (SHA-256 + GCM + AAD)
        alt Corrupt or Unreachable
            Co->>N2: Failover GET /chunks/{id}_{upload}_{i}.blk
            N2-->>Co: healthy blob
            Co->>Co: DecryptChunk (verified)
        end
        Co-->>C: Stream plaintext chunk
    end
    Co->>Co: defer clear(dek)
```

### $O(1)$ Key Rotation & Rekey (`POST /kms/rotate-kek` & `POST /objects/{id}/rekey`)

```mermaid
sequenceDiagram
    autonumber
    participant Op as Operator / UI
    participant K as KMS
    participant Co as Coordinator
    participant DB as bbolt

    Op->>K: POST /kms/rotate-kek
    K->>K: Generate KEK v(n+1), atomic save kms.vault.enc
    K-->>Op: {active_key_id: "v2"}

    Op->>Co: POST /objects/{id}/rekey
    Co->>DB: GetManifest(id) (v1, wrapped_dek)
    Co->>K: POST /kms/rewrap-dek (old_version, wrapped_dek)
    K->>K: Unwrap with KEK_v1, wrap with KEK_v2, clear(dek)
    K-->>Co: {new_version: "v2", wrapped_dek}
    Co->>DB: PutManifest (updated key_version + wrapped_dek)
    Note over Co,DB: Zero storage-node chunk re-encryption (O(1))
    Co-->>Op: 200 OK
```

---

## 4. Scope & Production Upgrade Path (`v1` $\rightarrow$ `v2`)

| Area | Current (`v1` Single-VM) | Production (`v2`) |
| :--- | :--- | :--- |
| **Root of Trust** | `KMS_SEAL_KEY` env var sealing `kms.vault.enc` | HSM (`PKCS#11`), Cloud KMS auto-unseal, or Shamir `3-of-5` |
| **Coordinator HA** | Single Coordinator + embedded `bbolt` | Stateless Coordinators + Raft-replicated `etcd` / KV |
| **Storage Healing** | `W=2` quorum writes; manual node recovery | Anti-entropy repair + lease-based orphan `.blk` GC |
| **Storage Efficiency** | `3x` full replication | Reed-Solomon (`4+2`) erasure coding (`1.5x` overhead) |
| **UI Auth & Audit** | Localhost `127.0.0.1:8090` + `slog` stdout | OIDC/RBAC + Ed25519 hash-chained audit logs |
