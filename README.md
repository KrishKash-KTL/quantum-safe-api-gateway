# Quantum-Safe API Gateway with Hybrid PQC & Real-Time Telemetry

[https://img.shields.io/badge/Go-Pure_Go_(Zero_CGO]-00ADD8?style=flat-square&logo=go&logoColor=white)
[https://img.shields.io/badge/Cloudflare_CIRCL-v1.6.5-F38020?style=flat-square]
[https://img.shields.io/badge/NIST-FIPS_203_%7C_FIPS_204-1E3A5F?style=flat-square]
[https://img.shields.io/badge/Docker-Non--Root_Alpine_3.20-2496ED?style=flat-square&logo=docker&logoColor=white]

A crypto-agile, reverse-proxy API Gateway written in **pure Go** using `github.com/cloudflare/circl v1.6.5` (zero CGO). Placed in front of an unmodified internal Orders REST microservice (`:9090`), the gateway (`:8080`) defends API traffic against both classical attacks and **Harvest Now, Decrypt Later (HNDL)** quantum threats, enforces a rank-based **HTTP 426 Upgrade Required** anti-downgrade guard, and records live latency and byte-overhead telemetry to JSON/CSV reports.

## Key Features

- **Switchable Cryptographic Modes** per handshake via the `X-Crypto-Mode` header: `classical`, `hybrid` (default), and `pqc_only`.
- **NIST-Standardized Post-Quantum Cryptography**: `ML-KEM-768` (FIPS 203) key encapsulation and `ML-DSA-65` (FIPS 204, final `3,309 B` signature) paired with `X25519` and `ECDSA P-256`.
- **Domain-Separated Transcripts & Dual Signing**: 4-byte big-endian length-prefixed transcripts signed and verified by both `ECDSA P-256` and `ML-DSA-65` in Hybrid Mode to prevent MITM key substitution and cross-mode confusion.
- **Hybrid Key Derivation & AEAD**: `HKDF-SHA256` (RFC 5869) derives 32-byte session keys bound to mode and session ID; proxied API payloads use `AES-256-GCM` with a fresh 12-byte nonce, 16-byte tag (`28 B` fixed overhead), and `AAD = active mode`.
- **Deterministic Anti-Downgrade Policy Guard**: Rejects negotiation requests below `MIN_CRYPTO_MODE` with **HTTP 426 Upgrade Required** (RFC 9110) before generating ephemeral keys.
- **Single-Use Session Tracking**: Pending handshakes are keyed by a 128-bit CSPRNG `sid` and deleted immediately after finalization to prevent replay attacks.
- **Automated Real-Time Telemetry**: CLI benchmark client runs 10 full handshake + encrypted `/proxy/api/v1/orders` round-trips per mode, prints an ASCII comparison chart, and exports `benchmarks/report.json` and `benchmarks/report.csv`.
- **Hardened Multi-Stage Container**: Compiles static Linux binaries (`CGO_ENABLED=0`) in `golang:alpine` and runs them as unprivileged `appuser` (UID `10001`) on `alpine:3.20`.

## System Architecture

```mermaid
flowchart LR
    C["API Client / Benchmark CLI"] -->|"HTTP/JSON (X-Crypto-Mode, AES-256-GCM)"| G["Quantum-Safe API Gateway (:8080)"]
    subgraph G ["Quantum-Safe API Gateway (:8080)"]
        direction TB
        M["Anti-Downgrade Guard (MIN_CRYPTO_MODE -> HTTP 426)"]
        H["Crypto Engine (X25519 + ML-KEM-768 | ECDSA + ML-DSA-65 | HKDF-SHA256)"]
        T["Real-Time Telemetry Collector (ms, bytes, heap -> JSON/CSV)"]
        M --> H --> T
    end
    G -->|"Internal Bridge (X-PQC-Mode, X-PQC-Verified: true)"| B["Orders Backend (:9090)"]
```

## Project Structure

```text
pqc-api-gateway/
├── benchmarks/               # Auto-generated report.json & report.csv (mounted volume)
├── cmd/
│   ├── backend/main.go       # Internal Orders REST microservice (:9090)
│   ├── gateway/main.go       # Hybrid PQC API Gateway server (:8080)
│   └── client/main.go        # Automated benchmark CLI (-n 10 runs/mode)
├── internal/
│   ├── crypto/
│   │   ├── modes.go          # classical (1), hybrid (2), pqc_only (3) rank enums
│   │   ├── signatures.go     # ECDSA P-256 & ML-DSA-65 Sign / Verify
│   │   ├── aead.go           # AES-256-GCM Seal / Open (mode-bound AAD)
│   │   ├── handshake.go      # ServerInit, ClientRespond, ServerFinalize, HKDF-SHA256
│   │   └── handshake_test.go # Unit tests (3-mode validity, tampering, AAD)
│   ├── gateway/
│   │   ├── middleware.go     # MIN_CRYPTO_MODE policy guard (HTTP 426)
│   │   └── proxy.go          # /keys, /handshake/*, decrypts /proxy/*, injects X-PQC-*
│   └── telemetry/
│       └── metrics.go        # Latency (ms), byte counts, heap stats, JSON/CSV export
├── Dockerfile                # Multi-stage golang:alpine -> non-root alpine:3.20
├── docker-compose.yml        # Orchestrates backend, gateway, and benchmark client
├── go.mod
└── go.sum
```

## Requirements & Prerequisites

| Requirement | Version / Notes |
| --- | --- |
| **Docker Desktop / Docker Engine** | With **Docker Compose v2** (`docker compose`) — recommended runtime |
| **Git** | To clone the repository |
| **Go** *(optional, for local static checks)* | **Go >= 1.27.5** (matches `go.mod`); not required when running via Docker |
| **OS** | Windows 10/11, Linux, or macOS (WSL2 backend on Windows) |

> **Windows 11 Smart App Control Note:** Keep Windows security **ON**. Smart App Control may block unsigned locally compiled Go test executables (e.g., `crypto.test.exe`). Use the provided **Docker Compose** commands below to build, run, and benchmark cleanly inside Linux containers.

## Quick Start & Running Commands

### 1. Clone the Repository

```bash
git clone [https://github.com/KrishKash-KTL/quantum-safe-api-gateway.git](https://github.com/KrishKash-KTL/quantum-safe-api-gateway.git)
cd quantum-safe-api-gateway
```

### 2. Start the Gateway & Orders Backend

```bash
docker compose up --build -d backend gateway
docker compose ps
```

- Gateway listens externally on `http://localhost:8080`
- Orders Backend runs on internal bridge port `:9090`

### 3. Run the Automated Benchmark Suite (10 Runs per Mode)

```bash
docker compose run --rm client
```

This runs 10 full handshake + encrypted `GET /proxy/api/v1/orders` round-trips for `classical`, `hybrid`, and `pqc_only`, prints the summary table + ASCII wire-overhead chart, and persists:
- `./benchmarks/report.json`
- `./benchmarks/report.csv`

### 4. Test the Anti-Downgrade Policy Guard (`HTTP 426`)

With `MIN_CRYPTO_MODE=hybrid` (default), send a downgraded `classical` request:

**Windows PowerShell:**
```powershell
curl.exe -i -X POST http://localhost:8080/handshake/init -H "X-Crypto-Mode: classical"
```

**Linux / macOS / Git Bash:**
```bash
curl -i -X POST http://localhost:8080/handshake/init -H "X-Crypto-Mode: classical"
```

Expected response: **`HTTP/1.1 426 Upgrade Required`** with a JSON policy error indicating the minimum required mode.

### 5. Optional Static Checks (if Go is installed locally)

```bash
go mod tidy
go vet ./...
go build ./...
```

### 6. View Logs & Stop Services

```bash
docker compose logs -f gateway
docker compose down
```

## Cryptographic Modes & Standards

| Mode (`X-Crypto-Mode`) | Rank | Key Exchange (KEM) | Authentication (Signature) | Quantum Security Posture |
| --- | :---: | --- | --- | --- |
| `classical` | `1` | X25519 (PK `32 B` \| Reply `32 B`) | ECDSA P-256 (DER `~71 B`) | Baseline only; vulnerable to Shor/HNDL |
| `hybrid` *(default)* | `2` | X25519 + ML-KEM-768 (`1,216 B` / `1,120 B`) | ECDSA + ML-DSA-65 (`~3,379 B`) | Dual-hedge: secure if either primitive holds |
| `pqc_only` | `3` | ML-KEM-768 (PK `1,184 B` \| CT `1,088 B`) | ML-DSA-65 (FIPS 204: `3,309 B`) | Pure NIST Level 3 lattice resistance |

## API Endpoints & Environment Variables

### Endpoints

| Route | Method | Key Headers | Purpose |
| --- | :---: | --- | --- |
| `/health` | `GET` | — | Docker liveness probe |
| `/keys` | `GET` | — | Exports read-only `PK_ec` and `PK_ml` for key pinning |
| `/handshake/init` | `POST` | `X-Crypto-Mode` | Enforces `MIN_CRYPTO_MODE` (`HTTP 426`), signs transcript `T` |
| `/handshake/finish` | `POST` | `Content-Type: application/json` | Decapsulates, derives `K_session` via `HKDF-SHA256`, deletes `sid` |
| `/proxy/api/v1/orders` | `GET`/`POST` | `X-Session-ID` | Decrypts `AES-256-GCM` payload, injects `X-PQC-*` headers |

### Environment Variables (`docker-compose.yml`)

| Variable | Service | Default | Description |
| --- | --- | --- | --- |
| `BACKEND_PORT` | `backend` | `9090` | Internal Orders API port |
| `GATEWAY_PORT` | `gateway` | `8080` | External API Gateway port |
| `BACKEND_URL` | `gateway` | `http://backend:9090` | Upstream microservice address |
| `DEFAULT_CRYPTO_MODE` | `gateway` | `hybrid` | Mode applied when `X-Crypto-Mode` is omitted |
| `MIN_CRYPTO_MODE` | `gateway` | `hybrid` | Minimum allowed rank before `HTTP 426` rejection |
| `GATEWAY_URL` | `client` | `http://gateway:8080` | Target gateway URL for benchmark runner |

## Live Container Benchmark Results (10 Runs / Mode)

Captured inside non-root `alpine:3.20` Docker containers (`docker compose run --rm client`):

| Security Mode | Runs | Avg (ms) | Min (ms) | PK (B) | SIG (B) | Reply (B) | Total Wire | vs. Classical |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Classical** | 10 | 1.14 | 0.67 | 32 B | 71 B | 32 B | **135 B** | 1.00× (0.0%) |
| **Full PQC** | 10 | 1.03 | 0.77 | 1,184 B | 3,309 B | 1,088 B | **5,581 B** | 41.34× (+4,034.1%) |
| **Hybrid PQC** | 10 | 1.34 | 1.14 | 1,216 B | 3,379 B | 1,120 B | **5,715 B** | 42.33× (+4,133.3%) |

**Key Takeaway:** All three profiles complete in **under 1.4 ms on average**. Adding classical `X25519 + ECDSA P-256` on top of Full PQC costs only **+134 bytes (+2.40%)** and **+0.31 ms**, making **Hybrid PQC** the ideal transition strategy. Subsequent proxied API requests share the derived `AES-256-GCM` key with only **28 bytes** of fixed per-message overhead.

## Troubleshooting

- **Go base image version mismatch:** Ensure Stage 1 of the `Dockerfile` uses `FROM golang:alpine AS builder` (rather than an older pinned tag like `golang:1.24-alpine`) so it satisfies the Go version declared in `go.mod`.
- **Windows blocks local `go test`:** Windows 11 Smart App Control blocks unsigned `crypto.test.exe` binaries. Keep Smart App Control enabled and execute all runtime checks inside Docker Compose.
- **Port `8080` already in use:** Stop the conflicting local process or remap `"8080:8080"` in `docker-compose.yml`.

## References

- [Cloudflare CIRCL `v1.6.5` (`mldsa65` / `mlkem768`)](https://pkg.go.dev/github.com/cloudflare/circl@v1.6.5/sign/mldsa/mldsa65)
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), SP 800-38D (AES-GCM)
- IETF RFC 7748 (X25519), RFC 5869 (HKDF-SHA256), RFC 9110 (HTTP 426 Upgrade Required)
-
