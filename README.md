<p align="center">
  <img src="assets/banner.svg" alt="0xNB-Search — C++20 Hybrid BM25 + Vector + Geo Search Engine" width="100%" />
</p>

<h1 align="center">0xNB-Search v1.5.0</h1>

<p align="center">
  <code>Apache-2.0</code> · <code>C++20</code> · <code>0 External Dependencies (Default)</code> · <code>Optional OpenSSL 3 TLS 1.3 + mTLS</code> · <code>AVX2 + Scalar</code> · <code>Multi-Bit RaBitQ + mmap</code> · <code>RBAC / ILS / DLS / FLS</code>
</p>

**0xNB-Search** is a clean-room, general-purpose, ultra-low-latency hybrid search engine built in pure C++20. It unifies **Block-Max WAND BM25**, **Adaptive Self-Tuning Filtered HNSW**, **Multi-Bit RaBitQ Quantization (1-bit XNOR-POPCNT + 4-bit)**, **POSIX `mmap` Disk-Backed Vectors**, **Geo-Radius & Point-in-Polygon**, **Instant Facets**, **Zero-Trust Multi-Tenant Security**, and **Crash-Safe Atomic Snapshots + WAL** inside a single zero-bloat binary with a **Zero-Overhead Opt-In** architecture.

No JVM, no hardcoded domain fields, and zero runtime overhead for features you do not enable — works out of the box for SaaS, AI/RAG, e-commerce, fintech, logs, geospatial apps, and logistics.

---

## Key Capabilities (`v1.5.0`)

- **Multi-Bit RaBitQ + POSIX `mmap` Disk-Backed Vectors:**
  - **Orthogonal FWHT Rotation:** Strictly orthogonal 2-round Randomized Fast Walsh-Hadamard Transform ($O(P \log P)$) preserving inner products exactly.
  - **1-Bit RaBitQ (`quantization: "rabitq1"`):** 32× RAM reduction vs FP32 (`~132 bytes` for 1024-dim) scored via hardware `XOR + POPCNT` + unbiased corrective factor + exact rescore.
  - **4-Bit Extended RaBitQ (`quantization: "rabitq4"`):** 8× RAM reduction with high-recall asymmetric reranking + exact rescore.
  - **POSIX `mmap` Vectors (`--mmap-vectors`):** Keeps full-precision FP32 vectors on OS page-cached disk (`0 bytes` of FP32 RAM per node) while RAM holds only compact quantized codes and graph links.
  - **Compact 64-Bit Bitsets (`CompactBitset`):** 8× lower filter memory (`125 KB` per 1M docs) with hardware `popcount` and `ctzll` sparse iteration.
- **3-Mode Hybrid Fusion:** Reciprocal Rank Fusion (`rrf`), Distribution-Based Score Fusion (`dbsf`, `μ ± 3σ` magnitude-preserving), and Weighted Linear/Convex Combination (`convex` with `alpha`).
- **Self-Tuning Vector Search:**
  - **Ada-ef (`recall_target`):** Dynamically estimates per-query `efSearch` from 2-hop base-layer similarity spread.
  - **Patience-in-Proximity (`patience`):** Stops graph traversal immediately once top-`k` converges.
  - **Adaptive Selectivity Planner:** Exact AVX2 SIMD scan (`100% recall`) when filtered candidates `<= 10,000`, otherwise quantized ACORN 2-hop HNSW + oversampled float32 exact rescore.
  - **IP-DiskANN In-Place Delete Rewiring:** Reconnects active neighbors on delete/update so recall never degrades under churn.
- **Keyword, Fuzzy, Synonyms & Highlighting:** 128-doc Block-Max WAND BM25 (lock-free immutable reads), 3-gram + bounded Damerau-Levenshtein (`dist <= 2`), prefix matching, runtime per-index synonyms (`POST /indexes/<name>/synonyms`), opt-in `<mark>` highlighting, and opt-in `indian_address` analyzer.
- **Zero-Trust Domain-Agnostic Security:**
  - Optional `make TLS=1` **OpenSSL 3 TLS 1.3 + mTLS** (`--tls-port`, `--tls-cert`, `--tls-key`, `--tls-ca`, `--tls-auth-clients yes`, `--port 0` to disable plaintext).
  - Constant-time API key auth (`--api-key` / `--keys-file` / `POST /admin/keys`), **RBAC** (`read`/`write`/`admin`), **ILS** (`allowed_indexes`), tamper-proof **DLS** (server-enforced tag filters on any schema field), and **FLS** (`fls_exclude` payload field stripping).
  - Hard **Query Time-Budget Circuit Breaker** (`timeout_ms`), 4 MiB body cap, max JSON depth 32, and 5s Slowloris socket timeouts.
- **Crash-Safe Persistence:** CRC32-checksummed WAL (`--wal-fsync`) + atomic **Binary Snapshot & WAL Compaction** (`POST /admin/snapshot`) with torn-tail immunity.

---

## Quick Build & Verification

```bash
# Default 0-dependency build (AVX2 + C/Python SDK)
make all
make test          # 15/15 unit test suites (AVX2)
make scalar        # 15/15 unit test suites (-mno-avx2)
make asan          # 15/15 unit test suites (ASan + UBSan + LSan)
setarch x86_64 -R make tsan  # 15/15 unit test suites (TSan, 0 data races)
make test-python   # Embedded Python SDK + HTTP Release & ASan Red-Team E2E
make bench         # Embedded C++20 benchmark

# Optional OpenSSL 3 TLS 1.3 + mTLS build & full security E2E
make TLS=1 all
make test-tls      # Release + ASan TLS 1.3, mTLS, RBAC/ILS/DLS/FLS & SIGKILL snapshot E2E
```

## Running with TLS 1.3 + mTLS + Multi-Tenant Security + mmap Vectors

```bash
./build/oxnb_search_server \
  --host 127.0.0.1 \
  --port 0 \
  --tls-port 7743 \
  --tls-cert server.crt \
  --tls-key server.key \
  --tls-ca ca.crt \
  --tls-auth-clients yes \
  --keys-file keys.json \
  --data-dir ./data \
  --mmap-vectors \
  --wal-fsync
```

---

---

## License & Brand

Licensed under the **Apache License, Version 2.0** — see [LICENSE](LICENSE) for the full text.

<p align="center">
  <sub>Built by <strong>NIBBLX (Akash Patra)</strong> · Copyright © 2026</sub>
</p>
