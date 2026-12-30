<p align="center">
  <img src="assets/nibblx-logo.png" alt="NIBBLX — Own Every Bit." width="340" />
</p>

<p align="center">
  <img src="assets/click.png" alt="CLICK" height="110" />
  &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <img src="assets/drop.png" alt="DROP" height="110" />
  &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <img src="assets/done.png" alt="DONE" height="110" />
</p>

<p align="center">
  <img src="assets/banner.png" alt="0xNB-Search — C++20 Hybrid BM25 + Vector + Geo Search Engine" width="100%" />
</p>

<h1 align="center">0xNB-Search v4.0.0</h1>

<p align="center">
  <a href="https://github.com/NIBBLX/0xnb-search/actions/workflows/ci.yml"><img src="https://github.com/NIBBLX/0xnb-search/actions/workflows/ci.yml/badge.svg" alt="0xNB-Search CI" /></a>
</p>

<p align="center">
  <code>Apache-2.0</code> · <code>C++20</code> · <code>0 External Dependencies (Default)</code> · <code>TLS 1.3 + mTLS Replication</code> · <code>AVX2 + Scalar</code> · <code>RaBitQ + mmap Vectors &amp; Payloads</code> · <code>RBAC / ILS / DLS / FLS</code> · <code>Prometheus /metrics</code>
</p>

**0xNB-Search** is a clean-room, general-purpose, ultra-low-latency hybrid search engine built in pure C++20. It unifies **Block-Max WAND BM25**, **Adaptive Self-Tuning Filtered HNSW**, **Multi-Bit RaBitQ Quantization (1-bit XNOR-POPCNT + 4-bit)**, **POSIX `mmap` Disk-Backed Vectors & JSON Payloads**, **Geo-Radius & Point-in-Polygon**, **Instant Facets**, **Zero-Trust Multi-Tenant Security**, **Primary→Replica WAL Replication (HTTP & TLS 1.3 + mTLS) with Zero-Restart Failover**, **Consistent-Hash Sharding**, **Hard `--max-memory-mb` OOM Admission Guard**, and **Lock-Free Prometheus `/metrics`** inside a single zero-bloat binary.

No JVM, no GC pauses, no paywalled security/replication features, and no hardcoded domain fields — works out of the box for SaaS, AI/RAG, e-commerce, fintech, logs, geospatial apps, and logistics.

---

## Key Capabilities (`v4.0.0` — Elastic-Killer Edition)

- **Memory-Efficient Scale (`RaBitQ` + `mmap` Vectors & Payloads + OOM Guard):**
  - **Orthogonal FWHT + Multi-Bit RaBitQ:** 1-bit XNOR-POPCNT (`quantization: "rabitq1"`, 32× RAM reduction) and 4-bit Extended RaBitQ (`quantization: "rabitq4"`, 8× RAM reduction) with unbiased inner-product estimators + exact rescore.
  - **POSIX `mmap` Vectors (`--mmap-vectors`) & Payloads (`--mmap-payloads`):** Keeps FP32 vectors and raw JSON payloads on OS page-cached disk (`12 bytes/doc` descriptor in RAM; lazy top-`k` hydration).
  - **Hard Memory Admission Guard (`--max-memory-mb <MB>`):** Monitors live Linux `/proc/self/statm` RSS and cleanly rejects writes with `HTTP 507 Insufficient Storage` before the OS can OOM-kill the server while keeping reads/deletes/snapshots online.
  - **64-Bit `CompactBitset`:** 8× lower filter RAM (`125 KB` per 1M docs) with hardware `popcount`/`ctzll`.
- **v4.0.0 Elastic-Killer Upgrades:**
  - **HTTP/1.1 Persistent Keep-Alive:** Reuses TCP & TLS 1.3 connections up to 256 requests/socket with anti-smuggling guards (`duplicate CL`, `negative CL`, `Transfer-Encoding` rejected).
  - **Distributed Multi-Shard Scatter-Gather (`POST /cluster/search`):** Parallel fan-out across `--shards` peers with global top-`k` deduplication & cross-shard facet count summation.
  - **Automatic Split-Brain-Safe Failover (`--auto-failover-ms`):** Replicas automatically self-promote with monotonic `cluster_epoch` fencing when the primary goes down.
  - **Exact Numeric Ranges (`gt`/`gte`/`lt`/`lte`) + `sort_by` + Multilingual Stemming:** IEEE-754 finite-guarded range filters, `sort_by: "price:asc|desc"` (missing values last), Porter-style English stemmer (`english_stem`), and UTF-8 Devanagari/Indic token support.
- **High Availability, Replication & Sharding (100% Free under Apache-2.0):**
  - **Primary→Replica WAL Streaming (`--replica-of <host:port>`):** Streams monotonic WAL sequences (`/replication/wal?since=<seq>`) and automatic full snapshots (`/replication/snapshot`) over plaintext or strict **OpenSSL 3 TLS 1.3 + mTLS** (`--replica-tls`, `--replica-ca`, `--replica-cert`, `--replica-key`, `--replica-api-key`).
  - **Zero-Restart Instant Failover (`POST /admin/promote`):** Promotes a read-only replica to writable primary in `< 1 ms` with zero downtime.
  - **Consistent-Hash Shard Router (`--shards s0,s1,s2` + `GET /cluster/route?key=<id>`):** 128-vnode FNV-1a + SplitMix64 ring with minimal key movement on scale-out.
- **Self-Tuning Hybrid Retrieval & Relevance:**
  - **3-Mode Hybrid Fusion:** `rrf`, `dbsf` (`μ ± 3σ`), and `convex` (`alpha`).
  - **Ada-ef (`recall_target`) + Patience-in-Proximity (`patience`):** Automatic per-query `efSearch` tuning and convergence early-exit.
  - **Keyword, Fuzzy, Synonyms, Highlighting & Geo:** 128-doc Block-Max WAND BM25, 3-gram + bounded Damerau-Levenshtein (`dist <= 2`), prefix search, runtime synonyms, `<mark>` highlighting, Geo-Radius, and Point-in-Polygon Geo-Zones.
- **Zero-Trust Security & Hardened HTTP/FFI:**
  - Optional `make TLS=1` **OpenSSL 3 TLS 1.3 + mTLS**, constant-time API keys, **RBAC**, **ILS**, tamper-proof **DLS**, **FLS**, strict HTTP `Content-Length` smuggling defense (rejects duplicate CL, negative/non-digit CL, and `Transfer-Encoding`), exception-safe `extern "C"` FFI boundaries, and **Lock-Free Prometheus `GET /metrics`**.

---

## Verified 100K-Document Scale Benchmark (`AVX2`, `--mmap-vectors --mmap-payloads`)

| Workload (`100,000` BM25+Payload docs, `20,000` 64-dim HNSW vectors) | Throughput | p50 | p99 | Recall / RSS |
| :--- | :---: | :---: | :---: | :---: |
| Bulk Ingest (BM25 + `mmap` Payloads + HNSW/RaBitQ/SQ8) | `31,888 docs/sec` | — | — | **138.7 MB RSS** |
| HNSW RaBitQ-1bit + Exact `mmap` Rescore | `4,165 QPS` | `0.23 ms` | `0.41 ms` | `100.0%` Top-1 |
| HNSW SQ8 + Exact `mmap` Rescore | `3,694 QPS` | `0.24 ms` | `0.70 ms` | `100.0%` Top-1 |
| HNSW RaBitQ-4bit + Exact `mmap` Rescore | `1,584 QPS` | `0.60 ms` | `1.09 ms` | `100.0%` Top-1 |
| BM25 + Tenant Filter (`100,000` docs) | `177 QPS` | `5.37 ms` | `11.43 ms` | Exact BMW |
| Full Hybrid (BM25 + RaBitQ-4bit + DBSF + Ada-ef + Facets) | `151 QPS` | `6.43 ms` | `13.91 ms` | Full Facets |

---

## Quick Build & Full Verification

```bash
# Default 0-dependency build (AVX2 + C/Python SDK + 100K Benchmark)
make all
make test                     # 18/18 unit test suites (AVX2)
make scalar                   # 18/18 unit test suites (-mno-avx2)
make asan                     # 18/18 unit test suites (ASan + UBSan + LSan)
setarch x86_64 -R make tsan   # 18/18 unit test suites (TSan, 0 data races)
make test-python              # Embedded Python SDK + HTTP Release & ASan Red-Team E2E
make bench-100k               # Reproducible 100K-doc scale benchmark

# Optional OpenSSL 3 TLS 1.3 + mTLS build & full v2.0.1 Replication + Failover E2E
make TLS=1 all
make test-v2                  # TLS 1.3 + mTLS + RBAC/ILS/DLS/FLS + Replication + Failover + 507 OOM Guard + /metrics
```

---

## License & Brand

Licensed under the **Apache License, Version 2.0** — see [LICENSE](LICENSE) for the full text.

<p align="center">
  <img src="assets/nibblx-logo.png" alt="NIBBLX — Own Every Bit." width="260" />
</p>
<p align="center">
  <sub>Built by <strong>NIBBLX (Akash Patra)</strong> · Copyright © 2026</sub>
</p>


### v4.0.0 Sovereign Fortress & AI-Frontier Additions
- **AES-256-GCM AEAD Encryption-at-Rest (`--encrypt-key-hex` / `OXNB_ENCRYPT_KEY_HEX`)**: Encrypts every WAL frame and Atomic Snapshot with 96-bit CSPRNG nonces, 128-bit auth tags, AAD binding, and 1-bit tamper rejection.
- **Post-Quantum Hybrid TLS 1.3 (`X25519MLKEM768`, RFC 10024)**: Auto-negotiated on OpenSSL 3.5+ with graceful `X25519:P-256` fallback on OpenSSL 3.0–3.4.
- **OWASP LLM09:2026 Defenses**: Per-subject Token-Bucket Rate Limiter (`--rate-limit-rps`, `--rate-limit-burst` -> `429`), Score Obfuscation (`--hide-raw-scores` / per-key `hide_scores`), SHA-256 Hash-Chained Tamper-Evident Audit Log (`--audit` / `GET /audit/verify`), and Linux Process Hardening (`--sandbox`: `PR_SET_NO_NEW_PRIVS` + `PR_SET_DUMPABLE=0`).
- **Google MUVERA Multi-Vector Retrieval + 3-Way Hybrid + Query Profiler**: Native `multi_vectors` (FDE single-vector MIPS + exact Chamfer MaxSim re-ranking), Learned Sparse (`sparse_vector` SPLADE/BGE-M3) fused with BM25 + Dense HNSW, and `"explain": true` microsecond stage profiler.
- **Built-in Native MCP Server (`POST /mcp`)**: Zero-dependency JSON-RPC 2.0 Model Context Protocol (`initialize`, `tools/list`, `tools/call`) with full RBAC/ILS/DLS/FLS enforcement.
