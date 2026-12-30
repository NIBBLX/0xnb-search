#!/usr/bin/env python3
"""
0xNB-Search v4.0.0 Sovereign Fortress & AI-Frontier E2E + Red-Team Suite
Verifies:
  1. AES-256-GCM Encrypted-at-Rest WAL + Snapshot crash recovery + 1-bit tamper rejection!
  2. SHA-256 Hash-Chained Tamper-Evident Audit Log (GET /audit/verify)
  3. Token-Bucket Rate Limiter (429 Too Many Requests under burst DoS)
  4. OWASP LLM09:2026 Score Obfuscation (--hide-raw-scores anti-membership-inference)
  5. Google MUVERA Multi-Vector FDE + Exact Chamfer Re-Ranking
  6. 3-Way Hybrid (BM25 + Dense HNSW + Learned Sparse SPLADE) + Query Profiler (explain: true)
  7. Built-in Native MCP JSON-RPC 2.0 Server (POST /mcp: initialize, tools/list, tools/call)
  8. Linux Process Hardening (--sandbox PR_SET_NO_NEW_PRIVS + PR_SET_DUMPABLE=0)
"""
import http.client
import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import time


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_up(port: int, timeout: float = 5.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            c.request("GET", "/health")
            r = c.getresponse()
            r.read()
            c.close()
            if r.status == 200:
                return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"Server on port {port} did not start")


def req_json(port: int, method: str, path: str, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    payload = json.dumps(body).encode("utf-8") if body is not None else b""
    c.request(method, path, body=payload, headers=hdrs)
    r = c.getresponse()
    raw = r.read().decode("utf-8")
    c.close()
    return r.status, json.loads(raw) if raw else {}


def run_all():
    bin_path = "./build/oxnb_search_server"
    assert os.path.exists(bin_path), "Build server with TLS=1 first"
    tmp = tempfile.mkdtemp(prefix="oxnb_v4_")
    procs = []
    try:
        # --- TEST 1 & 8: AES-256-GCM Encrypted WAL + Snapshot + 1-Bit Tamper Rejection + --sandbox ---
        enc_key = secrets.token_hex(32)  # 256-bit AES key
        data_dir = os.path.join(tmp, "enc_data")
        audit_file = os.path.join(tmp, "audit.jsonl")
        p1 = free_port()
        proc1 = subprocess.Popen([
            bin_path, "--port", str(p1), "--data-dir", data_dir,
            "--encrypt-key-hex", enc_key, "--audit-log", audit_file,
            "--sandbox", "--quiet"
        ])
        procs.append(proc1)
        wait_up(p1)

        st, h = req_json(p1, "GET", "/health")
        assert st == 200 and h["version"] == "4.0.0"
        assert h["encryption_at_rest"] is True
        assert h["sandboxed"] is True
        assert h["audit_enabled"] is True
        assert h["mcp_enabled"] is True

        st, _ = req_json(p1, "POST", "/indexes", {"name": "vault"})
        assert st == 200
        st, _ = req_json(p1, "POST", "/indexes/vault/docs", {
            "id": "secret-1",
            "text": "Top secret sovereign financial ledger Ranchi",
            "payload": {"secret": "classified-999"}
        })
        assert st == 200

        # Verify on-disk WAL does NOT contain plaintext secret!
        wal_path = os.path.join(data_dir, "oxnb_search.wal")
        with open(wal_path, "rb") as f:
            wal_bytes = f.read()
        assert b"classified-999" not in wal_bytes, "Plaintext leaked to WAL!"
        assert b"ENC1:" in wal_bytes, "WAL not encrypted with ENC1 AES-256-GCM!"

        # Restart with same key -> must decrypt and recover seamlessly!
        proc1.terminate()
        proc1.wait(timeout=3)
        p1b = free_port()
        proc1b = subprocess.Popen([
            bin_path, "--port", str(p1b), "--data-dir", data_dir,
            "--encrypt-key-hex", enc_key, "--quiet"
        ])
        procs.append(proc1b)
        wait_up(p1b)
        st, sr = req_json(p1b, "POST", "/indexes/vault/search", {"query": "sovereign financial"})
        assert st == 200 and len(sr["hits"]) == 1 and sr["hits"][0]["id"] == "secret-1"
        proc1b.terminate()
        proc1b.wait(timeout=3)

        # RED-TEAM: Flip 1 byte in encrypted WAL ciphertext -> must reject tampered frame!
        tampered = bytearray(wal_bytes)
        tampered[-4] ^= 0xFF
        with open(wal_path, "wb") as f:
            f.write(tampered)
        p1c = free_port()
        proc1c = subprocess.Popen([
            bin_path, "--port", str(p1c), "--data-dir", data_dir,
            "--encrypt-key-hex", enc_key, "--quiet"
        ])
        procs.append(proc1c)
        wait_up(p1c)
        st, h_tamp = req_json(p1c, "GET", "/health")
        assert st == 200 and h_tamp["wal_tamper_failures"] >= 1, f"Tamper not detected: {h_tamp}"
        proc1c.terminate()
        proc1c.wait(timeout=3)
        print("  [PASS] 1. AES-256-GCM Encrypted WAL + Recovery + 1-Bit Tamper Rejection + Linux --sandbox verified!")

        # --- TEST 2, 5, 6, 7: MUVERA + 3-Way Hybrid (BM25 + Dense + Learned Sparse) + Profiler + MCP + Audit ---
        p2 = free_port()
        proc2 = subprocess.Popen([
            bin_path, "--port", str(p2), "--audit", "--quiet"
        ])
        procs.append(proc2)
        wait_up(p2)

        st, _ = req_json(p2, "POST", "/indexes", {"name": "ai"})
        assert st == 200
        docs = [
            {
                "id": "m1",
                "text": "quantum cryptography post quantum security",
                "vector": [1.0, 0.0, 0.0, 0.0],
                "sparse_vector": {"mlkem": 2.5, "lattice": 1.8},
                "multi_vectors": [[1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0]],
            },
            {
                "id": "m2",
                "text": "classic database btree storage engine",
                "vector": [0.0, 0.0, 1.0, 0.0],
                "sparse_vector": {"btree": 2.0, "sql": 1.5},
                "multi_vectors": [[0.0, 0.0, 1.0, 0.0], [0.0, 0.0, 0.0, 1.0]],
            },
        ]
        for d in docs:
            st, _ = req_json(p2, "POST", "/indexes/ai/docs", d)
            assert st == 200

        # 5. Google MUVERA Multi-Vector + Exact Chamfer Re-Ranking
        st, r_mv = req_json(p2, "POST", "/indexes/ai/search", {
            "multi_vectors": [[1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0]],
            "explain": True
        })
        assert st == 200 and r_mv["hits"][0]["id"] == "m1", f"MUVERA failed: {r_mv}"
        assert r_mv["hits"][0]["score"] > 1.99  # Exact Chamfer MaxSim = 1.0 + 1.0 = 2.0
        assert "profile" in r_mv and r_mv["profile"]["muvera_us"] >= 0.0
        print("  [PASS] 2. Google MUVERA Multi-Vector FDE + Exact Chamfer MaxSim (score=2.0) + Query Profiler verified!")

        # 6. 3-Way Hybrid: BM25 + Dense HNSW + Learned Sparse (SPLADE)
        st, r_3w = req_json(p2, "POST", "/indexes/ai/search", {
            "query": "quantum security",
            "vector": [1.0, 0.0, 0.0, 0.0],
            "sparse_vector": {"mlkem": 3.0},
            "explain": True
        })
        assert st == 200 and r_3w["hits"][0]["id"] == "m1"
        assert "profile" in r_3w and r_3w["profile"]["total_us"] > 0.0
        print("  [PASS] 3. 3-Way Hybrid (BM25 + Dense HNSW + Learned Sparse SPLADE) + Query Profiler verified!")

        # 7. Native MCP JSON-RPC 2.0 Server (initialize, tools/list, tools/call)
        st, mcp_init = req_json(p2, "POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert st == 200 and mcp_init["result"]["serverInfo"]["version"] == "4.0.0"
        st, mcp_list = req_json(p2, "POST", "/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = [t["name"] for t in mcp_list["result"]["tools"]]
        assert "oxnb_search" in tool_names and "oxnb_upsert" in tool_names
        st, mcp_call = req_json(p2, "POST", "/mcp", {
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "oxnb_search", "arguments": {"index": "ai", "query": "quantum"}}
        })
        assert st == 200 and mcp_call["result"]["isError"] is False
        inner = json.loads(mcp_call["result"]["content"][0]["text"])
        assert inner["hits"][0]["id"] == "m1"
        print("  [PASS] 4. Built-in Native MCP JSON-RPC 2.0 Server (initialize + tools/list + tools/call) verified!")

        # 2. Tamper-Evident SHA-256 Hash-Chained Audit Log Verification
        st, aud = req_json(p2, "GET", "/audit/verify")
        assert st == 200 and aud["valid"] is True and aud["entries"] >= 3 and len(aud["head_hash"]) == 64
        print(f"  [PASS] 5. SHA-256 Hash-Chained Audit Log verified ({aud['entries']} entries, head={aud['head_hash'][:12]}...)!")

        # --- TEST 3 & 4: Rate Limiter (429) + Score Obfuscation (--hide-raw-scores) ---
        p3 = free_port()
        proc3 = subprocess.Popen([
            bin_path, "--port", str(p3), "--rate-limit-rps", "2", "--rate-limit-burst", "3",
            "--hide-raw-scores", "--quiet"
        ])
        procs.append(proc3)
        wait_up(p3)

        st, _ = req_json(p3, "POST", "/indexes", {"name": "sec"})
        assert st == 200
        st, _ = req_json(p3, "POST", "/indexes/sec/docs", {"id": "s1", "text": "private medical record"})
        assert st == 200
        st, r_hide = req_json(p3, "POST", "/indexes/sec/search", {"query": "private medical"})
        assert st == 200 and r_hide["hits"][0]["id"] == "s1" and r_hide["hits"][0]["score"] == 0.0

        # Burst past limit -> must trigger 429 Too Many Requests
        got_429 = False
        for _ in range(10):
            st, _ = req_json(p3, "POST", "/indexes/sec/search", {"query": "private"})
            if st == 429:
                got_429 = True
                break
        assert got_429, "Rate limiter did not return 429 Too Many Requests!"
        print("  [PASS] 6. OWASP LLM09:2026 Score Obfuscation (--hide-raw-scores) + Token-Bucket Rate Limiter (429) verified!")

        print("\nALL 6/6 0xNB-Search v4.0.0 SOVEREIGN FORTRESS & AI-FRONTIER E2E GATES PASSED!")
    finally:
        for pr in procs:
            try:
                pr.terminate()
                pr.wait(timeout=2)
            except Exception:
                try:
                    pr.kill()
                except Exception:
                    pass
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    run_all()
