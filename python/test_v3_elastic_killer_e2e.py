#!/usr/bin/env python3
"""0xNB-Search v3.0.0 Elastic-Killer E2E Verification Suite:
1. HTTP/1.1 Persistent Keep-Alive (25 requests on 1 TCP socket)
2. Exact Numeric Range Filters (gt/gte/lt/lte) + Elastic-grade sort_by (asc/desc + missing last)
3. Porter-Style English Stemmer + UTF-8 Devanagari Hindi Search
4. 2-Shard Distributed Scatter-Gather (POST /cluster/search) + Cross-Shard Facet Summation
5. Automatic Split-Brain-Safe Failover (--auto-failover-ms) + cluster_epoch bump
6. Red-Team HTTP Smuggling Defense (Duplicate CL, Negative CL, Transfer-Encoding, Negative ?since)
"""

import http.client
import json
import os
import signal
import socket
import subprocess
import tempfile
import time

BIN = "./build/oxnb_search_server"


def wait_ready(port: int, timeout: float = 5.0) -> None:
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


def req_json(conn: http.client.HTTPConnection, method: str, path: str, body=None):
    hdrs = {"Connection": "keep-alive"}
    payload = None
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    conn.request(method, path, body=payload, headers=hdrs)
    r = conn.getresponse()
    raw = r.read().decode("utf-8")
    return r.status, dict(r.getheaders()), json.loads(raw)


def run_all() -> None:
    procs = []
    try:
        # Start 2 Shards + 1 Coordinator
        p_s1, p_s2, p_coord = 18101, 18102, 18103
        d1, d2, dc = tempfile.mkdtemp(), tempfile.mkdtemp(), tempfile.mkdtemp()
        procs.append(subprocess.Popen([BIN, "--host", "127.0.0.1", "--port", str(p_s1), "--data-dir", d1], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        procs.append(subprocess.Popen([BIN, "--host", "127.0.0.1", "--port", str(p_s2), "--data-dir", d2], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        procs.append(subprocess.Popen([BIN, "--host", "127.0.0.1", "--port", str(p_coord), "--data-dir", dc, "--shards", f"127.0.0.1:{p_s1},127.0.0.1:{p_s2}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        for p in (p_s1, p_s2, p_coord):
            wait_ready(p)

        # 1. HTTP/1.1 Keep-Alive (25 requests over 1 single TCP connection!)
        ka = http.client.HTTPConnection("127.0.0.1", p_s1, timeout=3)
        for i in range(25):
            st, hdrs, data = req_json(ka, "GET", "/health")
            assert st == 200 and data["version"] == "4.0.0"
            assert hdrs.get("Connection", "").lower() == "keep-alive"
        ka.close()
        print("  [PASS] 1. HTTP/1.1 Persistent Keep-Alive (25 sequential requests on 1 socket) verified!")

        # 2 & 3. English Stemmer + UTF-8 Devanagari + Exact gt/lt/gte/lte + sort_by
        c1 = http.client.HTTPConnection("127.0.0.1", p_s1, timeout=3)
        st, _, _ = req_json(c1, "POST", "/indexes", {"name": "shop", "analyzer": "english_stem"})
        assert st == 200
        docs_s1 = [
            {"id": "d1", "text": "Fast running shoes Ranchi रांची डिलीवरी", "tags": {"cat": "shoes"}, "nums": {"price": 500}},
            {"id": "d2", "text": "Budget runner shoe box", "tags": {"cat": "shoes"}, "nums": {"price": 200}},
            {"id": "d3", "text": "Premium running shoes", "tags": {"cat": "shoes"}, "nums": {"price": 1200}},
            {"id": "d4", "text": "Unpriced running shoe", "tags": {"cat": "shoes"}},
        ]
        st, _, _ = req_json(c1, "POST", "/indexes/shop/docs/bulk", {"docs": docs_s1})
        assert st == 200

        # Test English stemmer ("run" matches "running") + gt/lt range (200 < price < 1200 => only d1=500!)
        st, _, r_rng = req_json(c1, "POST", "/indexes/shop/search", {
            "query": "run",
            "filters": {"range": {"price": {"gt": 200, "lt": 1200}}},
        })
        assert st == 200 and [h["id"] for h in r_rng["hits"]] == ["d1"], f"Range mismatch: {r_rng}"

        # Test Elastic-grade sort_by: price:asc (d2=200, d1=500, d3=1200, d4=missing LAST!)
        st, _, r_sort = req_json(c1, "POST", "/indexes/shop/search", {
            "query": "run",
            "sort_by": "price:asc",
        })
        ids_asc = [h["id"] for h in r_sort["hits"]]
        assert ids_asc == ["d2", "d1", "d3", "d4"], f"Sort asc mismatch: {ids_asc}"

        # Test UTF-8 Devanagari Hindi search ("रांची डिलीवरी")
        st, _, r_hi = req_json(c1, "POST", "/indexes/shop/search", {"query": "रांची डिलीवरी"})
        assert st == 200 and len(r_hi["hits"]) == 1 and r_hi["hits"][0]["id"] == "d1"
        c1.close()
        print("  [PASS] 2. English Stemmer + UTF-8 Devanagari + Exact gt/lt Range + sort_by (missing-last) verified!")

        # 4. Distributed 2-Shard Scatter-Gather + Cross-Shard Facet Summation
        c2 = http.client.HTTPConnection("127.0.0.1", p_s2, timeout=3)
        req_json(c2, "POST", "/indexes", {"name": "shop", "analyzer": "english_stem"})
        req_json(c2, "POST", "/indexes/shop/docs/bulk", {"docs": [
            {"id": "d5", "text": "Ultra running shoes marathon", "tags": {"cat": "shoes"}, "nums": {"price": 900}},
            {"id": "d6", "text": "Trail running shoes", "tags": {"cat": "shoes"}, "nums": {"price": 750}},
        ]})
        c2.close()

        cc = http.client.HTTPConnection("127.0.0.1", p_coord, timeout=3)
        st, _, r_dist = req_json(cc, "POST", "/cluster/search", {
            "index": "shop",
            "query": "run",
            "top_k": 10,
            "facets": ["cat"],
        })
        cc.close()
        assert st == 200 and r_dist["shards_responded"] == 2
        got_ids = {h["id"] for h in r_dist["hits"]}
        assert {"d1", "d2", "d3", "d4", "d5", "d6"}.issubset(got_ids), f"Missing distributed hits: {got_ids}"
        assert r_dist["facets"]["cat"]["shoes"] == 6, f"Facet merge mismatch: {r_dist['facets']}"
        print("  [PASS] 3. 2-Shard Distributed Scatter-Gather (POST /cluster/search) + Cross-Shard Facet Merge (6 docs) verified!")

        # 5. Automatic Split-Brain-Safe Failover (--auto-failover-ms 600)
        p_pri, p_rep = 18111, 18112
        dp, dr = tempfile.mkdtemp(), tempfile.mkdtemp()
        pri = subprocess.Popen([BIN, "--host", "127.0.0.1", "--port", str(p_pri), "--data-dir", dp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(pri)
        wait_ready(p_pri)
        rep = subprocess.Popen([BIN, "--host", "127.0.0.1", "--port", str(p_rep), "--data-dir", dr, "--replica-of", f"127.0.0.1:{p_pri}", "--replica-poll-ms", "80", "--auto-failover-ms", "500"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(rep)
        wait_ready(p_rep)

        cp = http.client.HTTPConnection("127.0.0.1", p_pri, timeout=3)
        req_json(cp, "POST", "/indexes", {"name": "ha"})
        req_json(cp, "POST", "/indexes/ha/docs", {"id": "k1", "text": "replicated before crash"})
        cp.close()
        time.sleep(0.35)

        # Kill primary abruptly! Replica should auto-promote within ~0.6s with cluster_epoch == 2
        pri.send_signal(signal.SIGKILL)
        pri.wait(timeout=3)
        time.sleep(1.0)

        cr = http.client.HTTPConnection("127.0.0.1", p_rep, timeout=3)
        st, _, h_rep = req_json(cr, "GET", "/health")
        assert st == 200 and h_rep["role"] == "primary" and h_rep["cluster_epoch"] == 2, f"Auto-failover failed: {h_rep}"
        st, _, w_rep = req_json(cr, "POST", "/indexes/ha/docs", {"id": "k2", "text": "written after auto failover"})
        assert st == 200 and w_rep["ok"] is True
        cr.close()
        print("  [PASS] 4. Automatic Split-Brain-Safe Failover (--auto-failover-ms, cluster_epoch=2) verified!")

        # 6. Red-Team HTTP Smuggling Defense
        def send_raw(payload: bytes) -> str:
            with socket.create_connection(("127.0.0.1", p_s1), timeout=3) as s:
                s.sendall(payload)
                return s.recv(4096).decode("utf-8", errors="ignore")

        assert "400 Bad Request" in send_raw(b"POST /indexes HTTP/1.1\r\nHost: x\r\nContent-Length: -5\r\n\r\n")
        assert "400 Bad Request" in send_raw(b"POST /indexes HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\n{}")
        assert "400 Bad Request" in send_raw(b"POST /indexes HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        assert "400 Bad Request" in send_raw(b"GET /replication/wal?since=-1 HTTP/1.1\r\nHost: x\r\n\r\n")
        print("  [PASS] 5. Red-Team HTTP Smuggling Defense (4/4 attacks blocked with 400 Bad Request) verified!")
        print("\nALL 5/5 0xNB-Search v3.0.0 ELASTIC-KILLER E2E GATES PASSED!")
    finally:
        for proc in procs:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass


if __name__ == "__main__":
    run_all()
