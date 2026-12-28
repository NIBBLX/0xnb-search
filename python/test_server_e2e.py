import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error

sys.path.insert(0, os.path.dirname(__file__))
from oxnb_search import EmbeddedSearch, HttpSearchClient


def test_embedded_sdk():
    eng = EmbeddedSearch("./build/liboxnb_search.so")
    eng.create_index("logistics", indian_address=True)
    eng.upsert("logistics", {
        "id": "AWB9001",
        "text": "Lalpur Chowk near Hari Om Tower Ranchi 834001",
        "vector": [1.0, 0.0, 0.0, 0.0],
        "geo": {"lat": 23.36, "lon": 85.33},
        "tags": {"hub": "Ranchi", "status": "FREE"},
        "nums": {"rating": 4.9, "load": 1},
        "payload": {"rider": "Ravi"},
    })
    res = eng.search("logistics", {
        "query": "lalpr chwk nr hariom twr",
        "typos": 2,
        "vector": [1.0, 0.0, 0.0, 0.0],
        "filters": {"eq": {"hub": "Ranchi"}},
        "facets": ["hub", "status"],
        "top_k": 5,
    })
    assert len(res["hits"]) == 1 and res["hits"][0]["id"] == "AWB9001", res
    assert res["facets"]["status"]["FREE"] == 1
    eng.close()
    print("[PASS] Embedded Python SDK (Indian Address + Hybrid RRF + Facets)")


def wait_health(client: HttpSearchClient):
    for _ in range(50):
        try:
            code, body = client.health()
            if code == 200 and body.get("ok"):
                return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError("Server did not become healthy")


def test_http_server_redteam_and_wal(bin_path="./build/oxnb_search_server"):
    port = 17701
    data_dir = tempfile.mkdtemp(prefix="oxnb_search_e2e_")
    srv = subprocess.Popen(
        [bin_path, "--port", str(port), "--data-dir", data_dir, "--wal-fsync", "--quiet"]
    )
    client = HttpSearchClient(f"http://127.0.0.1:{port}")
    try:
        wait_health(client)
        code, _ = client.create_index("courier", analyzer="indian_address")
        assert code == 200
        code, _ = client.upsert("courier", {
            "id": "R1",
            "text": "Harmu Road near Sahjanand Chowk Ranchi 834002",
            "vector": [0.9, 0.1, 0.0, 0.0],
            "geo": {"lat": 23.35, "lon": 85.31},
            "tags": {"status": "FREE", "zone": "Ranchi"},
            "nums": {"rating": 4.8, "load": 1},
        })
        assert code == 200

        # Geo-Polygon + Fuzzy + Dispatch Formula Boost
        code, res = client.search("courier", {
            "query": "harmu rd nr sahjanand chwk",
            "typos": 2,
            "filters": {
                "eq": {"status": "FREE"},
                "geo_polygon": [[23.30, 85.25], [23.30, 85.40], [23.42, 85.40], [23.42, 85.25]],
            },
            "boosts": {
                "distance_decay": {"lat": 23.35, "lon": 85.31, "weight": 3.0, "scale_km": 2.0},
                "nums": {"rating": 1.0, "load": -0.5},
            },
            "facets": ["status", "zone"],
        })
        assert code == 200 and len(res["hits"]) == 1 and res["hits"][0]["id"] == "R1", res

        # Red-Team 1: JSON depth bomb (must return 400, not crash)
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        bomb = ("[" * 50) + ("]" * 50)
        req = f"POST /indexes/courier/search HTTP/1.1\r\nHost: x\r\nContent-Length: {len(bomb)}\r\n\r\n{bomb}"
        s.sendall(req.encode())
        raw = s.recv(1024)
        s.close()
        assert b"400 Bad Request" in raw, raw

        # Red-Team 2: Oversized Content-Length (must return 413, not OOM)
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.sendall(b"POST /indexes/courier/docs HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999\r\n\r\n{}")
        raw = s.recv(1024)
        s.close()
        assert b"413 Payload Too Large" in raw, raw

        # Red-Team 3: Malformed HTTP garbage
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.sendall(b"\xff\xfe\xfd\x00\r\n\r\n")
        s.recv(1024)
        s.close()

        # Hard SIGKILL & WAL-fsync Crash Recovery
        srv.send_signal(signal.SIGKILL)
        srv.wait()

        srv = subprocess.Popen(
            [bin_path, "--port", str(port), "--data-dir", data_dir, "--wal-fsync", "--quiet"]
        )
        wait_health(client)
        code, res2 = client.search("courier", {"query": "harmu", "top_k": 5})
        assert code == 200 and len(res2["hits"]) == 1 and res2["hits"][0]["id"] == "R1", res2
        print(f"[PASS] HTTP Server E2E + Red-Team Fuzz + SIGKILL WAL Recovery ({bin_path})")
    finally:
        if srv.poll() is None:
            srv.terminate()
            srv.wait()
        shutil.rmtree(data_dir, ignore_errors=True)


if __name__ == "__main__":
    test_embedded_sdk()
    test_http_server_redteam_and_wal("./build/oxnb_search_server")
    if os.path.exists("./build/oxnb_search_server_asan"):
        test_http_server_redteam_and_wal("./build/oxnb_search_server_asan")
    print("ALL PYTHON E2E & RED-TEAM TESTS PASSED!")
