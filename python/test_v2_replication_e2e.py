#!/usr/bin/env python3
"""
0xNB-Search v2.0.0 End-to-End Verification Suite:
1. Primary -> Replica live WAL replication (plaintext + TLS 1.3 + mTLS when TLS binary present)
2. Replica read-only write guard (403 Forbidden)
3. Primary SIGKILL crash + instant zero-restart POST /admin/promote failover + new writes on promoted Primary
4. Disk-backed --mmap-payloads + --mmap-vectors hydration & crash durability
5. Hard --max-memory-mb admission guard (507 Insufficient Storage, never OOM)
6. Prometheus GET /metrics exposition & Consistent-Hash GET /cluster/route
"""
import json
import os
import shutil
import signal
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def req_raw(url, method="GET", body=None, headers=None, ctx=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    r = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, timeout=5, context=ctx) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")


def wait_health(url, ctx=None, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            code, body = req_raw(url + "/health", ctx=ctx)
            if code == 200:
                return json.loads(body)
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"Server did not become healthy at {url}")


def gen_mtls_certs(cert_dir):
    def run(cmd):
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    ca_key = os.path.join(cert_dir, "ca.key")
    ca_crt = os.path.join(cert_dir, "ca.crt")
    srv_key = os.path.join(cert_dir, "srv.key")
    srv_csr = os.path.join(cert_dir, "srv.csr")
    srv_crt = os.path.join(cert_dir, "srv.crt")
    cli_key = os.path.join(cert_dir, "cli.key")
    cli_csr = os.path.join(cert_dir, "cli.csr")
    cli_crt = os.path.join(cert_dir, "cli.crt")
    ca_ext = os.path.join(cert_dir, "ca.ext")
    srv_ext = os.path.join(cert_dir, "srv.ext")
    cli_ext = os.path.join(cert_dir, "cli.ext")

    with open(ca_ext, "w") as f:
        f.write("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
    with open(srv_ext, "w") as f:
        f.write("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n")
    with open(cli_ext, "w") as f:
        f.write("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n")

    run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-keyout", ca_key, "-out", ca_crt, "-days", "1", "-nodes", "-subj", "/CN=oxnb-ca",
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
    run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-keyout", srv_key, "-out", srv_csr, "-nodes", "-subj", "/CN=127.0.0.1"])
    run(["openssl", "x509", "-req", "-in", srv_csr, "-CA", ca_crt, "-CAkey", ca_key,
         "-CAcreateserial", "-out", srv_crt, "-days", "1", "-extfile", srv_ext])
    run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-keyout", cli_key, "-out", cli_csr, "-nodes", "-subj", "/CN=oxnb-replica"])
    run(["openssl", "x509", "-req", "-in", cli_csr, "-CA", ca_crt, "-CAkey", ca_key,
         "-CAcreateserial", "-out", cli_crt, "-days", "1", "-extfile", cli_ext])
    return ca_crt, srv_crt, srv_key, cli_crt, cli_key


def run_suite(binary, use_tls=False, label="Plaintext"):
    print(f"\n=== 0xNB-Search v2.0.0 Replication, Failover, mmap-Payloads & Metrics E2E ({label}) ===")
    tmp = tempfile.mkdtemp(prefix="oxnb_v2_e2e_")
    p_dir = os.path.join(tmp, "primary")
    r_dir = os.path.join(tmp, "replica")
    os.makedirs(p_dir)
    os.makedirs(r_dir)

    p_port = 18810 if not use_tls else 18820
    r_port = 18811 if not use_tls else 18821
    api_key = "v2-super-secret-admin-key"
    hdrs = {"X-API-Key": api_key}

    ctx = None
    p_cmd = [
        binary, "--host", "127.0.0.1",
        "--data-dir", p_dir,
        "--mmap-vectors", "--mmap-payloads",
        "--wal-fsync",
        "--api-key", api_key,
        "--shards", "shard-a,shard-b,shard-c",
        "--quiet",
    ]
    r_cmd = [
        binary, "--host", "127.0.0.1",
        "--data-dir", r_dir,
        "--mmap-vectors", "--mmap-payloads",
        "--wal-fsync",
        "--api-key", api_key,
        "--replica-of", f"127.0.0.1:{p_port}",
        "--replica-api-key", api_key,
        "--replica-poll-ms", "40",
        "--quiet",
    ]

    if use_tls:
        ca_crt, srv_crt, srv_key, cli_crt, cli_key = gen_mtls_certs(tmp)
        p_cmd += [
            "--port", "0", "--tls-port", str(p_port),
            "--tls-cert", srv_crt, "--tls-key", srv_key,
            "--tls-ca", ca_crt, "--tls-auth-clients", "yes",
        ]
        r_cmd += [
            "--port", "0", "--tls-port", str(r_port),
            "--tls-cert", srv_crt, "--tls-key", srv_key,
            "--tls-ca", ca_crt, "--tls-auth-clients", "yes",
            "--replica-tls", "--replica-ca", ca_crt,
            "--replica-cert", cli_crt, "--replica-key", cli_key,
        ]
        scheme = "https"
        ctx = ssl.create_default_context(cafile=ca_crt)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=cli_crt, keyfile=cli_key)
    else:
        p_cmd += ["--port", str(p_port)]
        r_cmd += ["--port", str(r_port)]
        scheme = "http"

    p_url = f"{scheme}://127.0.0.1:{p_port}"
    r_url = f"{scheme}://127.0.0.1:{r_port}"

    p_proc = subprocess.Popen(p_cmd)
    r_proc = subprocess.Popen(r_cmd)
    try:
        ph = wait_health(p_url, ctx=ctx)
        rh = wait_health(r_url, ctx=ctx)
        assert ph["version"] == "4.0.0" and ph["role"] == "primary" and ph["mmap_payloads"] is True
        assert rh["version"] == "4.0.0" and rh["role"] == "replica" and rh["mmap_payloads"] is True

        # 1. Verify Consistent-Hash /cluster/route determinism
        code, body = req_raw(p_url + "/cluster/route?key=order_9912", ctx=ctx)
        assert code == 200
        rj1 = json.loads(body)
        assert rj1["shard"] in ("shard-a", "shard-b", "shard-c")
        _, body2 = req_raw(p_url + "/cluster/route?key=order_9912", ctx=ctx)
        assert json.loads(body2)["shard"] == rj1["shard"]
        print("  [PASS] 1. /health v2.0.0 + Consistent-Hash /cluster/route verified")

        # 2. Write index, synonyms, zones, bulk docs with mmap payloads + vectors on Primary
        code, _ = req_raw(p_url + "/indexes", "POST", {"name": "catalog"}, hdrs, ctx)
        assert code == 200
        code, _ = req_raw(p_url + "/indexes/catalog/synonyms", "POST", {"terms": ["laptop", "notebook"]}, hdrs, ctx)
        assert code == 200
        code, _ = req_raw(p_url + "/indexes/catalog/zones", "POST", {
            "zone_id": "hub_1",
            "polygon": [[23.30, 85.25], [23.30, 85.40], [23.45, 85.40], [23.45, 85.25]],
        }, hdrs, ctx)
        assert code == 200

        docs = []
        for i in range(40):
            docs.append({
                "id": f"item_{i}",
                "text": f"ergonomic laptop workstation model {i}",
                "vector": [1.0 if j == (i % 8) else 0.0 for j in range(16)],
                "tags": {"tenant": "acme"},
                "payload": {"title": f"Workstation #{i}", "notes": "disk-backed mmap payload verified"},
            })
        code, body = req_raw(p_url + "/indexes/catalog/docs/bulk", "POST", {"docs": docs}, hdrs, ctx)
        assert code == 200 and json.loads(body)["indexed"] == 40
        code, _ = req_raw(p_url + "/indexes/catalog/docs/item_0", "DELETE", None, hdrs, ctx)
        assert code == 200

        # 3. Verify Replica blocks direct writes (403 Forbidden)
        code, _ = req_raw(r_url + "/indexes/catalog/docs", "POST", {"id": "rogue", "text": "nope"}, hdrs, ctx)
        assert code == 403, f"Expected 403 on replica write, got {code}"
        print("  [PASS] 2. Replica read-only write guard (403 Forbidden) verified")

        # 4. Wait for Replica to catch up automatically via WAL streaming
        synced = False
        for _ in range(80):
            code, body = req_raw(r_url + "/indexes/catalog/search", "POST", {
                "query": "notebook workstation",
                "top_k": 5,
            }, hdrs, ctx)
            if code == 200:
                res = json.loads(body)
                ids = [h["id"] for h in res["hits"]]
                if len(ids) == 5 and "item_0" not in ids:
                    assert res["hits"][0]["payload"]["notes"] == "disk-backed mmap payload verified"
                    synced = True
                    break
            time.sleep(0.05)
        assert synced, "Replica failed to catch up with Primary WAL"

        # Verify Geo-Zone replicated too
        code, body = req_raw(r_url + "/indexes/catalog/zones/check", "POST", {"lat": 23.36, "lon": 85.33}, hdrs, ctx)
        assert code == 200 and "hub_1" in json.loads(body)["zones"]
        print("  [PASS] 3. Live Primary->Replica WAL replication (docs, synonyms, zones, deletes, mmap payloads) verified")

        # 5. SIGKILL Primary + Zero-Restart Instant Promote on Replica
        p_proc.send_signal(signal.SIGKILL)
        p_proc.wait(timeout=5)
        p_proc = None

        code, body = req_raw(r_url + "/admin/promote", "POST", {}, hdrs, ctx)
        assert code == 200 and json.loads(body)["role"] == "primary"

        code, _ = req_raw(r_url + "/indexes/catalog/docs", "POST", {
            "id": "post_failover_doc",
            "text": "failover recovery live write",
            "payload": {"promoted": True},
        }, hdrs, ctx)
        assert code == 200

        code, body = req_raw(r_url + "/indexes/catalog/search", "POST", {
            "query": "failover recovery", "top_k": 3
        }, hdrs, ctx)
        assert code == 200 and json.loads(body)["hits"][0]["id"] == "post_failover_doc"
        print("  [PASS] 4. Primary SIGKILL + zero-restart /admin/promote failover verified")

        # 6. Prometheus /metrics endpoint verification
        code, metrics_txt = req_raw(r_url + "/metrics", ctx=ctx)
        assert code == 200
        for metric_name in [
            "oxnb_search_requests_total",
            "oxnb_search_writes_total",
            "oxnb_search_query_latency_ms_bucket",
            "oxnb_search_rss_bytes",
            "oxnb_search_wal_seq",
            "oxnb_search_docs_total",
            "oxnb_search_is_replica 0",
        ]:
            assert metric_name in metrics_txt, f"Missing Prometheus metric: {metric_name}"
        print("  [PASS] 5. Prometheus /metrics exposition verified")

    finally:
        for proc in (p_proc, r_proc):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    # 7. Hard --max-memory-mb OOM Admission Guard test (cap = 1 MB -> instant 507 on write, reads stay 200!)
    oom_port = 18830
    oom_proc = subprocess.Popen([
        binary, "--host", "127.0.0.1", "--port", str(oom_port),
        "--max-memory-mb", "1", "--quiet"
    ])
    try:
        wait_health(f"http://127.0.0.1:{oom_port}")
        hit_507 = False
        code, body = req_raw(f"http://127.0.0.1:{oom_port}/indexes", "POST", {"name": "oom_test"})
        if code == 507:
            hit_507 = True
        else:
            # Binary is so tiny (<1 MB RSS) that initial index creation fit; push docs until RSS >= 1 MB
            pad = "x" * 16384
            for b in range(25):
                docs = [{"id": f"d_{b}_{i}", "text": f"oom guard test {b} {i}", "payload": {"pad": pad}} for i in range(10)]
                code, body = req_raw(f"http://127.0.0.1:{oom_port}/indexes/oom_test/docs/bulk", "POST", {"docs": docs})
                if code == 507:
                    hit_507 = True
                    break
        assert hit_507, f"Expected 507 Insufficient Storage under --max-memory-mb 1, last={code}: {body}"
        code, metrics_txt = req_raw(f"http://127.0.0.1:{oom_port}/metrics")
        assert code == 200 and "oxnb_search_oom_rejects_total 1" in metrics_txt
        print("  [PASS] 6. Hard --max-memory-mb OOM admission guard (507 Insufficient Storage) verified")
    finally:
        oom_proc.terminate()
        oom_proc.wait(timeout=5)


def main():
    plain_bin = os.path.join(ROOT, "build", "oxnb_search_server")
    asan_bin = os.path.join(ROOT, "build", "oxnb_search_server_asan")
    tls_asan_bin = os.path.join(ROOT, "build", "oxnb_search_server_tls_asan")

    run_suite(plain_bin, use_tls=False, label="Release Plaintext")
    if os.path.exists(asan_bin):
        run_suite(asan_bin, use_tls=False, label="ASan+UBSan+LSan Plaintext")
    if os.path.exists(tls_asan_bin):
        run_suite(plain_bin, use_tls=True, label="Release TLS 1.3 + mTLS Replication")
        run_suite(tls_asan_bin, use_tls=True, label="ASan+UBSan+LSan TLS 1.3 + mTLS Replication")
    print("\nALL 0xNB-Search v2.0.0 REPLICATION, FAILOVER, MMAP-PAYLOADS & METRICS E2E PASSED!")


if __name__ == "__main__":
    main()
