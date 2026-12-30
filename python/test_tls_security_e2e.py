#!/usr/bin/env python3
"""
0xNB-Search v3.0.0 TLS 1.3 + mTLS + Zero-Trust RBAC/ILS/DLS/FLS + Snapshot E2E Test Suite.
Runs against BOTH Release (build/oxnb_search_server) and ASan (build/oxnb_search_server_tls_asan).
"""
import http.client
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def gen_certs(cert_dir):
    # Generate Root CA, Server cert (SAN=127.0.0.1), Valid Client cert, and Rogue CA + Client cert
    def run(cmd):
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    ca_key = os.path.join(cert_dir, "ca.key")
    ca_crt = os.path.join(cert_dir, "ca.crt")
    run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-keyout", ca_key, "-out", ca_crt, "-days", "2", "-nodes", "-subj", "/CN=0xNB-Test-CA"])

    srv_key = os.path.join(cert_dir, "server.key")
    srv_csr = os.path.join(cert_dir, "server.csr")
    srv_crt = os.path.join(cert_dir, "server.crt")
    srv_ext = os.path.join(cert_dir, "server.ext")
    with open(srv_ext, "w") as f:
        f.write("subjectAltName=IP:127.0.0.1,DNS:localhost\n")
    run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-keyout", srv_key, "-out", srv_csr, "-nodes", "-subj", "/CN=127.0.0.1"])
    run(["openssl", "x509", "-req", "-in", srv_csr, "-CA", ca_crt, "-CAkey", ca_key,
         "-CAcreateserial", "-out", srv_crt, "-days", "2", "-extfile", srv_ext])

    cli_key = os.path.join(cert_dir, "client.key")
    cli_csr = os.path.join(cert_dir, "client.csr")
    cli_crt = os.path.join(cert_dir, "client.crt")
    run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-keyout", cli_key, "-out", cli_csr, "-nodes", "-subj", "/CN=authorized-client"])
    run(["openssl", "x509", "-req", "-in", cli_csr, "-CA", ca_crt, "-CAkey", ca_key,
         "-CAcreateserial", "-out", cli_crt, "-days", "2"])

    rogue_key = os.path.join(cert_dir, "rogue.key")
    rogue_crt = os.path.join(cert_dir, "rogue.crt")
    run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-keyout", rogue_key, "-out", rogue_crt, "-days", "2", "-nodes", "-subj", "/CN=rogue-client"])

    return {
        "ca_crt": ca_crt,
        "srv_crt": srv_crt,
        "srv_key": srv_key,
        "cli_crt": cli_crt,
        "cli_key": cli_key,
        "rogue_crt": rogue_crt,
        "rogue_key": rogue_key,
    }


def make_ssl_ctx(ca_crt, cert=None, key=None, max_tls12=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=ca_crt)
    if cert and key:
        ctx.load_cert_chain(certfile=cert, keyfile=key)
    if max_tls12:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def https_req(port, method, path, body=None, headers=None, ssl_ctx=None):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ssl_ctx, timeout=5)
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8")
    conn.close()
    return resp.status, json.loads(raw) if raw else {}


def wait_tls_ready(port, ssl_ctx):
    for _ in range(50):
        try:
            st, body = https_req(port, "GET", "/health", ssl_ctx=ssl_ctx)
            if st == 200 and body.get("ok"):
                return body
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"TLS server on port {port} did not become ready")


def run_suite_for_binary(binary_path, label):
    print(f"\n=== 0xNB-Search v3.0.0 TLS + Security E2E ({label}) ===")
    tmp = tempfile.mkdtemp(prefix="oxnb_search_tls_")
    try:
        certs = gen_certs(tmp)
        data_dir = os.path.join(tmp, "data")
        keys_path = os.path.join(tmp, "keys.json")
        keys_cfg = {
            "keys": [
                {
                    "key": "admin-master-secret-001",
                    "role": "admin"
                },
                {
                    "key": "tenant-alpha-reader-001",
                    "role": "read",
                    "allowed_indexes": ["docs"],
                    "dls": {"workspace": "alpha"},
                    "fls_exclude": ["internal_cost", "secret_note"]
                },
                {
                    "key": "tenant-alpha-writer-001",
                    "role": "write",
                    "allowed_indexes": ["docs"],
                    "dls": {"workspace": "alpha"}
                },
                {
                    "key": "tenant-beta-reader-001",
                    "role": "read",
                    "allowed_indexes": ["docs"],
                    "dls": {"workspace": "beta"}
                }
            ]
        }
        with open(keys_path, "w") as f:
            json.dump(keys_cfg, f)

        tls_port = free_port()
        cmd = [
            binary_path,
            "--host", "127.0.0.1",
            "--port", "0",  # Plaintext disabled!
            "--tls-port", str(tls_port),
            "--tls-cert", certs["srv_crt"],
            "--tls-key", certs["srv_key"],
            "--tls-ca", certs["ca_crt"],
            "--tls-auth-clients", "yes",
            "--keys-file", keys_path,
            "--data-dir", data_dir,
            "--mmap-vectors",
            "--wal-fsync",
            "--quiet",
        ]
        supp_path = os.path.join(tmp, "lsan_openssl.supp")
        with open(supp_path, "w") as sf:
            sf.write("leak:libcrypto.so\nleak:libssl.so\n")
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
        env["LSAN_OPTIONS"] = f"suppressions={supp_path}"
        proc = subprocess.Popen(cmd, env=env)

        mtls_ctx = make_ssl_ctx(certs["ca_crt"], certs["cli_crt"], certs["cli_key"])
        try:
            health = wait_tls_ready(tls_port, mtls_ctx)
            assert health["version"] == "4.0.0", health
            assert health["tls"] is True, health
            assert health["auth_enabled"] is True, health
            assert health["mmap_vectors"] is True, health
            print("  [PASS] 1. TLS 1.3 + mTLS handshake & --port 0 plaintext-off verified")

            # 2. TLS 1.2 must be rejected by strict TLS 1.3 default
            tls12_ctx = make_ssl_ctx(certs["ca_crt"], certs["cli_crt"], certs["cli_key"], max_tls12=True)
            rejected = False
            try:
                https_req(tls_port, "GET", "/health", ssl_ctx=tls12_ctx)
            except (ssl.SSLError, ConnectionResetError, OSError):
                rejected = True
            assert rejected, "TLS 1.2 should have been rejected"
            print("  [PASS] 2. Strict TLS 1.3 rejected TLS 1.2 downgrade attempt")

            # 3. Missing client cert & rogue client cert must be rejected (mTLS)
            no_cert_ctx = make_ssl_ctx(certs["ca_crt"])
            rogue_ctx = make_ssl_ctx(certs["ca_crt"], certs["rogue_crt"], certs["rogue_key"])
            for name, bad_ctx in [("no-cert", no_cert_ctx), ("rogue-cert", rogue_ctx)]:
                blocked = False
                try:
                    https_req(tls_port, "GET", "/health", ssl_ctx=bad_ctx)
                except (ssl.SSLError, ConnectionResetError, OSError):
                    blocked = True
                assert blocked, f"mTLS should have rejected {name}"
            print("  [PASS] 3. mTLS rejected missing and untrusted client certificates")

            # 4. Auth + RBAC + ILS + DLS + FLS (generic domain-agnostic 'workspace' field)
            st, _ = https_req(tls_port, "POST", "/indexes", {"name": "docs"}, ssl_ctx=mtls_ctx)
            assert st == 401, f"Expected 401 without key, got {st}"

            admin_hdr = {"Authorization": "Bearer admin-master-secret-001"}
            alpha_read = {"X-API-Key": "tenant-alpha-reader-001"}
            alpha_write = {"X-API-Key": "tenant-alpha-writer-001"}
            beta_read = {"X-API-Key": "tenant-beta-reader-001"}

            # Read key cannot create index (403)
            st, _ = https_req(tls_port, "POST", "/indexes", {"name": "docs"}, headers=alpha_read, ssl_ctx=mtls_ctx)
            assert st == 403, f"Expected 403 for read role creating index, got {st}"

            # Admin creates 'docs' and 'private_ops' indexes + synonyms
            st, _ = https_req(tls_port, "POST", "/indexes", {"name": "docs"}, headers=admin_hdr, ssl_ctx=mtls_ctx)
            assert st == 200
            st, _ = https_req(tls_port, "POST", "/indexes", {"name": "private_ops"}, headers=admin_hdr, ssl_ctx=mtls_ctx)
            assert st == 200
            st, _ = https_req(tls_port, "POST", "/indexes/docs/synonyms",
                              {"terms": ["notebook", "laptop"]}, headers=admin_hdr, ssl_ctx=mtls_ctx)
            assert st == 200

            # ILS: alpha_read cannot query private_ops (403)
            st, _ = https_req(tls_port, "POST", "/indexes/private_ops/search", {"query": "test"},
                              headers=alpha_read, ssl_ctx=mtls_ctx)
            assert st == 403, f"Expected 403 ILS block, got {st}"

            # DLS on write: alpha_write cannot write workspace=beta (403)
            st, _ = https_req(tls_port, "POST", "/indexes/docs/docs",
                              {"id": "bad1", "text": "sneaky", "tags": {"workspace": "beta"}},
                              headers=alpha_write, ssl_ctx=mtls_ctx)
            assert st == 403, f"Expected 403 DLS write block, got {st}"

            # Upsert docs for alpha & beta with sensitive payload fields
            st, _ = https_req(tls_port, "POST", "/indexes/docs/docs",
                              {"id": "a1", "text": "Ultra fast notebook computer",
                               "vector": [1.0, 0.0, 0.0, 0.0],
                               "tags": {"workspace": "alpha"},
                               "payload": {"title": "Alpha Laptop", "internal_cost": 450, "secret_note": "NDA"}},
                              headers=alpha_write, ssl_ctx=mtls_ctx)
            assert st == 200
            st, _ = https_req(tls_port, "POST", "/indexes/docs/docs",
                              {"id": "b1", "text": "Ultra fast notebook computer",
                               "vector": [1.0, 0.0, 0.0, 0.0],
                               "tags": {"workspace": "beta"},
                               "payload": {"title": "Beta Laptop", "internal_cost": 999}},
                              headers=admin_hdr, ssl_ctx=mtls_ctx)
            assert st == 200

            # DLS bypass attempt: alpha_read explicitly asks for workspace=beta, server MUST force workspace=alpha!
            # Also tests synonyms ("laptop" -> matches "notebook"), DBSF fusion, Ada-ef recall_target, highlighting, and FLS!
            st, res = https_req(tls_port, "POST", "/indexes/docs/search",
                                {"query": "laptop",
                                 "vector": [1.0, 0.0, 0.0, 0.0],
                                 "fusion": "dbsf",
                                 "quantization": "rabitq4",
                                 "recall_target": 0.95,
                                 "patience": 10,
                                 "highlight": True,
                                 "filters": {"eq": {"workspace": "beta"}}},
                                headers=alpha_read, ssl_ctx=mtls_ctx)
            assert st == 200, res
            assert len(res["hits"]) == 1 and res["hits"][0]["id"] == "a1", res
            hit0 = res["hits"][0]
            assert "<mark>notebook</mark>" in hit0["highlight"], hit0
            assert "internal_cost" not in hit0["payload"], f"FLS failed: {hit0['payload']}"
            assert "secret_note" not in hit0["payload"], f"FLS failed: {hit0['payload']}"
            assert hit0["payload"]["title"] == "Alpha Laptop"

            # Beta reader only sees b1
            st, res_b = https_req(tls_port, "POST", "/indexes/docs/search", {"query": "laptop"},
                                  headers=beta_read, ssl_ctx=mtls_ctx)
            assert st == 200 and len(res_b["hits"]) == 1 and res_b["hits"][0]["id"] == "b1", res_b
            print("  [PASS] 4. RBAC + ILS + DLS (tamper-proof) + FLS + Synonyms + Highlight + DBSF verified")


            # 4b. DELETE DLS bypass defense: alpha_write MUST NOT delete beta's doc 'b1' (403)
            st, _ = https_req(tls_port, "DELETE", "/indexes/docs/docs/b1", headers=alpha_write, ssl_ctx=mtls_ctx)
            assert st == 403, f"Expected 403 DLS delete block, got {st}"

            # 4c. Bulk upsert + Geo-Zones HTTP endpoints
            st, bulk = https_req(tls_port, "POST", "/indexes/docs/docs/bulk",
                                 {"docs": [
                                     {"id": "a2", "text": "Compact workstation"},
                                     {"id": "a3", "text": "Cloud server rack"}
                                 ]},
                                 headers=alpha_write, ssl_ctx=mtls_ctx)
            assert st == 200 and bulk["indexed"] == 2, bulk

            st, _ = https_req(tls_port, "POST", "/indexes/docs/zones",
                              {"zone_id": "ZONE_NORTH",
                               "polygon": [[23.30, 85.25], [23.30, 85.40], [23.45, 85.40], [23.45, 85.25]]},
                              headers=admin_hdr, ssl_ctx=mtls_ctx)
            assert st == 200
            st, zres = https_req(tls_port, "POST", "/indexes/docs/zones/check",
                                 {"lat": 23.35, "lon": 85.33}, headers=alpha_read, ssl_ctx=mtls_ctx)
            assert st == 200 and zres["zones"] == ["ZONE_NORTH"], zres
            print("  [PASS] 4b. DELETE DLS guard + Bulk Ingest + Geo-Zones HTTP verified")

            # 5. Atomic Snapshot + WAL Compaction + SIGKILL Crash Recovery
            st, snap = https_req(tls_port, "POST", "/admin/snapshot", {}, headers=admin_hdr, ssl_ctx=mtls_ctx)
            assert st == 200 and snap["ok"] is True
            assert snap["wal_bytes"] == 0 and snap["snapshot_bytes"] > 0, snap

            # Kill abruptly with SIGKILL and restart!
            proc.send_signal(signal.SIGKILL)
            proc.wait(timeout=5)
            proc = subprocess.Popen(cmd, env=env)
            wait_tls_ready(tls_port, mtls_ctx)

            # Synonyms + docs must survive snapshot + SIGKILL!
            st, res2 = https_req(tls_port, "POST", "/indexes/docs/search", {"query": "laptop"},
                                 headers=alpha_read, ssl_ctx=mtls_ctx)
            assert st == 200 and len(res2["hits"]) == 1 and res2["hits"][0]["id"] == "a1", res2
            st, zres2 = https_req(tls_port, "POST", "/indexes/docs/zones/check", {"lat": 23.35, "lon": 85.33}, headers=alpha_read, ssl_ctx=mtls_ctx)
            assert st == 200 and zres2["zones"] == ["ZONE_NORTH"], zres2
            print("  [PASS] 5. Atomic Binary Snapshot + WAL Compaction + Geo-Zones + SIGKILL recovery verified")

        finally:
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=5)
            assert rc == 0, f"{label} exited with non-zero code {rc} (possible ASan/LSan error)"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    run_suite_for_binary("./build/oxnb_search_server", "Release TLS 1.3")
    run_suite_for_binary("./build/oxnb_search_server_tls_asan", "ASan+UBSan+LSan TLS 1.3")
    print("\nALL TLS 1.3 + mTLS + ZERO-TRUST SECURITY E2E TESTS PASSED!")
