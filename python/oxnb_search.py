import ctypes
import json
import os
import urllib.request


class EmbeddedSearch:
    """Zero-dependency in-process ctypes binding for liboxnb_search.so (v1.5.0)."""

    def __init__(self, lib_path="./build/liboxnb_search.so"):
        self._lib = ctypes.CDLL(os.path.abspath(lib_path))
        self._lib.oxnb_search_create.restype = ctypes.c_void_p
        self._lib.oxnb_search_destroy.argtypes = [ctypes.c_void_p]
        self._lib.oxnb_search_set_mmap_vectors.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p]
        self._lib.oxnb_search_open_wal.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
        self._lib.oxnb_search_snapshot.argtypes = [ctypes.c_void_p]
        self._lib.oxnb_search_create_index.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
        self._lib.oxnb_search_add_synonyms_json.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        self._lib.oxnb_search_upsert_json.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        self._lib.oxnb_search_delete.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        self._lib.oxnb_search_query_json.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        self._lib.oxnb_search_query_json.restype = ctypes.c_void_p
        self._lib.oxnb_search_free_str.argtypes = [ctypes.c_void_p]
        self._ptr = self._lib.oxnb_search_create()

    def set_mmap_vectors(self, enable: bool, directory: str = ""):
        rc = self._lib.oxnb_search_set_mmap_vectors(self._ptr, 1 if enable else 0, directory.encode())
        if rc != 0:
            raise RuntimeError(f"set_mmap_vectors failed: {rc}")

    def open_wal(self, data_dir: str, fsync_each: bool = False):
        rc = self._lib.oxnb_search_open_wal(self._ptr, data_dir.encode(), 1 if fsync_each else 0)
        if rc != 0:
            raise RuntimeError(f"open_wal failed: {rc}")

    def snapshot(self):
        rc = self._lib.oxnb_search_snapshot(self._ptr)
        if rc != 0:
            raise RuntimeError(f"snapshot failed: {rc}")

    def create_index(self, name: str, indian_address: bool = False):
        rc = self._lib.oxnb_search_create_index(self._ptr, name.encode(), 1 if indian_address else 0)
        if rc != 0:
            raise RuntimeError(f"create_index failed: {rc}")

    def add_synonyms(self, index: str, terms: list[str]):
        rc = self._lib.oxnb_search_add_synonyms_json(self._ptr, index.encode(), json.dumps(terms).encode())
        if rc != 0:
            raise RuntimeError(f"add_synonyms failed: {rc}")

    def upsert(self, index: str, doc: dict):
        rc = self._lib.oxnb_search_upsert_json(self._ptr, index.encode(), json.dumps(doc).encode())
        if rc != 0:
            raise RuntimeError(f"upsert failed: {rc}")

    def delete(self, index: str, doc_id: str) -> bool:
        return self._lib.oxnb_search_delete(self._ptr, index.encode(), doc_id.encode()) == 0

    def search(self, index: str, query: dict) -> dict:
        ptr = self._lib.oxnb_search_query_json(self._ptr, index.encode(), json.dumps(query).encode())
        if not ptr:
            raise RuntimeError("search returned null")
        try:
            raw = ctypes.cast(ptr, ctypes.c_char_p).value.decode("utf-8")
            return json.loads(raw)
        finally:
            self._lib.oxnb_search_free_str(ptr)

    def close(self):
        if getattr(self, "_ptr", None):
            self._lib.oxnb_search_destroy(self._ptr)
            self._ptr = None

    def __del__(self):
        self.close()


class HttpSearchClient:
    """Zero-dependency HTTP/HTTPS client for oxnb_search_server (v1.5.0, TLS 1.3/mTLS + API Key ready)."""

    def __init__(self, base_url="http://127.0.0.1:7700", api_key: str | None = None, ssl_context=None):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.ssl_context = ssl_context

    def _req(self, method: str, path: str, body: dict | None = None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            method=method,
            headers=headers,
        )
        with urllib.request.urlopen(req, timeout=10, context=self.ssl_context) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def health(self):
        return self._req("GET", "/health")

    def create_index(self, name: str, analyzer: str = "standard"):
        return self._req("POST", "/indexes", {"name": name, "analyzer": analyzer})

    def add_synonyms(self, index: str, terms: list[str]):
        return self._req("POST", f"/indexes/{index}/synonyms", {"terms": terms})

    def add_zone(self, index: str, zone_id: str, polygon: list[list[float]]):
        return self._req("POST", f"/indexes/{index}/zones", {"zone_id": zone_id, "polygon": polygon})

    def check_zones(self, index: str, lat: float, lon: float):
        return self._req("POST", f"/indexes/{index}/zones/check", {"lat": lat, "lon": lon})

    def upsert(self, index: str, doc: dict):
        return self._req("POST", f"/indexes/{index}/docs", doc)

    def bulk_upsert(self, index: str, docs: list[dict]):
        return self._req("POST", f"/indexes/{index}/docs/bulk", {"docs": docs})

    def delete(self, index: str, doc_id: str):
        return self._req("DELETE", f"/indexes/{index}/docs/{doc_id}")

    def search(self, index: str, query: dict):
        return self._req("POST", f"/indexes/{index}/search", query)

    def snapshot(self):
        return self._req("POST", "/admin/snapshot", {})

    def add_api_key(self, rule: dict):
        return self._req("POST", "/admin/keys", rule)
