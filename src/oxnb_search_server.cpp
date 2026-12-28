#include <arpa/inet.h>
#include <atomic>
#include <cctype>
#include <chrono>
#include <csignal>
#include <cstring>
#include <iostream>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "oxnb/search/engine.hpp"
#include "oxnb/search/metrics.hpp"
#include "oxnb/search/replication.hpp"
#include "oxnb/search/security.hpp"
#include "oxnb/search/tls.hpp"

using namespace oxnb::search;

namespace {

volatile sig_atomic_t g_stop = 0;
int g_plain_fd = -1;
int g_tls_fd = -1;

void close_listener(int& fd) {
    if (fd >= 0) {
        ::shutdown(fd, SHUT_RDWR);
        ::close(fd);
        fd = -1;
    }
}

void on_signal(int) {
    g_stop = 1;
    close_listener(g_plain_fd);
    close_listener(g_tls_fd);
}

struct ConnStream {
    int fd = -1;
#ifdef OXNB_ENABLE_TLS
    SSL* ssl = nullptr;
#endif

    ssize_t read_some(char* buf, size_t len) {
#ifdef OXNB_ENABLE_TLS
        if (ssl) {
            int n = SSL_read(ssl, buf, static_cast<int>(len));
            return n > 0 ? static_cast<ssize_t>(n) : -1;
        }
#endif
        return ::recv(fd, buf, len, 0);
    }

    bool write_all(const char* data, size_t len) {
        size_t off = 0;
        while (off < len) {
#ifdef OXNB_ENABLE_TLS
            if (ssl) {
                int n = SSL_write(ssl, data + off, static_cast<int>(len - off));
                if (n <= 0) return false;
                off += static_cast<size_t>(n);
                continue;
            }
#endif
            ssize_t n = ::send(fd, data + off, len - off, MSG_NOSIGNAL);
            if (n <= 0) return false;
            off += static_cast<size_t>(n);
        }
        return true;
    }

    void close() {
#ifdef OXNB_ENABLE_TLS
        if (ssl) {
            SSL_shutdown(ssl);
            SSL_free(ssl);
            ssl = nullptr;
        }
#endif
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
    }
};

void send_http(ConnStream& conn, int code, const char* status, const std::string& body,
               const char* content_type = "application/json") {
    std::string resp = "HTTP/1.1 " + std::to_string(code) + " " + status +
                       "\r\nContent-Type: " + content_type +
                       "\r\nContent-Length: " + std::to_string(body.size()) +
                       "\r\nConnection: close\r\n\r\n" + body;
    conn.write_all(resp.data(), resp.size());
}

std::string json_err(std::string_view msg) {
    JsonValue::Object o;
    o["ok"] = false;
    o["error"] = std::string(msg);
    return json_serialize(JsonValue(std::move(o)));
}

std::string ascii_lower(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    return out;
}

std::string_view trim_sv(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
    return s;
}

std::string get_query_param(std::string_view query, std::string_view key) {
    size_t pos = 0;
    while (pos < query.size()) {
        size_t amp = query.find('&', pos);
        std::string_view pair = query.substr(pos, amp == std::string_view::npos ? query.size() - pos : amp - pos);
        pos = (amp == std::string_view::npos) ? query.size() : amp + 1;
        size_t eq = pair.find('=');
        if (eq == std::string_view::npos) continue;
        if (pair.substr(0, eq) == key) return std::string(pair.substr(eq + 1));
    }
    return {};
}

struct ReplicaConfig {
    bool enabled = false;
    std::string primary_host;
    int primary_port = 0;
    bool use_tls = false;
    std::string api_key;
    std::string ca_file;
    std::string cert_file;
    std::string key_file;
    int poll_ms = 100;
};

struct ServerContext {
    SearchEngine* engine = nullptr;
    SecurityManager* security = nullptr;
    MetricsRegistry* metrics = nullptr;
    ConsistentHashRing* ring = nullptr;
    TlsServerContext* tls = nullptr;
    std::atomic<bool>* is_replica = nullptr;
    bool tls_enabled = false;
};

// Minimal zero-dependency HTTP/1.1 (+ optional OpenSSL 3 TLS 1.3 + mTLS) GET client
// used by the background replica sync thread.
bool http_get_json(const ReplicaConfig& cfg, const std::string& path, JsonValue& out_json) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    std::string port_str = std::to_string(cfg.primary_port);
    if (::getaddrinfo(cfg.primary_host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
        return false;
    }
    int fd = ::socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        ::freeaddrinfo(res);
        return false;
    }
    timeval tv{};
    tv.tv_sec = 3;
    tv.tv_usec = 0;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (::connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        ::close(fd);
        ::freeaddrinfo(res);
        return false;
    }
    ::freeaddrinfo(res);

    ConnStream conn;
    conn.fd = fd;
#ifdef OXNB_ENABLE_TLS
    SSL_CTX* cctx = nullptr;
    if (cfg.use_tls) {
        cctx = SSL_CTX_new(TLS_client_method());
        if (!cctx) { conn.close(); return false; }
        SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION);
        if (!cfg.ca_file.empty()) {
            if (SSL_CTX_load_verify_locations(cctx, cfg.ca_file.c_str(), nullptr) != 1) {
                SSL_CTX_free(cctx);
                conn.close();
                return false;
            }
            SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, nullptr);
        }
        if (!cfg.cert_file.empty() && !cfg.key_file.empty()) {
            if (SSL_CTX_use_certificate_chain_file(cctx, cfg.cert_file.c_str()) != 1 ||
                SSL_CTX_use_PrivateKey_file(cctx, cfg.key_file.c_str(), SSL_FILETYPE_PEM) != 1) {
                SSL_CTX_free(cctx);
                conn.close();
                return false;
            }
        }
        conn.ssl = SSL_new(cctx);
        if (!conn.ssl) { SSL_CTX_free(cctx); conn.close(); return false; }
        SSL_set_fd(conn.ssl, fd);
        if (SSL_connect(conn.ssl) != 1) {
            conn.close();
            SSL_CTX_free(cctx);
            return false;
        }
    }
#else
    if (cfg.use_tls) {
        conn.close();
        return false;
    }
#endif

    std::string req = "GET " + path + " HTTP/1.1\r\nHost: " + cfg.primary_host + "\r\nConnection: close\r\n";
    if (!cfg.api_key.empty()) req += "X-API-Key: " + cfg.api_key + "\r\n";
    req += "\r\n";

    bool ok = conn.write_all(req.data(), req.size());
    std::string resp;
    if (ok) {
        char buf[4096];
        while (resp.size() < 32u * 1024u * 1024u) {
            ssize_t n = conn.read_some(buf, sizeof(buf));
            if (n <= 0) break;
            resp.append(buf, static_cast<size_t>(n));
        }
    }
    conn.close();
#ifdef OXNB_ENABLE_TLS
    if (cctx) SSL_CTX_free(cctx);
#endif
    if (!ok) return false;
    size_t hdr_end = resp.find("\r\n\r\n");
    if (hdr_end == std::string::npos) return false;
    if (resp.rfind("HTTP/1.1 200", 0) != 0 && resp.rfind("HTTP/1.0 200", 0) != 0) return false;
    std::string_view body = std::string_view(resp).substr(hdr_end + 4);
    std::string perr;
    return JsonParser::parse(body, out_json, perr) && out_json.is_object();
}

void replica_sync_loop(ReplicaConfig cfg, ServerContext* ctx) {
    uint64_t applied_seq = ctx->engine->wal_seq();
    while (!g_stop && ctx->is_replica->load(std::memory_order_acquire)) {
        JsonValue j;
        std::string url = "/replication/wal?since=" + std::to_string(applied_seq) + "&limit=500";
        if (http_get_json(cfg, url, j)) {
            uint64_t primary_seq = 0;
            if (const auto* ps = j.get("primary_seq"); ps && ps->is_number()) {
                primary_seq = static_cast<uint64_t>(ps->as_number());
            }
            bool need_snap = false;
            if (const auto* ns = j.get("need_snapshot"); ns && ns->is_bool()) {
                need_snap = ns->as_bool();
            }
            if (need_snap) {
                JsonValue sj;
                if (http_get_json(cfg, "/replication/snapshot", sj)) {
                    if (const auto* recs = sj.get("records"); recs && recs->is_array()) {
                        for (const auto& rec : recs->as_array()) {
                            ctx->engine->apply_record_json(rec, true);
                        }
                    }
                    if (const auto* sps = sj.get("primary_seq"); sps && sps->is_number()) {
                        applied_seq = static_cast<uint64_t>(sps->as_number());
                    }
                    ctx->metrics->set_replication_lag(0);
                }
            } else if (const auto* recs = j.get("records"); recs && recs->is_array()) {
                for (const auto& item : recs->as_array()) {
                    if (!item.is_object()) continue;
                    const auto* sv = item.get("seq");
                    const auto* rv = item.get("record");
                    if (sv && sv->is_number() && rv && rv->is_object()) {
                        ctx->engine->apply_record_json(*rv, true);
                        uint64_t s = static_cast<uint64_t>(sv->as_number());
                        if (s > applied_seq) applied_seq = s;
                    }
                }
                uint64_t lag = (primary_seq > applied_seq) ? (primary_seq - applied_seq) : 0;
                ctx->metrics->set_replication_lag(lag);
                if (lag > 0) continue;  // Catch up immediately without sleeping
            }
        }
        int slept = 0;
        int target = std::max(10, cfg.poll_ms);
        while (!g_stop && ctx->is_replica->load(std::memory_order_acquire) && slept < target) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            slept += 10;
        }
    }
}

void handle_client(int fd, bool is_tls, ServerContext* ctx) {
    // Slowloris / TLS handshake stall defense: 5s read/write timeout
    timeval tv{};
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    ConnStream conn;
    conn.fd = fd;

#ifdef OXNB_ENABLE_TLS
    if (is_tls) {
        if (!ctx->tls || !ctx->tls->valid()) {
            conn.close();
            return;
        }
        conn.ssl = SSL_new(ctx->tls->raw());
        if (!conn.ssl) {
            conn.close();
            return;
        }
        SSL_set_fd(conn.ssl, fd);
        if (SSL_accept(conn.ssl) != 1) {
            conn.close();
            return;
        }
    }
#else
    (void)is_tls;
#endif

    constexpr size_t MAX_HDR = 16 * 1024;
    constexpr size_t MAX_BODY = 4 * 1024 * 1024;

    std::string raw;
    raw.reserve(4096);
    char buf[4096];
    size_t hdr_end = std::string::npos;

    while (hdr_end == std::string::npos) {
        ssize_t n = conn.read_some(buf, sizeof(buf));
        if (n <= 0) { conn.close(); return; }
        raw.append(buf, static_cast<size_t>(n));
        hdr_end = raw.find("\r\n\r\n");
        if (hdr_end == std::string::npos && raw.size() > MAX_HDR) {
            ctx->metrics->record_error();
            send_http(conn, 431, "Request Header Fields Too Large", json_err("Headers too large"));
            conn.close();
            return;
        }
    }

    std::string_view headers(raw.data(), hdr_end);
    size_t first_eol = headers.find("\r\n");
    std::string_view req_line = headers.substr(0, first_eol);
    size_t sp1 = req_line.find(' ');
    size_t sp2 = (sp1 != std::string_view::npos) ? req_line.find(' ', sp1 + 1) : std::string_view::npos;
    if (sp1 == std::string_view::npos || sp2 == std::string_view::npos) {
        ctx->metrics->record_error();
        send_http(conn, 400, "Bad Request", json_err("Malformed HTTP request line"));
        conn.close();
        return;
    }
    std::string method(req_line.substr(0, sp1));
    std::string full_target(req_line.substr(sp1 + 1, sp2 - sp1 - 1));
    std::string path = full_target;
    std::string query_str;
    if (auto qpos = full_target.find('?'); qpos != std::string::npos) {
        path = full_target.substr(0, qpos);
        query_str = full_target.substr(qpos + 1);
    }

    size_t content_len = 0;
    std::string auth_token;
    size_t pos = (first_eol == std::string_view::npos) ? headers.size() : first_eol + 2;
    while (pos < headers.size()) {
        size_t eol = headers.find("\r\n", pos);
        std::string_view line = headers.substr(pos, eol == std::string_view::npos ? headers.size() - pos : eol - pos);
        pos = (eol == std::string_view::npos) ? headers.size() : eol + 2;
        size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        std::string hname = ascii_lower(line.substr(0, colon));
        std::string_view hval = trim_sv(line.substr(colon + 1));
        if (hname == "content-length") {
            try {
                content_len = std::stoull(std::string(hval));
            } catch (...) {
                ctx->metrics->record_error();
                send_http(conn, 400, "Bad Request", json_err("Invalid Content-Length"));
                conn.close();
                return;
            }
        } else if (hname == "x-api-key") {
            auth_token = std::string(hval);
        } else if (hname == "authorization" && auth_token.empty()) {
            if (hval.size() > 7 && ascii_lower(hval.substr(0, 7)) == "bearer ") {
                auth_token = std::string(trim_sv(hval.substr(7)));
            }
        }
    }

    if (content_len > MAX_BODY) {
        ctx->metrics->record_error();
        send_http(conn, 413, "Payload Too Large", json_err("Body exceeds 4 MiB limit"));
        conn.close();
        return;
    }

    std::string body = raw.substr(hdr_end + 4);
    while (body.size() < content_len) {
        ssize_t n = conn.read_some(buf, sizeof(buf));
        if (n <= 0) { conn.close(); return; }
        body.append(buf, static_cast<size_t>(n));
        if (body.size() > MAX_BODY) {
            ctx->metrics->record_error();
            send_http(conn, 413, "Payload Too Large", json_err("Body exceeds 4 MiB limit"));
            conn.close();
            return;
        }
    }
    if (body.size() > content_len) body.resize(content_len);

    // Public health probe
    if (method == "GET" && path == "/health") {
        JsonValue::Object o;
        o["ok"] = true;
        o["engine"] = "0xNB-Search";
        o["version"] = "2.0.0";
        o["role"] = ctx->is_replica->load(std::memory_order_acquire) ? "replica" : "primary";
        o["wal_seq"] = static_cast<uint64_t>(ctx->engine->wal_seq());
        o["tls"] = ctx->tls_enabled;
        o["auth_enabled"] = ctx->security->enabled();
        o["mmap_vectors"] = ctx->engine->mmap_vectors_enabled();
        o["mmap_payloads"] = ctx->engine->mmap_payloads_enabled();
        o["rss_bytes"] = static_cast<uint64_t>(current_process_rss_bytes());
        o["max_memory_mb"] = static_cast<uint64_t>(ctx->metrics->max_memory_bytes() / (1024ull * 1024ull));
#if defined(__AVX2__)
        o["simd"] = "AVX2";
#else
        o["simd"] = "Scalar";
#endif
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))));
        conn.close();
        return;
    }

    // Public Prometheus /metrics endpoint
    if (method == "GET" && path == "/metrics") {
        std::string prom = ctx->metrics->render_prometheus(
            ctx->engine->total_indexes(),
            ctx->engine->total_docs(),
            ctx->engine->wal_seq(),
            ctx->engine->wal_size_bytes(),
            ctx->engine->snapshot_size_bytes(),
            ctx->is_replica->load(std::memory_order_acquire));
        send_http(conn, 200, "OK", prom, "text/plain; version=0.0.4; charset=utf-8");
        conn.close();
        return;
    }

    // Consistent-Hash Shard Router probe
    if (method == "GET" && path == "/cluster/route") {
        std::string key = get_query_param(query_str, "key");
        if (key.empty()) {
            ctx->metrics->record_error();
            send_http(conn, 400, "Bad Request", json_err("Missing query parameter 'key'"));
            conn.close();
            return;
        }
        JsonValue::Object o;
        o["ok"] = true;
        o["key"] = key;
        o["shard"] = ctx->ring->route_key(key);
        JsonValue::Array sarr;
        for (const auto& s : ctx->ring->shards()) sarr.emplace_back(s);
        o["shards"] = std::move(sarr);
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))));
        conn.close();
        return;
    }

    // Authenticate (no-op when SecurityManager has 0 rules -> zero-overhead opt-in)
    ApiKeyRule rule;
    rule.role = AuthRole::Admin;
    const bool auth_on = ctx->security->enabled();
    if (auth_on) {
        if (auth_token.empty() || !ctx->security->authenticate(auth_token, rule)) {
            ctx->metrics->record_error();
            send_http(conn, 401, "Unauthorized", json_err("Invalid or missing API key"));
            conn.close();
            return;
        }
    }

    // Replication: stream incremental WAL records (Admin)
    if (method == "GET" && path == "/replication/wal") {
        if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
            ctx->metrics->record_error();
            send_http(conn, 403, "Forbidden", json_err("Admin role required"));
            conn.close();
            return;
        }
        uint64_t since = 0;
        size_t limit = 500;
        try {
            std::string s_str = get_query_param(query_str, "since");
            if (!s_str.empty()) since = std::stoull(s_str);
            std::string l_str = get_query_param(query_str, "limit");
            if (!l_str.empty()) limit = std::min<size_t>(2000, std::stoull(l_str));
        } catch (...) {}

        std::vector<std::pair<uint64_t, std::string>> recs;
        bool need_snap = false;
        uint64_t pseq = ctx->engine->get_wal_records_since(since, limit, recs, need_snap);

        JsonValue::Object o;
        o["ok"] = true;
        o["primary_seq"] = pseq;
        o["need_snapshot"] = need_snap;
        JsonValue::Array arr;
        arr.reserve(recs.size());
        for (const auto& [seq, raw_rec] : recs) {
            JsonValue parsed;
            std::string perr;
            if (JsonParser::parse(raw_rec, parsed, perr)) {
                JsonValue::Object item;
                item["seq"] = seq;
                item["record"] = std::move(parsed);
                arr.emplace_back(std::move(item));
            }
        }
        o["records"] = std::move(arr);
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))));
        conn.close();
        return;
    }

    // Replication: full live state snapshot for fresh/lagging replicas (Admin)
    if (method == "GET" && path == "/replication/snapshot") {
        if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
            ctx->metrics->record_error();
            send_http(conn, 403, "Forbidden", json_err("Admin role required"));
            conn.close();
            return;
        }
        std::vector<std::string> raw_recs;
        ctx->engine->export_full_snapshot_records(raw_recs);
        uint64_t pseq = ctx->engine->wal_seq();
        JsonValue::Object o;
        o["ok"] = true;
        o["primary_seq"] = pseq;
        JsonValue::Array arr;
        arr.reserve(raw_recs.size());
        for (const auto& r : raw_recs) {
            JsonValue parsed;
            std::string perr;
            if (JsonParser::parse(r, parsed, perr)) {
                arr.emplace_back(std::move(parsed));
            }
        }
        o["records"] = std::move(arr);
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))));
        conn.close();
        return;
    }

    // Admin: promote read-only replica to writable primary in <1 ms (zero restart)
    if (method == "POST" && path == "/admin/promote") {
        if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
            ctx->metrics->record_error();
            send_http(conn, 403, "Forbidden", json_err("Admin role required"));
            conn.close();
            return;
        }
        ctx->is_replica->store(false, std::memory_order_release);
        ctx->metrics->set_replication_lag(0);
        JsonValue::Object o;
        o["ok"] = true;
        o["role"] = "primary";
        o["wal_seq"] = static_cast<uint64_t>(ctx->engine->wal_seq());
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))));
        conn.close();
        return;
    }

    // Admin: snapshot + WAL compaction
    if (method == "POST" && path == "/admin/snapshot") {
        if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
            ctx->metrics->record_error();
            send_http(conn, 403, "Forbidden", json_err("Admin role required"));
            conn.close();
            return;
        }
        bool ok = ctx->engine->snapshot_and_compact();
        if (!ok) {
            ctx->metrics->record_error();
            send_http(conn, 500, "Internal Server Error", json_err("Snapshot compaction failed"));
            conn.close();
            return;
        }
        JsonValue::Object o;
        o["ok"] = true;
        o["wal_bytes"] = static_cast<uint64_t>(ctx->engine->wal_size_bytes());
        o["snapshot_bytes"] = static_cast<uint64_t>(ctx->engine->snapshot_size_bytes());
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))));
        conn.close();
        return;
    }

    // Admin: register/update scoped API key
    if (method == "POST" && path == "/admin/keys") {
        if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
            ctx->metrics->record_error();
            send_http(conn, 403, "Forbidden", json_err("Admin role required"));
            conn.close();
            return;
        }
        JsonValue j;
        std::string err;
        if (!JsonParser::parse(body, j, err) || !ctx->security->add_rule_from_json(j, err)) {
            ctx->metrics->record_error();
            send_http(conn, 400, "Bad Request", json_err(err));
            conn.close();
            return;
        }
        send_http(conn, 200, "OK", "{\"ok\":true}");
        conn.close();
        return;
    }

    auto reject_if_replica = [&]() -> bool {
        if (ctx->is_replica->load(std::memory_order_acquire)) {
            ctx->metrics->record_error();
            send_http(conn, 403, "Forbidden",
                      json_err("Node is a read-only replica; route writes to primary or promote via POST /admin/promote"));
            conn.close();
            return true;
        }
        return false;
    };

    auto reject_if_oom = [&]() -> bool {
        if (!ctx->metrics->check_write_memory_budget()) {
            ctx->metrics->record_error();
            send_http(conn, 507, "Insufficient Storage",
                      json_err("Memory budget exceeded (--max-memory-mb)"));
            conn.close();
            return true;
        }
        return false;
    };

    // Create index (Admin)
    if (method == "POST" && path == "/indexes") {
        if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
            ctx->metrics->record_error();
            send_http(conn, 403, "Forbidden", json_err("Admin role required"));
            conn.close();
            return;
        }
        if (reject_if_replica() || reject_if_oom()) return;
        JsonValue j;
        std::string err;
        if (!JsonParser::parse(body, j, err) || !j.is_object()) {
            ctx->metrics->record_error();
            send_http(conn, 400, "Bad Request", json_err(err));
            conn.close();
            return;
        }
        const auto* name = j.get("name");
        if (!name || !name->is_string()) {
            ctx->metrics->record_error();
            send_http(conn, 400, "Bad Request", json_err("Missing 'name'"));
            conn.close();
            return;
        }
        if (auth_on && !SecurityManager::authorize_index(rule, name->as_string())) {
            ctx->metrics->record_error();
            send_http(conn, 403, "Forbidden", json_err("Index access denied (ILS)"));
            conn.close();
            return;
        }
        AnalyzerMode mode = AnalyzerMode::Standard;
        if (const auto* an = j.get("analyzer"); an && an->is_string() && an->as_string() == "indian_address") {
            mode = AnalyzerMode::IndianAddress;
        }
        if (!ctx->engine->create_index(name->as_string(), mode, err)) {
            ctx->metrics->record_error();
            send_http(conn, 400, "Bad Request", json_err(err));
            conn.close();
            return;
        }
        JsonValue::Object o;
        o["ok"] = true;
        o["index"] = name->as_string();
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))));
        conn.close();
        return;
    }

    // Parse /indexes/<name>/<action>
    if (path.rfind("/indexes/", 0) == 0) {
        std::string rest = path.substr(9);
        size_t slash = rest.find('/');
        if (slash != std::string::npos) {
            std::string idx_name = rest.substr(0, slash);
            std::string action = rest.substr(slash + 1);

            if (auth_on && !SecurityManager::authorize_index(rule, idx_name)) {
                ctx->metrics->record_error();
                send_http(conn, 403, "Forbidden", json_err("Index access denied (ILS)"));
                conn.close();
                return;
            }

            if (method == "POST" && action == "synonyms") {
                if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
                    ctx->metrics->record_error();
                    send_http(conn, 403, "Forbidden", json_err("Admin role required"));
                    conn.close();
                    return;
                }
                if (reject_if_replica()) return;
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err) || !j.is_object()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    conn.close();
                    return;
                }
                const auto* tv = j.get("terms");
                if (!tv || !tv->is_array()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err("Missing 'terms' array"));
                    conn.close();
                    return;
                }
                std::vector<std::string> grp;
                for (const auto& t : tv->as_array()) {
                    if (t.is_string()) grp.push_back(t.as_string());
                }
                if (!ctx->engine->add_synonyms(idx_name, grp, err)) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    conn.close();
                    return;
                }
                send_http(conn, 200, "OK", "{\"ok\":true}");
                conn.close();
                return;
            }

            if (method == "POST" && action == "zones") {
                if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
                    ctx->metrics->record_error();
                    send_http(conn, 403, "Forbidden", json_err("Admin role required"));
                    conn.close();
                    return;
                }
                if (reject_if_replica()) return;
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err) || !j.is_object()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    conn.close();
                    return;
                }
                const auto* zid = j.get("zone_id");
                const auto* poly = j.get("polygon");
                if (!zid || !zid->is_string() || !poly || !poly->is_array()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err("Requires string 'zone_id' and array 'polygon'"));
                    conn.close();
                    return;
                }
                std::vector<GeoPoint> pts;
                for (const auto& p : poly->as_array()) {
                    if (p.is_array() && p.as_array().size() == 2 &&
                        p.as_array()[0].is_number() && p.as_array()[1].is_number()) {
                        pts.push_back({p.as_array()[0].as_number(), p.as_array()[1].as_number(), true});
                    }
                }
                if (!ctx->engine->add_zone(idx_name, zid->as_string(), std::move(pts), err)) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    conn.close();
                    return;
                }
                send_http(conn, 200, "OK", "{\"ok\":true}");
                conn.close();
                return;
            }

            if (method == "POST" && action == "zones/check") {
                auto idx = ctx->engine->get_index(idx_name);
                if (!idx) {
                    ctx->metrics->record_error();
                    send_http(conn, 404, "Not Found", json_err("Index not found"));
                    conn.close();
                    return;
                }
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err) || !j.is_object()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    conn.close();
                    return;
                }
                const auto* lat = j.get("lat");
                const auto* lon = j.get("lon");
                if (!lat || !lon || !lat->is_number() || !lon->is_number()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err("Requires numeric 'lat' and 'lon'"));
                    conn.close();
                    return;
                }
                auto matched = idx->check_zones(lat->as_number(), lon->as_number());
                JsonValue::Object o;
                o["ok"] = true;
                JsonValue::Array arr;
                for (const auto& z : matched) arr.emplace_back(z);
                o["zones"] = std::move(arr);
                send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))));
                conn.close();
                return;
            }

            if (method == "POST" && action == "docs/bulk") {
                if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Write)) {
                    ctx->metrics->record_error();
                    send_http(conn, 403, "Forbidden", json_err("Write role required"));
                    conn.close();
                    return;
                }
                if (reject_if_replica() || reject_if_oom()) return;
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err) || !j.is_object()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    conn.close();
                    return;
                }
                const auto* docs_v = j.get("docs");
                if (!docs_v || !docs_v->is_array()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err("Missing 'docs' array"));
                    conn.close();
                    return;
                }
                size_t indexed = 0;
                for (const auto& item : docs_v->as_array()) {
                    if (!item.is_object()) {
                        ctx->metrics->record_error();
                        send_http(conn, 400, "Bad Request", json_err("Bulk item must be JSON object"));
                        conn.close();
                        return;
                    }
                    JsonValue doc_copy = item;
                    if (auth_on && !rule.dls_eq.empty()) {
                        auto& obj = doc_copy.as_object();
                        if (obj.find("tags") == obj.end() || !obj["tags"].is_object()) {
                            obj["tags"] = JsonValue(JsonValue::Object{});
                        }
                        auto& tags_obj = obj["tags"].as_object();
                        for (const auto& [dk, dv] : rule.dls_eq) {
                            auto it = tags_obj.find(dk);
                            if (it != tags_obj.end() && (!it->second.is_string() || it->second.as_string() != dv)) {
                                ctx->metrics->record_error();
                                send_http(conn, 403, "Forbidden", json_err("DLS violation on bulk write"));
                                conn.close();
                                return;
                            }
                            tags_obj[dk] = dv;
                        }
                    }
                    if (!ctx->engine->upsert_from_json(idx_name, doc_copy, err)) {
                        ctx->metrics->record_error();
                        send_http(conn, 400, "Bad Request", json_err(err));
                        conn.close();
                        return;
                    }
                    ++indexed;
                }
                ctx->metrics->record_write(indexed);
                JsonValue::Object o;
                o["ok"] = true;
                o["indexed"] = static_cast<uint64_t>(indexed);
                send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))));
                conn.close();
                return;
            }

            if (method == "POST" && action == "docs") {
                if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Write)) {
                    ctx->metrics->record_error();
                    send_http(conn, 403, "Forbidden", json_err("Write role required"));
                    conn.close();
                    return;
                }
                if (reject_if_replica() || reject_if_oom()) return;
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err) || !j.is_object()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    conn.close();
                    return;
                }
                // Enforce DLS on writes if rule has DLS constraints
                if (auth_on && !rule.dls_eq.empty()) {
                    auto& obj = j.as_object();
                    if (obj.find("tags") == obj.end() || !obj["tags"].is_object()) {
                        obj["tags"] = JsonValue(JsonValue::Object{});
                    }
                    auto& tags_obj = obj["tags"].as_object();
                    for (const auto& [dk, dv] : rule.dls_eq) {
                        auto it = tags_obj.find(dk);
                        if (it != tags_obj.end() && (!it->second.is_string() || it->second.as_string() != dv)) {
                            ctx->metrics->record_error();
                            send_http(conn, 403, "Forbidden", json_err("DLS violation on write"));
                            conn.close();
                            return;
                        }
                        tags_obj[dk] = dv;
                    }
                }
                if (!ctx->engine->upsert_from_json(idx_name, j, err)) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    conn.close();
                    return;
                }
                ctx->metrics->record_write(1);
                send_http(conn, 200, "OK", "{\"ok\":true}");
                conn.close();
                return;
            }

            if (method == "DELETE" && action.rfind("docs/", 0) == 0) {
                if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Write)) {
                    ctx->metrics->record_error();
                    send_http(conn, 403, "Forbidden", json_err("Write role required"));
                    conn.close();
                    return;
                }
                if (reject_if_replica()) return;
                std::string doc_id = action.substr(5);
                if (auth_on && !rule.dls_eq.empty()) {
                    auto idx = ctx->engine->get_index(idx_name);
                    if (idx && !idx->check_doc_dls(doc_id, rule.dls_eq)) {
                        ctx->metrics->record_error();
                        send_http(conn, 403, "Forbidden", json_err("DLS violation on delete"));
                        conn.close();
                        return;
                    }
                }
                std::string err;
                bool ok = ctx->engine->delete_doc(idx_name, doc_id, err);
                if (ok) ctx->metrics->record_delete();
                else ctx->metrics->record_error();
                JsonValue::Object o;
                o["ok"] = ok;
                send_http(conn, ok ? 200 : 404, ok ? "OK" : "Not Found", json_serialize(JsonValue(std::move(o))));
                conn.close();
                return;
            }

            if (method == "POST" && action == "search") {
                auto t0 = std::chrono::steady_clock::now();
                auto idx = ctx->engine->get_index(idx_name);
                if (!idx) {
                    ctx->metrics->record_error();
                    send_http(conn, 404, "Not Found", json_err("Index not found"));
                    conn.close();
                    return;
                }
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err)) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    conn.close();
                    return;
                }
                SearchRequest req;
                if (!SearchEngine::parse_search_request(j, req, err)) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    conn.close();
                    return;
                }
                // Enforce Document-Level Security (DLS): unconditionally override/inject filters
                if (auth_on && !rule.dls_eq.empty()) {
                    for (const auto& [dk, dv] : rule.dls_eq) {
                        req.eq_filters[dk] = dv;
                    }
                }
                auto resp = idx->search(req);
                // Enforce Field-Level Security (FLS): strip excluded payload fields
                if (auth_on && !rule.fls_exclude.empty()) {
                    for (auto& h : resp.hits) {
                        SecurityManager::apply_fls(h.payload, rule.fls_exclude);
                    }
                }
                double ms = std::chrono::duration<double, std::milli>(
                    std::chrono::steady_clock::now() - t0).count();
                ctx->metrics->record_search(ms);
                send_http(conn, 200, "OK", json_serialize(SearchEngine::serialize_response(resp)));
                conn.close();
                return;
            }
        }
    }

    ctx->metrics->record_error();
    send_http(conn, 404, "Not Found", json_err("Route not found"));
    conn.close();
}

int bind_listen_socket(const std::string& host, int port) {
    int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) { std::perror("socket"); return -1; }
    int one = 1;
    ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    ::inet_pton(AF_INET, host.c_str(), &addr.sin_addr);

    if (::bind(lfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::perror("bind");
        ::close(lfd);
        return -1;
    }
    if (::listen(lfd, 256) != 0) {
        std::perror("listen");
        ::close(lfd);
        return -1;
    }
    return lfd;
}

void accept_loop(int lfd, bool is_tls, ServerContext* ctx) {
    while (!g_stop) {
        int cfd = ::accept(lfd, nullptr, nullptr);
        if (cfd < 0) {
            if (g_stop) break;
            continue;
        }
        int nodelay = 1;
        ::setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
        std::thread(handle_client, cfd, is_tls, ctx).detach();
    }
}

}  // namespace

int main(int argc, char** argv) {
    std::string host = "127.0.0.1";
    int port = 7700;
    std::string data_dir;
    bool wal_fsync = false;
    bool mmap_vectors = false;
    bool mmap_payloads = false;
    uint64_t max_memory_mb = 0;
    bool quiet = false;
    std::string api_key;
    std::string keys_file;
    std::string shards_csv;
    TlsConfig tls_cfg;
    ReplicaConfig repl_cfg;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--host" && i + 1 < argc) host = argv[++i];
        else if (a == "--port" && i + 1 < argc) port = std::atoi(argv[++i]);
        else if (a == "--data-dir" && i + 1 < argc) data_dir = argv[++i];
        else if (a == "--wal-fsync") wal_fsync = true;
        else if (a == "--mmap-vectors") mmap_vectors = true;
        else if (a == "--mmap-payloads") mmap_payloads = true;
        else if (a == "--max-memory-mb" && i + 1 < argc) max_memory_mb = std::strtoull(argv[++i], nullptr, 10);
        else if (a == "--shards" && i + 1 < argc) shards_csv = argv[++i];
        else if (a == "--quiet") quiet = true;
        else if (a == "--api-key" && i + 1 < argc) api_key = argv[++i];
        else if (a == "--keys-file" && i + 1 < argc) keys_file = argv[++i];
        else if (a == "--tls-port" && i + 1 < argc) { tls_cfg.tls_port = std::atoi(argv[++i]); tls_cfg.enabled = (tls_cfg.tls_port > 0); }
        else if (a == "--tls-cert" && i + 1 < argc) tls_cfg.cert_file = argv[++i];
        else if (a == "--tls-key" && i + 1 < argc) tls_cfg.key_file = argv[++i];
        else if (a == "--tls-ca" && i + 1 < argc) tls_cfg.ca_file = argv[++i];
        else if (a == "--tls-auth-clients" && i + 1 < argc) {
            std::string v = argv[++i];
            tls_cfg.require_client_cert = (v == "yes" || v == "true" || v == "1");
        } else if (a == "--tls-allow-12") {
            tls_cfg.allow_tls12 = true;
        } else if (a == "--replica-of" && i + 1 < argc) {
            std::string hp = argv[++i];
            size_t col = hp.rfind(':');
            if (col != std::string::npos) {
                repl_cfg.primary_host = hp.substr(0, col);
                repl_cfg.primary_port = std::atoi(hp.substr(col + 1).c_str());
                repl_cfg.enabled = (!repl_cfg.primary_host.empty() && repl_cfg.primary_port > 0);
            }
        } else if (a == "--replica-tls") repl_cfg.use_tls = true;
        else if (a == "--replica-api-key" && i + 1 < argc) repl_cfg.api_key = argv[++i];
        else if (a == "--replica-ca" && i + 1 < argc) repl_cfg.ca_file = argv[++i];
        else if (a == "--replica-cert" && i + 1 < argc) repl_cfg.cert_file = argv[++i];
        else if (a == "--replica-key" && i + 1 < argc) repl_cfg.key_file = argv[++i];
        else if (a == "--replica-poll-ms" && i + 1 < argc) repl_cfg.poll_ms = std::atoi(argv[++i]);
    }

    if (port <= 0 && !tls_cfg.enabled) {
        std::cerr << "Error: Both plaintext --port and --tls-port are disabled.\n";
        return 1;
    }

    SearchEngine engine;
    std::string mmap_dir = data_dir.empty() ? "/tmp/oxnb_search_mmap" : data_dir;
    if (mmap_vectors) engine.set_mmap_vectors(true, mmap_dir);
    if (mmap_payloads) engine.set_mmap_payloads(true, mmap_dir);
    if (!data_dir.empty()) {
        if (!engine.open_wal(data_dir, wal_fsync)) {
            std::cerr << "Failed to open WAL in " << data_dir << "\n";
            return 1;
        }
    }

    SecurityManager security;
    if (!api_key.empty()) {
        ApiKeyRule r;
        r.key = api_key;
        r.role = AuthRole::Admin;
        security.add_rule(std::move(r));
    }
    if (!keys_file.empty()) {
        std::string err;
        if (!security.load_keys_file(keys_file, err)) {
            std::cerr << "Failed to load --keys-file: " << err << "\n";
            return 1;
        }
    }

    MetricsRegistry metrics;
    if (max_memory_mb > 0) metrics.set_max_memory_mb(max_memory_mb);

    ConsistentHashRing ring;
    if (!shards_csv.empty()) {
        size_t p = 0;
        while (p < shards_csv.size()) {
            size_t c = shards_csv.find(',', p);
            std::string s = shards_csv.substr(p, c == std::string::npos ? shards_csv.size() - p : c - p);
            if (!s.empty()) ring.add_shard(s);
            p = (c == std::string::npos) ? shards_csv.size() : c + 1;
        }
    } else {
        ring.add_shard("shard-0");
    }

    TlsServerContext tls_ctx;
    if (tls_cfg.enabled) {
        std::string err;
        if (!tls_ctx.init(tls_cfg, err)) {
            std::cerr << "TLS initialization failed: " << err << "\n";
            return 1;
        }
    }

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    std::signal(SIGPIPE, SIG_IGN);

    if (port > 0) {
        g_plain_fd = bind_listen_socket(host, port);
        if (g_plain_fd < 0) return 1;
    }
    if (tls_cfg.enabled) {
        g_tls_fd = bind_listen_socket(host, tls_cfg.tls_port);
        if (g_tls_fd < 0) {
            close_listener(g_plain_fd);
            return 1;
        }
    }

    std::atomic<bool> is_replica{repl_cfg.enabled};
    ServerContext ctx{&engine, &security, &metrics, &ring,
                      tls_cfg.enabled ? &tls_ctx : nullptr,
                      &is_replica, tls_cfg.enabled};

    std::thread repl_thread;
    if (repl_cfg.enabled) {
        repl_thread = std::thread(replica_sync_loop, repl_cfg, &ctx);
    }

    if (!quiet) {
        if (g_plain_fd >= 0) {
            std::cout << "0xNB-Search v2.0.0 (" << (repl_cfg.enabled ? "replica" : "primary")
                      << ") listening on http://" << host << ":" << port << "\n";
        }
        if (g_tls_fd >= 0) {
            std::cout << "0xNB-Search v2.0.0 (" << (repl_cfg.enabled ? "replica" : "primary")
                      << ") listening on https://" << host << ":" << tls_cfg.tls_port
                      << (tls_cfg.require_client_cert ? " (TLS 1.3 + mTLS)" : " (TLS 1.3)") << "\n";
        }
    }

    if (g_plain_fd >= 0 && g_tls_fd >= 0) {
        std::thread tls_thread(accept_loop, g_tls_fd, true, &ctx);
        accept_loop(g_plain_fd, false, &ctx);
        if (tls_thread.joinable()) tls_thread.join();
    } else if (g_tls_fd >= 0) {
        accept_loop(g_tls_fd, true, &ctx);
    } else {
        accept_loop(g_plain_fd, false, &ctx);
    }

    g_stop = 1;
    if (repl_thread.joinable()) repl_thread.join();
    close_listener(g_plain_fd);
    close_listener(g_tls_fd);
    return 0;
}
