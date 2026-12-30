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
#include <future>
#include <mutex>
#include <thread>
#include <unordered_set>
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
               const char* content_type = "application/json", bool keep_alive = false) {
    std::string conn_hdr = keep_alive
                               ? "\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5, max=256"
                               : "\r\nConnection: close";
    std::string resp = "HTTP/1.1 " + std::to_string(code) + " " + status +
                       "\r\nContent-Type: " + content_type +
                       "\r\nContent-Length: " + std::to_string(body.size()) +
                       conn_hdr + "\r\n\r\n" + body;
    conn.write_all(resp.data(), resp.size());
}

std::string json_err(std::string_view msg) {
    JsonValue::Object o;
    o["ok"] = false;
    o["error"] = std::string(msg);
    return json_serialize(JsonValue(std::move(o)));
}

bool parse_strict_u64(std::string_view sv, uint64_t& out) {
    if (sv.empty() || sv.size() > 20) return false;
    uint64_t val = 0;
    for (char c : sv) {
        if (c < '0' || c > '9') return false;
        uint64_t d = static_cast<uint64_t>(c - '0');
        if (val > (UINT64_MAX - d) / 10) return false;
        val = val * 10 + d;
    }
    out = val;
    return true;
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
    int auto_failover_ms = 0;
};

struct ServerContext {
    SearchEngine* engine = nullptr;
    SecurityManager* security = nullptr;
    MetricsRegistry* metrics = nullptr;
    ConsistentHashRing* ring = nullptr;
    TlsServerContext* tls = nullptr;
    RateLimiter* rate_limiter = nullptr;
    AuditLogger* audit = nullptr;
    std::atomic<bool>* is_replica = nullptr;
    std::atomic<uint64_t>* cluster_epoch = nullptr;
    std::atomic<int>* active_conns = nullptr;
    std::mutex* active_fds_mu = nullptr;
    std::unordered_set<int>* active_fds = nullptr;
    int max_conns = 2048;
    std::vector<std::pair<std::string, int>> shard_peers;
    bool tls_enabled = false;
    bool pq_tls = false;
    bool hide_raw_scores = false;
    bool sandboxed = false;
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


bool http_post_json(const std::string& host, int port, const std::string& path,
                    const std::string& body, const std::string& api_key, JsonValue& out_json) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    std::string port_str = std::to_string(port);
    if (::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) return false;
    int fd = ::socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { ::freeaddrinfo(res); return false; }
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
    std::string req = "POST " + path + " HTTP/1.1\r\nHost: " + host + ":" + port_str +
                      "\r\nContent-Type: application/json\r\nContent-Length: " +
                      std::to_string(body.size()) + "\r\nConnection: close\r\n";
    if (!api_key.empty()) req += "X-API-Key: " + api_key + "\r\n";
    req += "\r\n" + body;
    if (!conn.write_all(req.data(), req.size())) { conn.close(); return false; }

    std::string raw;
    char buf[4096];
    while (raw.size() < 4 * 1024 * 1024) {
        ssize_t n = conn.read_some(buf, sizeof(buf));
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
    }
    conn.close();
    size_t hdr_end = raw.find("\r\n\r\n");
    if (hdr_end == std::string::npos) return false;
    if (raw.find(" 200 ") == std::string::npos) return false;
    std::string err;
    return JsonParser::parse(raw.substr(hdr_end + 4), out_json, err) && out_json.is_object();
}

void replica_sync_loop(ReplicaConfig cfg, ServerContext* ctx) {
    uint64_t applied_seq = ctx->engine->wal_seq();
    auto last_primary_ok = std::chrono::steady_clock::now();
    while (!g_stop && ctx->is_replica->load(std::memory_order_acquire)) {
        JsonValue j;
        std::string url = "/replication/wal?since=" + std::to_string(applied_seq) + "&limit=500";
        if (http_get_json(cfg, url, j)) {
            last_primary_ok = std::chrono::steady_clock::now();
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
        } else if (cfg.auto_failover_ms > 0) {
            auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  std::chrono::steady_clock::now() - last_primary_ok)
                                  .count();
            if (elapsed_ms >= cfg.auto_failover_ms) {
                ctx->is_replica->store(false, std::memory_order_release);
                if (ctx->cluster_epoch) ctx->cluster_epoch->fetch_add(1, std::memory_order_acq_rel);
                ctx->metrics->set_replication_lag(0);
                break;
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

bool handle_one_request(ConnStream& conn, ServerContext* ctx, std::string& raw, bool allow_keep_alive);

struct ActiveConnGuard {
    int fd;
    ServerContext* ctx;
    ActiveConnGuard(int f, ServerContext* c) : fd(f), ctx(c) {
        if (ctx && ctx->active_fds_mu && ctx->active_fds) {
            std::lock_guard<std::mutex> lk(*ctx->active_fds_mu);
            ctx->active_fds->insert(fd);
        }
        if (ctx && ctx->active_conns) {
            ctx->active_conns->fetch_add(1, std::memory_order_acq_rel);
        }
    }
    ~ActiveConnGuard() {
        if (ctx && ctx->active_fds_mu && ctx->active_fds) {
            std::lock_guard<std::mutex> lk(*ctx->active_fds_mu);
            ctx->active_fds->erase(fd);
        }
#ifdef OXNB_ENABLE_TLS
        OPENSSL_thread_stop();
#endif
        if (ctx && ctx->active_conns) {
            ctx->active_conns->fetch_sub(1, std::memory_order_acq_rel);
        }
    }
};

void handle_client(int fd, bool is_tls, ServerContext* ctx) {
    ActiveConnGuard conn_guard(fd, ctx);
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

    std::string raw;
    raw.reserve(4096);
    constexpr int MAX_KEEPALIVE_REQS = 256;
    for (int req_num = 0; req_num < MAX_KEEPALIVE_REQS && !g_stop; ++req_num) {
        if (!handle_one_request(conn, ctx, raw, req_num + 1 < MAX_KEEPALIVE_REQS)) break;
    }
    conn.close();
}

bool handle_one_request(ConnStream& conn, ServerContext* ctx, std::string& raw, bool allow_keep_alive) {
    constexpr size_t MAX_HDR = 16 * 1024;
    constexpr size_t MAX_BODY = 4 * 1024 * 1024;

    char buf[4096];
    size_t hdr_end = raw.find("\r\n\r\n");

    while (hdr_end == std::string::npos) {
        ssize_t n = conn.read_some(buf, sizeof(buf));
        if (n <= 0) { return false; }
        raw.append(buf, static_cast<size_t>(n));
        hdr_end = raw.find("\r\n\r\n");
        if (hdr_end == std::string::npos && raw.size() > MAX_HDR) {
            ctx->metrics->record_error();
            send_http(conn, 431, "Request Header Fields Too Large", json_err("Headers too large"));
            return false;
        }
    }
    if (hdr_end > MAX_HDR) {
        ctx->metrics->record_error();
        send_http(conn, 431, "Request Header Fields Too Large", json_err("Headers too large"));
        return false;
    }

    std::string_view headers(raw.data(), hdr_end);
    size_t first_eol = headers.find("\r\n");
    std::string_view req_line = headers.substr(0, first_eol);
    size_t sp1 = req_line.find(' ');
    size_t sp2 = (sp1 != std::string_view::npos) ? req_line.find(' ', sp1 + 1) : std::string_view::npos;
    if (sp1 == std::string_view::npos || sp2 == std::string_view::npos) {
        ctx->metrics->record_error();
        send_http(conn, 400, "Bad Request", json_err("Malformed HTTP request line"));
        return false;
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
    bool seen_content_len = false;
    bool keep_alive = allow_keep_alive && (req_line.find("HTTP/1.1") != std::string_view::npos);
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
        if (hname == "transfer-encoding") {
            ctx->metrics->record_error();
            send_http(conn, 400, "Bad Request", json_err("Transfer-Encoding not supported"));
            return false;
        } else if (hname == "content-length") {
            uint64_t parsed_cl = 0;
            if (seen_content_len || !parse_strict_u64(hval, parsed_cl)) {
                ctx->metrics->record_error();
                send_http(conn, 400, "Bad Request", json_err("Invalid or duplicate Content-Length"));
                return false;
            }
            seen_content_len = true;
            content_len = static_cast<size_t>(parsed_cl);
        } else if (hname == "connection") {
            std::string cv = ascii_lower(hval);
            if (cv.find("close") != std::string::npos) keep_alive = false;
            else if (cv.find("keep-alive") != std::string::npos && allow_keep_alive) keep_alive = true;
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
        return false;
    }

    std::string body = raw.substr(hdr_end + 4);
    while (body.size() < content_len) {
        ssize_t n = conn.read_some(buf, sizeof(buf));
        if (n <= 0) return false;
        body.append(buf, static_cast<size_t>(n));
        if (body.size() > MAX_BODY) {
            ctx->metrics->record_error();
            send_http(conn, 413, "Payload Too Large", json_err("Body exceeds 4 MiB limit"));
            return false;
        }
    }
    if (body.size() > content_len) {
        raw = body.substr(content_len);
        body.resize(content_len);
    } else {
        raw.clear();
    }

    // Public health probe
    if (method == "GET" && path == "/health") {
        JsonValue::Object o;
        o["ok"] = true;
        o["engine"] = "0xNB-Search";
        o["version"] = "4.0.0";
        o["encryption_at_rest"] = ctx->engine->encryption_enabled();
        o["wal_tamper_failures"] = static_cast<uint64_t>(ctx->engine->wal_tamper_failures());
        o["pq_tls"] = ctx->pq_tls;
        o["sandboxed"] = ctx->sandboxed;
        o["audit_enabled"] = (ctx->audit != nullptr && ctx->audit->enabled());
        o["rate_limit_enabled"] = (ctx->rate_limiter != nullptr && ctx->rate_limiter->enabled());
        o["mcp_enabled"] = true;
        o["cluster_epoch"] = ctx->cluster_epoch ? ctx->cluster_epoch->load(std::memory_order_relaxed) : uint64_t{1};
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
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))), "application/json", keep_alive);
        return keep_alive;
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
        return false;
    }

    // Consistent-Hash Shard Router probe
    // v4.0.0: Per-Key / Per-Subject Token-Bucket Rate Limiter (OWASP Anti-Oracle & Anti-DoS)
    if (ctx->rate_limiter != nullptr && ctx->rate_limiter->enabled()) {
        std::string subject = auth_token.empty() ? "anonymous" : ("key:" + Sha256::hex(auth_token).substr(0, 16));
        if (!ctx->rate_limiter->allow(subject)) {
            if (ctx->audit) ctx->audit->record("rate_limit", subject, path, "429");
            ctx->metrics->record_error();
            send_http(conn, 429, "Too Many Requests", json_err("Rate limit exceeded"), "application/json", false);
            return false;
        }
    }

    // Distributed Multi-Shard Scatter-Gather Search (v3.0.0)
    if (method == "POST" && path == "/cluster/search") {
        JsonValue req_j;
        std::string err;
        if (!JsonParser::parse(body, req_j, err) || !req_j.is_object()) {
            ctx->metrics->record_error();
            send_http(conn, 400, "Bad Request", json_err(err));
            return false;
        }
        const auto* idx_v = req_j.get("index");
        if (!idx_v || !idx_v->is_string() || idx_v->as_string().empty()) {
            ctx->metrics->record_error();
            send_http(conn, 400, "Bad Request", json_err("Missing 'index' field"));
            return false;
        }
        std::string target_idx = idx_v->as_string();
        size_t top_k = 10;
        if (const auto* kv = req_j.get("top_k"); kv && kv->is_number()) {
            top_k = static_cast<size_t>(std::clamp<int64_t>(kv->as_int(10), 1, 500));
        }

        std::vector<std::future<JsonValue>> futs;
        futs.reserve(ctx->shard_peers.size());
        for (const auto& [shost, sport] : ctx->shard_peers) {
            futs.push_back(std::async(std::launch::async, [shost, sport, target_idx, body, auth_token]() {
                JsonValue out;
                if (http_post_json(shost, sport, "/indexes/" + target_idx + "/search", body, auth_token, out)) {
                    return out;
                }
                return JsonValue{};
            }));
        }

        std::unordered_map<std::string, JsonValue> merged_hits;
        std::unordered_map<std::string, std::unordered_map<std::string, size_t>> merged_facets;
        uint64_t total_candidates = 0;
        uint64_t shards_responded = 0;

        auto ingest_resp = [&](const JsonValue& r) {
            if (!r.is_object()) return;
            ++shards_responded;
            if (const auto* tc = r.get("total_candidates"); tc && tc->is_number()) {
                total_candidates += static_cast<uint64_t>(tc->as_number());
            }
            if (const auto* hv = r.get("hits"); hv && hv->is_array()) {
                for (const auto& h : hv->as_array()) {
                    if (!h.is_object()) continue;
                    const auto* idv = h.get("id");
                    if (!idv || !idv->is_string()) continue;
                    const std::string& hid = idv->as_string();
                    const auto* sv = h.get("score");
                    double hscore = (sv != nullptr && sv->is_number()) ? sv->as_number() : 0.0;
                    auto it = merged_hits.find(hid);
                    if (it == merged_hits.end()) {
                        merged_hits.emplace(hid, h);
                    } else {
                        const auto* psv = it->second.get("score");
                        double prev = (psv != nullptr && psv->is_number()) ? psv->as_number() : 0.0;
                        if (hscore > prev) it->second = h;
                    }
                }
            }
            if (const auto* fv = r.get("facets"); fv && fv->is_object()) {
                for (const auto& [field, buckets] : fv->as_object()) {
                    if (!buckets.is_object()) continue;
                    for (const auto& [val, cnt] : buckets.as_object()) {
                        if (cnt.is_number()) merged_facets[field][val] += static_cast<size_t>(cnt.as_number());
                    }
                }
            }
        };

        if (ctx->shard_peers.empty()) {
            auto lidx = ctx->engine->get_index(target_idx);
            if (lidx) {
                SearchRequest sreq;
                if (SearchEngine::parse_search_request(req_j, sreq, err)) {
                    ingest_resp(SearchEngine::serialize_response(lidx->search(sreq)));
                }
            }
        } else {
            for (auto& f : futs) ingest_resp(f.get());
        }

        std::vector<JsonValue> hit_vec;
        hit_vec.reserve(merged_hits.size());
        for (auto& [_, h] : merged_hits) hit_vec.push_back(std::move(h));

        std::sort(hit_vec.begin(), hit_vec.end(), [](const JsonValue& a, const JsonValue& b) {
            const auto* asv = a.get("score");
            const auto* bsv = b.get("score");
            double sa = (asv != nullptr && asv->is_number()) ? asv->as_number() : 0.0;
            double sb = (bsv != nullptr && bsv->is_number()) ? bsv->as_number() : 0.0;
            if (sa != sb) return sa > sb;
            const auto* aiv = a.get("id");
            const auto* biv = b.get("id");
            std::string ia = (aiv != nullptr && aiv->is_string()) ? aiv->as_string() : "";
            std::string ib = (biv != nullptr && biv->is_string()) ? biv->as_string() : "";
            return ia < ib;
        });
        if (hit_vec.size() > top_k) hit_vec.resize(top_k);

        JsonValue::Object out;
        out["ok"] = true;
        out["shards_responded"] = shards_responded;
        out["total_candidates"] = total_candidates;
        out["hits"] = JsonValue(std::move(hit_vec));
        if (!merged_facets.empty()) {
            JsonValue::Object fo;
            for (const auto& [field, buckets] : merged_facets) {
                JsonValue::Object bo;
                for (const auto& [val, cnt] : buckets) bo[val] = static_cast<uint64_t>(cnt);
                fo[field] = std::move(bo);
            }
            out["facets"] = std::move(fo);
        }
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(out))), "application/json", keep_alive);
        return keep_alive;
    }

    if (method == "GET" && path == "/cluster/route") {
        std::string key = get_query_param(query_str, "key");
        if (key.empty()) {
            ctx->metrics->record_error();
            send_http(conn, 400, "Bad Request", json_err("Missing query parameter 'key'"));
            return false;
        }
        JsonValue::Object o;
        o["ok"] = true;
        o["key"] = key;
        o["shard"] = ctx->ring->route_key(key);
        JsonValue::Array sarr;
        for (const auto& s : ctx->ring->shards()) sarr.emplace_back(s);
        o["shards"] = std::move(sarr);
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))), "application/json", keep_alive);
        return keep_alive;
    }

    // Authenticate (no-op when SecurityManager has 0 rules -> zero-overhead opt-in)
    ApiKeyRule rule;
    rule.role = AuthRole::Admin;
    const bool auth_on = ctx->security->enabled();
    if (auth_on) {
        if (auth_token.empty() || !ctx->security->authenticate(auth_token, rule)) {
            ctx->metrics->record_error();
            send_http(conn, 401, "Unauthorized", json_err("Invalid or missing API key"));
            return false;
        }
    }

    // v4.0.0: Tamper-Evident SHA-256 Hash-Chained Audit Log Verification
    if (method == "GET" && path == "/audit/verify") {
        if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
            ctx->metrics->record_error();
            send_http(conn, 403, "Forbidden", json_err("Admin role required"));
            return false;
        }
        size_t cnt = 0;
        std::string head = AuditLogger::GENESIS_HASH;
        bool valid = (ctx->audit != nullptr) ? ctx->audit->verify_chain(cnt, head) : true;
        JsonValue::Object o;
        o["ok"] = valid;
        o["valid"] = valid;
        o["entries"] = static_cast<uint64_t>(cnt);
        o["head_hash"] = head;
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))), "application/json", keep_alive);
        return keep_alive;
    }

    // v4.0.0: Built-in Native MCP (Model Context Protocol) JSON-RPC 2.0 Server
    if (method == "POST" && path == "/mcp") {
        JsonValue rpc;
        std::string err;
        if (!JsonParser::parse(body, rpc, err) || !rpc.is_object()) {
            send_http(conn, 400, "Bad Request", json_err("Invalid JSON-RPC 2.0 payload"));
            return false;
        }
        const auto* m_v = rpc.get("method");
        const auto* id_v = rpc.get("id");
        std::string m = (m_v && m_v->is_string()) ? m_v->as_string() : "";

        JsonValue::Object resp;
        resp["jsonrpc"] = "2.0";
        if (id_v != nullptr) resp["id"] = *id_v;

        if (m == "initialize") {
            JsonValue::Object res, srv, caps, tools_cap;
            res["protocolVersion"] = "2024-11-05";
            srv["name"] = "0xNB-Search";
            srv["version"] = "4.0.0";
            res["serverInfo"] = JsonValue(std::move(srv));
            tools_cap["listChanged"] = false;
            caps["tools"] = JsonValue(std::move(tools_cap));
            res["capabilities"] = JsonValue(std::move(caps));
            resp["result"] = JsonValue(std::move(res));
        } else if (m == "tools/list") {
            JsonValue::Array tools;
            auto make_tool = [](const char* tname, const char* desc) {
                JsonValue::Object t, schema;
                t["name"] = tname;
                t["description"] = desc;
                schema["type"] = "object";
                t["inputSchema"] = JsonValue(std::move(schema));
                return JsonValue(std::move(t));
            };
            tools.push_back(make_tool("oxnb_search", "Hybrid BM25 + HNSW + Learned Sparse + MUVERA + Geo search"));
            tools.push_back(make_tool("oxnb_upsert", "Index or update a document with text, vectors, sparse_vector, or multi_vectors"));
            tools.push_back(make_tool("oxnb_health", "Inspect cluster health, encryption, PQ-TLS, and WAL status"));
            JsonValue::Object res;
            res["tools"] = std::move(tools);
            resp["result"] = JsonValue(std::move(res));
        } else if (m == "tools/call") {
            const auto* params = rpc.get("params");
            const auto* tname = (params && params->is_object()) ? params->get("name") : nullptr;
            const auto* args = (params && params->is_object()) ? params->get("arguments") : nullptr;
            std::string tn = (tname && tname->is_string()) ? tname->as_string() : "";
            std::string result_text;
            bool is_err = false;

            if (tn == "oxnb_health") {
                JsonValue::Object ho;
                ho["engine"] = "0xNB-Search";
                ho["version"] = "4.0.0";
                ho["encryption_at_rest"] = ctx->engine->encryption_enabled();
                ho["wal_seq"] = ctx->engine->wal_seq();
                result_text = json_serialize(JsonValue(std::move(ho)));
            } else if (tn == "oxnb_search" && args && args->is_object()) {
                const auto* iv = args->get("index");
                std::string iname = (iv && iv->is_string()) ? iv->as_string() : "";
                if (auth_on && !SecurityManager::authorize_index(rule, iname)) {
                    is_err = true;
                    result_text = "Index access denied (ILS)";
                } else {
                    auto idx = ctx->engine->get_index(iname);
                    SearchRequest sreq;
                    if (!idx || !SearchEngine::parse_search_request(*args, sreq, err)) {
                        is_err = true;
                        result_text = idx ? err : "Index not found";
                    } else {
                        if (auth_on && !rule.dls_eq.empty()) {
                            for (const auto& [dk, dv] : rule.dls_eq) sreq.eq_filters[dk] = dv;
                        }
                        auto sr = idx->search(sreq);
                        if (auth_on && !rule.fls_exclude.empty()) {
                            for (auto& h : sr.hits) SecurityManager::apply_fls(h.payload, rule.fls_exclude);
                        }
                        if (ctx->hide_raw_scores || (auth_on && rule.hide_scores)) {
                            for (auto& h : sr.hits) h.score = 0.0;
                        }
                        if (ctx->audit) ctx->audit->record("mcp_search", auth_on ? "auth_key" : "open", iname, "ok");
                        result_text = json_serialize(SearchEngine::serialize_response(sr));
                    }
                }
            } else if (tn == "oxnb_upsert" && args && args->is_object()) {
                const auto* iv = args->get("index");
                const auto* dv = args->get("doc");
                std::string iname = (iv && iv->is_string()) ? iv->as_string() : "";
                if (auth_on && (!SecurityManager::authorize_role(rule, AuthRole::Write) ||
                                !SecurityManager::authorize_index(rule, iname))) {
                    is_err = true;
                    result_text = "Forbidden";
                } else if (!dv || !dv->is_object() || !ctx->engine->upsert_from_json(iname, *dv, err)) {
                    is_err = true;
                    result_text = err.empty() ? "Invalid doc" : err;
                } else {
                    if (ctx->audit) ctx->audit->record("mcp_upsert", auth_on ? "auth_key" : "open", iname, "ok");
                    result_text = "{\"ok\":true}";
                }
            } else {
                is_err = true;
                result_text = "Unknown MCP tool or missing arguments";
            }

            JsonValue::Object item;
            item["type"] = "text";
            item["text"] = result_text;
            JsonValue::Array content;
            content.emplace_back(std::move(item));
            JsonValue::Object res;
            res["content"] = std::move(content);
            res["isError"] = is_err;
            resp["result"] = JsonValue(std::move(res));
        } else {
            JsonValue::Object eobj;
            eobj["code"] = static_cast<int64_t>(-32601);
            eobj["message"] = "Method not found";
            resp["error"] = JsonValue(std::move(eobj));
        }
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(resp))), "application/json", keep_alive);
        return keep_alive;
    }



    // Replication: stream incremental WAL records (Admin)
    if (method == "GET" && path == "/replication/wal") {
        if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
            ctx->metrics->record_error();
            send_http(conn, 403, "Forbidden", json_err("Admin role required"));
            return false;
        }
        uint64_t since = 0;
        size_t limit = 500;
        {
            std::string s_str = get_query_param(query_str, "since");
            if (!s_str.empty() && !parse_strict_u64(s_str, since)) {
                ctx->metrics->record_error();
                send_http(conn, 400, "Bad Request", json_err("Invalid since parameter"));
                return false;
            }
            std::string l_str = get_query_param(query_str, "limit");
            uint64_t parsed_limit = 500;
            if (!l_str.empty()) {
                if (!parse_strict_u64(l_str, parsed_limit) || parsed_limit == 0) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err("Invalid limit parameter"));
                    return false;
                }
                limit = static_cast<size_t>(std::min<uint64_t>(2000, parsed_limit));
            }
        }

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
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))), "application/json", keep_alive);
        return keep_alive;
    }

    // Replication: full live state snapshot for fresh/lagging replicas (Admin)
    if (method == "GET" && path == "/replication/snapshot") {
        if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
            ctx->metrics->record_error();
            send_http(conn, 403, "Forbidden", json_err("Admin role required"));
            return false;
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
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))), "application/json", keep_alive);
        return keep_alive;
    }

    // Admin: promote read-only replica to writable primary in <1 ms (zero restart)
    if (method == "POST" && path == "/admin/promote") {
        if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
            ctx->metrics->record_error();
            send_http(conn, 403, "Forbidden", json_err("Admin role required"));
            return false;
        }
        ctx->is_replica->store(false, std::memory_order_release);
        ctx->metrics->set_replication_lag(0);
        JsonValue::Object o;
        o["ok"] = true;
        o["role"] = "primary";
        o["wal_seq"] = static_cast<uint64_t>(ctx->engine->wal_seq());
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))), "application/json", keep_alive);
        return keep_alive;
    }

    // Admin: snapshot + WAL compaction
    if (method == "POST" && path == "/admin/snapshot") {
        if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
            ctx->metrics->record_error();
            send_http(conn, 403, "Forbidden", json_err("Admin role required"));
            return false;
        }
        bool ok = ctx->engine->snapshot_and_compact();
        if (!ok) {
            ctx->metrics->record_error();
            send_http(conn, 500, "Internal Server Error", json_err("Snapshot compaction failed"));
            return false;
        }
        JsonValue::Object o;
        o["ok"] = true;
        o["wal_bytes"] = static_cast<uint64_t>(ctx->engine->wal_size_bytes());
        o["snapshot_bytes"] = static_cast<uint64_t>(ctx->engine->snapshot_size_bytes());
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))), "application/json", keep_alive);
        return keep_alive;
    }

    // Admin: register/update scoped API key
    if (method == "POST" && path == "/admin/keys") {
        if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
            ctx->metrics->record_error();
            send_http(conn, 403, "Forbidden", json_err("Admin role required"));
            return false;
        }
        JsonValue j;
        std::string err;
        if (!JsonParser::parse(body, j, err) || !ctx->security->add_rule_from_json(j, err)) {
            ctx->metrics->record_error();
            send_http(conn, 400, "Bad Request", json_err(err));
            return false;
        }
        send_http(conn, 200, "OK", "{\"ok\":true}", "application/json", keep_alive);
        return keep_alive;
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
            return false;
        }
        if (reject_if_replica() || reject_if_oom()) return false;
        JsonValue j;
        std::string err;
        if (!JsonParser::parse(body, j, err) || !j.is_object()) {
            ctx->metrics->record_error();
            send_http(conn, 400, "Bad Request", json_err(err));
            return false;
        }
        const auto* name = j.get("name");
        if (!name || !name->is_string()) {
            ctx->metrics->record_error();
            send_http(conn, 400, "Bad Request", json_err("Missing 'name'"));
            return false;
        }
        if (auth_on && !SecurityManager::authorize_index(rule, name->as_string())) {
            ctx->metrics->record_error();
            send_http(conn, 403, "Forbidden", json_err("Index access denied (ILS)"));
            return false;
        }
        AnalyzerMode mode = AnalyzerMode::Standard;
        if (const auto* an = j.get("analyzer"); an && an->is_string()) {
            if (an->as_string() == "indian_address") mode = AnalyzerMode::IndianAddress;
            else if (an->as_string() == "english_stem") mode = AnalyzerMode::EnglishStem;
        }
        if (!ctx->engine->create_index(name->as_string(), mode, err)) {
            ctx->metrics->record_error();
            send_http(conn, 400, "Bad Request", json_err(err));
            return false;
        }
        JsonValue::Object o;
        o["ok"] = true;
        o["index"] = name->as_string();
        send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))), "application/json", keep_alive);
        return keep_alive;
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
                return false;
            }

            if (method == "POST" && action == "synonyms") {
                if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
                    ctx->metrics->record_error();
                    send_http(conn, 403, "Forbidden", json_err("Admin role required"));
                    return false;
                }
                if (reject_if_replica()) return false;
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err) || !j.is_object()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    return false;
                }
                const auto* terms_val = j.get("terms");
                if (!terms_val || !terms_val->is_array()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err("Missing 'terms' array"));
                    return false;
                }
                std::vector<std::string> grp;
                for (const auto& t : terms_val->as_array()) {
                    if (t.is_string()) grp.push_back(t.as_string());
                }
                if (!ctx->engine->add_synonyms(idx_name, grp, err)) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    return false;
                }
                send_http(conn, 200, "OK", "{\"ok\":true}", "application/json", keep_alive);
        return keep_alive;
            }

            if (method == "POST" && action == "zones") {
                if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
                    ctx->metrics->record_error();
                    send_http(conn, 403, "Forbidden", json_err("Admin role required"));
                    return false;
                }
                if (reject_if_replica()) return false;
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err) || !j.is_object()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    return false;
                }
                const auto* zid = j.get("zone_id");
                const auto* poly = j.get("polygon");
                if (!zid || !zid->is_string() || !poly || !poly->is_array()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err("Requires string 'zone_id' and array 'polygon'"));
                    return false;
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
                    return false;
                }
                send_http(conn, 200, "OK", "{\"ok\":true}", "application/json", keep_alive);
        return keep_alive;
            }

            if (method == "POST" && action == "zones/check") {
                auto idx = ctx->engine->get_index(idx_name);
                if (!idx) {
                    ctx->metrics->record_error();
                    send_http(conn, 404, "Not Found", json_err("Index not found"));
                    return false;
                }
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err) || !j.is_object()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    return false;
                }
                const auto* lat = j.get("lat");
                const auto* lon = j.get("lon");
                if (!lat || !lon || !lat->is_number() || !lon->is_number()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err("Requires numeric 'lat' and 'lon'"));
                    return false;
                }
                auto matched = idx->check_zones(lat->as_number(), lon->as_number());
                JsonValue::Object o;
                o["ok"] = true;
                JsonValue::Array arr;
                for (const auto& z : matched) arr.emplace_back(z);
                o["zones"] = std::move(arr);
                send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))), "application/json", keep_alive);
        return keep_alive;
            }

            if (method == "POST" && action == "docs/bulk") {
                if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Write)) {
                    ctx->metrics->record_error();
                    send_http(conn, 403, "Forbidden", json_err("Write role required"));
                    return false;
                }
                if (reject_if_replica() || reject_if_oom()) return false;
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err) || !j.is_object()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    return false;
                }
                const auto* docs_v = j.get("docs");
                if (!docs_v || !docs_v->is_array()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err("Missing 'docs' array"));
                    return false;
                }
                size_t indexed = 0;
                for (const auto& item : docs_v->as_array()) {
                    if (!item.is_object()) {
                        ctx->metrics->record_error();
                        send_http(conn, 400, "Bad Request", json_err("Bulk item must be JSON object"));
                        return false;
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
                                return false;
                            }
                            tags_obj[dk] = dv;
                        }
                    }
                    if (!ctx->engine->upsert_from_json(idx_name, doc_copy, err)) {
                        ctx->metrics->record_error();
                        send_http(conn, 400, "Bad Request", json_err(err));
                        return false;
                    }
                    ++indexed;
                }
                ctx->metrics->record_write(indexed);
                JsonValue::Object o;
                o["ok"] = true;
                o["indexed"] = static_cast<uint64_t>(indexed);
                send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))), "application/json", keep_alive);
        return keep_alive;
            }

            if (method == "POST" && action == "docs") {
                if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Write)) {
                    ctx->metrics->record_error();
                    send_http(conn, 403, "Forbidden", json_err("Write role required"));
                    return false;
                }
                if (reject_if_replica() || reject_if_oom()) return false;
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err) || !j.is_object()) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    return false;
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
                            return false;
                        }
                        tags_obj[dk] = dv;
                    }
                }
                if (!ctx->engine->upsert_from_json(idx_name, j, err)) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    return false;
                }
                ctx->metrics->record_write(1);
                send_http(conn, 200, "OK", "{\"ok\":true}", "application/json", keep_alive);
        return keep_alive;
            }

            if (method == "DELETE" && action.rfind("docs/", 0) == 0) {
                if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Write)) {
                    ctx->metrics->record_error();
                    send_http(conn, 403, "Forbidden", json_err("Write role required"));
                    return false;
                }
                if (reject_if_replica()) return false;
                std::string doc_id = action.substr(5);
                if (auth_on && !rule.dls_eq.empty()) {
                    auto idx = ctx->engine->get_index(idx_name);
                    if (idx && !idx->check_doc_dls(doc_id, rule.dls_eq)) {
                        ctx->metrics->record_error();
                        send_http(conn, 403, "Forbidden", json_err("DLS violation on delete"));
                        return false;
                    }
                }
                std::string err;
                bool ok = ctx->engine->delete_doc(idx_name, doc_id, err);
                if (ok) ctx->metrics->record_delete();
                else ctx->metrics->record_error();
                JsonValue::Object o;
                o["ok"] = ok;
                send_http(conn, ok ? 200 : 404, ok ? "OK" : "Not Found", json_serialize(JsonValue(std::move(o))));
                return false;
            }

            if (method == "POST" && action == "search") {
                auto t0 = std::chrono::steady_clock::now();
                auto idx = ctx->engine->get_index(idx_name);
                if (!idx) {
                    ctx->metrics->record_error();
                    send_http(conn, 404, "Not Found", json_err("Index not found"));
                    return false;
                }
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err)) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    return false;
                }
                SearchRequest req;
                if (!SearchEngine::parse_search_request(j, req, err)) {
                    ctx->metrics->record_error();
                    send_http(conn, 400, "Bad Request", json_err(err));
                    return false;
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
                // v4.0.0 OWASP LLM09:2026 Anti-Membership-Inference Score Obfuscation
                if (ctx->hide_raw_scores || (auth_on && rule.hide_scores)) {
                    for (auto& h : resp.hits) h.score = 0.0;
                }
                if (ctx->audit) ctx->audit->record("search", auth_on ? "auth_key" : "open", idx_name, "ok");
                double ms = std::chrono::duration<double, std::milli>(
                    std::chrono::steady_clock::now() - t0).count();
                ctx->metrics->record_search(ms);
                send_http(conn, 200, "OK", json_serialize(SearchEngine::serialize_response(resp)), "application/json", keep_alive);
        return keep_alive;
            }
        }
    }

    ctx->metrics->record_error();
    send_http(conn, 404, "Not Found", json_err("Route not found"), "application/json", false);
    return false;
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
    std::string encrypt_key_hex;
    std::string audit_log_path;
    bool audit_enabled = false;
    double rate_limit_rps = 0.0;
    double rate_limit_burst = 0.0;
    bool hide_raw_scores = false;
    bool enable_sandbox = false;
    int max_conns = 2048;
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
        else if (a == "--auto-failover-ms" && i + 1 < argc) repl_cfg.auto_failover_ms = std::max(0, std::atoi(argv[++i]));
        else if (a == "--encrypt-key-hex" && i + 1 < argc) encrypt_key_hex = argv[++i];
        else if (a == "--audit-log" && i + 1 < argc) { audit_log_path = argv[++i]; audit_enabled = true; }
        else if (a == "--audit") audit_enabled = true;
        else if (a == "--rate-limit-rps" && i + 1 < argc) rate_limit_rps = std::atof(argv[++i]);
        else if (a == "--rate-limit-burst" && i + 1 < argc) rate_limit_burst = std::atof(argv[++i]);
        else if (a == "--hide-raw-scores") hide_raw_scores = true;
        else if (a == "--sandbox") enable_sandbox = true;
        else if (a == "--max-conns" && i + 1 < argc) max_conns = std::max(1, std::atoi(argv[++i]));
    }

    if (port <= 0 && !tls_cfg.enabled) {
        std::cerr << "Error: Both plaintext --port and --tls-port are disabled.\n";
        return 1;
    }

    SearchEngine engine;
    std::string mmap_dir = data_dir.empty() ? "/tmp/oxnb_search_mmap" : data_dir;
    if (mmap_vectors) engine.set_mmap_vectors(true, mmap_dir);
    if (mmap_payloads) engine.set_mmap_payloads(true, mmap_dir);
    if (encrypt_key_hex.empty()) {
        if (const char* env_k = std::getenv("OXNB_ENCRYPT_KEY_HEX"); env_k && *env_k) {
            encrypt_key_hex = env_k;
        }
    }
    if (!encrypt_key_hex.empty()) {
        std::string err;
        if (!engine.enable_encryption_hex(encrypt_key_hex, err)) {
            std::cerr << "Encryption-at-rest error: " << err << "\n";
            return 1;
        }
        explicit_zeroize(encrypt_key_hex.data(), encrypt_key_hex.size());
    }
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
    std::vector<std::pair<std::string, int>> shard_peers;
    if (!shards_csv.empty()) {
        size_t p = 0;
        while (p < shards_csv.size()) {
            size_t c = shards_csv.find(',', p);
            std::string s = shards_csv.substr(p, c == std::string::npos ? shards_csv.size() - p : c - p);
            if (!s.empty()) {
                ring.add_shard(s);
                size_t col = s.rfind(':');
                if (col != std::string::npos && col > 0 && col + 1 < s.size()) {
                    uint64_t sp_num = 0;
                    if (parse_strict_u64(s.substr(col + 1), sp_num) && sp_num >= 1 && sp_num <= 65535) {
                        shard_peers.emplace_back(s.substr(0, col), static_cast<int>(sp_num));
                    }
                }
            }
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

    RateLimiter rate_limiter;
    if (rate_limit_rps > 0.0) rate_limiter.configure(rate_limit_rps, rate_limit_burst);

    AuditLogger audit_logger;
    if (audit_enabled) {
        audit_logger.enable(audit_log_path);
        audit_logger.record("server_start", "system", "0xNB-Search", "v4.0.0");
    }

    bool sandboxed = false;
    if (enable_sandbox) {
        sandboxed = enable_process_sandbox();
    }

    std::atomic<uint64_t> cluster_epoch{1};
    std::atomic<bool> is_replica{repl_cfg.enabled};
    std::atomic<int> active_conns{0};
    std::mutex active_fds_mu;
    std::unordered_set<int> active_fds;
    ServerContext ctx{&engine, &security, &metrics, &ring,
                      tls_cfg.enabled ? &tls_ctx : nullptr,
                      &rate_limiter, &audit_logger,
                      &is_replica, &cluster_epoch, &active_conns,
                      &active_fds_mu, &active_fds, max_conns,
                      std::move(shard_peers), tls_cfg.enabled,
                      tls_cfg.enabled && tls_ctx.pq_hybrid_active(),
                      hide_raw_scores, sandboxed};

    std::thread repl_thread;
    if (repl_cfg.enabled) {
        repl_thread = std::thread(replica_sync_loop, repl_cfg, &ctx);
    }

    if (!quiet) {
        if (g_plain_fd >= 0) {
            std::cout << "0xNB-Search v4.0.0 (" << (repl_cfg.enabled ? "replica" : "primary")
                      << ") listening on http://" << host << ":" << port << "\n";
        }
        if (g_tls_fd >= 0) {
            std::cout << "0xNB-Search v4.0.0 (" << (repl_cfg.enabled ? "replica" : "primary")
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
    close_listener(g_plain_fd);
    close_listener(g_tls_fd);
    // Interrupt all active Keep-Alive client sockets so worker threads exit immediately
    {
        std::lock_guard<std::mutex> lk(active_fds_mu);
        for (int cfd : active_fds) {
            ::shutdown(cfd, SHUT_RDWR);
        }
    }
    if (repl_thread.joinable()) repl_thread.join();
    // Wait for all detached client worker threads to release SSL* and exit before destroying SSL_CTX
    for (int i = 0; i < 600 && active_conns.load(std::memory_order_acquire) > 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
#ifdef OXNB_ENABLE_TLS
    tls_ctx.reset();
    OPENSSL_cleanup();
#endif
    return 0;
}
