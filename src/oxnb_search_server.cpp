#include <arpa/inet.h>
#include <cctype>
#include <csignal>
#include <cstring>
#include <iostream>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "oxnb/search/engine.hpp"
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

void send_http(ConnStream& conn, int code, const char* status, const std::string& body) {
    std::string resp = "HTTP/1.1 " + std::to_string(code) + " " + status +
                       "\r\nContent-Type: application/json\r\nContent-Length: " +
                       std::to_string(body.size()) +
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

struct ServerContext {
    SearchEngine* engine = nullptr;
    SecurityManager* security = nullptr;
    TlsServerContext* tls = nullptr;
    bool tls_enabled = false;
};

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
        send_http(conn, 400, "Bad Request", json_err("Malformed HTTP request line"));
        conn.close();
        return;
    }
    std::string method(req_line.substr(0, sp1));
    std::string path(req_line.substr(sp1 + 1, sp2 - sp1 - 1));
    if (auto qpos = path.find('?'); qpos != std::string::npos) path.resize(qpos);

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
        o["version"] = "1.5.0";
        o["tls"] = ctx->tls_enabled;
        o["auth_enabled"] = ctx->security->enabled();
        o["mmap_vectors"] = ctx->engine->mmap_vectors_enabled();
#if defined(__AVX2__)
        o["simd"] = "AVX2";
#else
        o["simd"] = "Scalar";
#endif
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
            send_http(conn, 401, "Unauthorized", json_err("Invalid or missing API key"));
            conn.close();
            return;
        }
    }

    // Admin: snapshot + WAL compaction
    if (method == "POST" && path == "/admin/snapshot") {
        if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
            send_http(conn, 403, "Forbidden", json_err("Admin role required"));
            conn.close();
            return;
        }
        bool ok = ctx->engine->snapshot_and_compact();
        if (!ok) {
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
            send_http(conn, 403, "Forbidden", json_err("Admin role required"));
            conn.close();
            return;
        }
        JsonValue j;
        std::string err;
        if (!JsonParser::parse(body, j, err) || !ctx->security->add_rule_from_json(j, err)) {
            send_http(conn, 400, "Bad Request", json_err(err));
            conn.close();
            return;
        }
        send_http(conn, 200, "OK", "{\"ok\":true}");
        conn.close();
        return;
    }

    // Create index (Admin)
    if (method == "POST" && path == "/indexes") {
        if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
            send_http(conn, 403, "Forbidden", json_err("Admin role required"));
            conn.close();
            return;
        }
        JsonValue j;
        std::string err;
        if (!JsonParser::parse(body, j, err) || !j.is_object()) {
            send_http(conn, 400, "Bad Request", json_err(err));
            conn.close();
            return;
        }
        const auto* name = j.get("name");
        if (!name || !name->is_string()) {
            send_http(conn, 400, "Bad Request", json_err("Missing 'name'"));
            conn.close();
            return;
        }
        if (auth_on && !SecurityManager::authorize_index(rule, name->as_string())) {
            send_http(conn, 403, "Forbidden", json_err("Index access denied (ILS)"));
            conn.close();
            return;
        }
        AnalyzerMode mode = AnalyzerMode::Standard;
        if (const auto* an = j.get("analyzer"); an && an->is_string() && an->as_string() == "indian_address") {
            mode = AnalyzerMode::IndianAddress;
        }
        if (!ctx->engine->create_index(name->as_string(), mode, err)) {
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
                send_http(conn, 403, "Forbidden", json_err("Index access denied (ILS)"));
                conn.close();
                return;
            }

            if (method == "POST" && action == "synonyms") {
                if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Admin)) {
                    send_http(conn, 403, "Forbidden", json_err("Admin role required"));
                    conn.close();
                    return;
                }
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err) || !j.is_object()) {
                    send_http(conn, 400, "Bad Request", json_err(err));
                    conn.close();
                    return;
                }
                const auto* tv = j.get("terms");
                if (!tv || !tv->is_array()) {
                    send_http(conn, 400, "Bad Request", json_err("Missing 'terms' array"));
                    conn.close();
                    return;
                }
                std::vector<std::string> grp;
                for (const auto& t : tv->as_array()) {
                    if (t.is_string()) grp.push_back(t.as_string());
                }
                if (!ctx->engine->add_synonyms(idx_name, grp, err)) {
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
                    send_http(conn, 403, "Forbidden", json_err("Admin role required"));
                    conn.close();
                    return;
                }
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err) || !j.is_object()) {
                    send_http(conn, 400, "Bad Request", json_err(err));
                    conn.close();
                    return;
                }
                const auto* zid = j.get("zone_id");
                const auto* poly = j.get("polygon");
                if (!zid || !zid->is_string() || !poly || !poly->is_array()) {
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
                    send_http(conn, 404, "Not Found", json_err("Index not found"));
                    conn.close();
                    return;
                }
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err) || !j.is_object()) {
                    send_http(conn, 400, "Bad Request", json_err(err));
                    conn.close();
                    return;
                }
                const auto* lat = j.get("lat");
                const auto* lon = j.get("lon");
                if (!lat || !lon || !lat->is_number() || !lon->is_number()) {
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
                    send_http(conn, 403, "Forbidden", json_err("Write role required"));
                    conn.close();
                    return;
                }
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err) || !j.is_object()) {
                    send_http(conn, 400, "Bad Request", json_err(err));
                    conn.close();
                    return;
                }
                const auto* docs_v = j.get("docs");
                if (!docs_v || !docs_v->is_array()) {
                    send_http(conn, 400, "Bad Request", json_err("Missing 'docs' array"));
                    conn.close();
                    return;
                }
                size_t indexed = 0;
                for (const auto& item : docs_v->as_array()) {
                    if (!item.is_object()) {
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
                                send_http(conn, 403, "Forbidden", json_err("DLS violation on bulk write"));
                                conn.close();
                                return;
                            }
                            tags_obj[dk] = dv;
                        }
                    }
                    if (!ctx->engine->upsert_from_json(idx_name, doc_copy, err)) {
                        send_http(conn, 400, "Bad Request", json_err(err));
                        conn.close();
                        return;
                    }
                    ++indexed;
                }
                JsonValue::Object o;
                o["ok"] = true;
                o["indexed"] = static_cast<uint64_t>(indexed);
                send_http(conn, 200, "OK", json_serialize(JsonValue(std::move(o))));
                conn.close();
                return;
            }

            if (method == "POST" && action == "docs") {
                if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Write)) {
                    send_http(conn, 403, "Forbidden", json_err("Write role required"));
                    conn.close();
                    return;
                }
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err) || !j.is_object()) {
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
                            send_http(conn, 403, "Forbidden", json_err("DLS violation on write"));
                            conn.close();
                            return;
                        }
                        tags_obj[dk] = dv;
                    }
                }
                if (!ctx->engine->upsert_from_json(idx_name, j, err)) {
                    send_http(conn, 400, "Bad Request", json_err(err));
                    conn.close();
                    return;
                }
                send_http(conn, 200, "OK", "{\"ok\":true}");
                conn.close();
                return;
            }

            if (method == "DELETE" && action.rfind("docs/", 0) == 0) {
                if (auth_on && !SecurityManager::authorize_role(rule, AuthRole::Write)) {
                    send_http(conn, 403, "Forbidden", json_err("Write role required"));
                    conn.close();
                    return;
                }
                std::string doc_id = action.substr(5);
                if (auth_on && !rule.dls_eq.empty()) {
                    auto idx = ctx->engine->get_index(idx_name);
                    if (idx && !idx->check_doc_dls(doc_id, rule.dls_eq)) {
                        send_http(conn, 403, "Forbidden", json_err("DLS violation on delete"));
                        conn.close();
                        return;
                    }
                }
                std::string err;
                bool ok = ctx->engine->delete_doc(idx_name, doc_id, err);
                JsonValue::Object o;
                o["ok"] = ok;
                send_http(conn, ok ? 200 : 404, ok ? "OK" : "Not Found", json_serialize(JsonValue(std::move(o))));
                conn.close();
                return;
            }

            if (method == "POST" && action == "search") {
                auto idx = ctx->engine->get_index(idx_name);
                if (!idx) {
                    send_http(conn, 404, "Not Found", json_err("Index not found"));
                    conn.close();
                    return;
                }
                JsonValue j;
                std::string err;
                if (!JsonParser::parse(body, j, err)) {
                    send_http(conn, 400, "Bad Request", json_err(err));
                    conn.close();
                    return;
                }
                SearchRequest req;
                if (!SearchEngine::parse_search_request(j, req, err)) {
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
                send_http(conn, 200, "OK", json_serialize(SearchEngine::serialize_response(resp)));
                conn.close();
                return;
            }
        }
    }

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
    bool quiet = false;
    std::string api_key;
    std::string keys_file;
    TlsConfig tls_cfg;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--host" && i + 1 < argc) host = argv[++i];
        else if (a == "--port" && i + 1 < argc) port = std::atoi(argv[++i]);
        else if (a == "--data-dir" && i + 1 < argc) data_dir = argv[++i];
        else if (a == "--wal-fsync") wal_fsync = true;
        else if (a == "--mmap-vectors") mmap_vectors = true;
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
        }
    }

    if (port <= 0 && !tls_cfg.enabled) {
        std::cerr << "Error: Both plaintext --port and --tls-port are disabled.\n";
        return 1;
    }

    SearchEngine engine;
    if (mmap_vectors) engine.set_mmap_vectors(true, data_dir.empty() ? "/tmp/oxnb_search_mmap" : data_dir);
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

    ServerContext ctx{&engine, &security, tls_cfg.enabled ? &tls_ctx : nullptr, tls_cfg.enabled};

    if (!quiet) {
        if (g_plain_fd >= 0) {
            std::cout << "0xNB-Search v1.5.0 listening on http://" << host << ":" << port << "\n";
        }
        if (g_tls_fd >= 0) {
            std::cout << "0xNB-Search v1.5.0 listening on https://" << host << ":" << tls_cfg.tls_port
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

    close_listener(g_plain_fd);
    close_listener(g_tls_fd);
    return 0;
}
