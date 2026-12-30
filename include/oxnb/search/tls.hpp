#pragma once
#include <cstdint>
#include <string>

#ifdef OXNB_ENABLE_TLS
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#endif

namespace oxnb::search {

struct TlsConfig {
    bool enabled = false;
    int tls_port = 0;
    std::string cert_file;
    std::string key_file;
    std::string ca_file;
    bool require_client_cert = false;  // mTLS
    bool allow_tls12 = false;          // Default: strict TLS 1.3 only
};

#ifdef OXNB_ENABLE_TLS

inline std::string openssl_last_error() {
    unsigned long e = ERR_get_error();
    if (e == 0) return "unknown OpenSSL error";
    char buf[256];
    ERR_error_string_n(e, buf, sizeof(buf));
    return std::string(buf);
}

class TlsServerContext {
public:
    TlsServerContext() = default;
    ~TlsServerContext() { reset(); }

    TlsServerContext(const TlsServerContext&) = delete;
    TlsServerContext& operator=(const TlsServerContext&) = delete;

    void reset() {
        if (ctx_) {
            SSL_CTX_free(ctx_);
            ctx_ = nullptr;
        }
        pq_hybrid_ = false;
    }

    bool init(const TlsConfig& cfg, std::string& err) {
        reset();
        if (cfg.cert_file.empty() || cfg.key_file.empty()) {
            err = "TLS requires both --tls-cert and --tls-key";
            return false;
        }

        ctx_ = SSL_CTX_new(TLS_server_method());
        if (!ctx_) {
            err = "SSL_CTX_new failed: " + openssl_last_error();
            return false;
        }

        // Strict TLS 1.3 default; optional TLS 1.2 opt-in
        int min_ver = cfg.allow_tls12 ? TLS1_2_VERSION : TLS1_3_VERSION;
        if (SSL_CTX_set_min_proto_version(ctx_, min_ver) != 1) {
            err = "SSL_CTX_set_min_proto_version failed: " + openssl_last_error();
            reset();
            return false;
        }

        // Disable compression (CRIME) and client-initiated renegotiation (DoS)
        SSL_CTX_set_options(ctx_, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_SINGLE_DH_USE);

        // RFC 10024 Post-Quantum Hybrid Key Exchange (X25519MLKEM768) on OpenSSL 3.5+,
        // with automatic graceful fallback to X25519:P-256 on OpenSSL 3.0-3.4.
        if (SSL_CTX_set1_groups_list(ctx_, "X25519MLKEM768:X25519:P-256") == 1) {
            pq_hybrid_ = true;
        } else {
            ERR_clear_error();
            SSL_CTX_set1_groups_list(ctx_, "X25519:P-256");
            pq_hybrid_ = false;
        }

        if (SSL_CTX_use_certificate_chain_file(ctx_, cfg.cert_file.c_str()) != 1) {
            err = "Failed to load TLS certificate chain: " + openssl_last_error();
            reset();
            return false;
        }
        if (SSL_CTX_use_PrivateKey_file(ctx_, cfg.key_file.c_str(), SSL_FILETYPE_PEM) != 1) {
            err = "Failed to load TLS private key: " + openssl_last_error();
            reset();
            return false;
        }
        if (SSL_CTX_check_private_key(ctx_) != 1) {
            err = "TLS certificate and private key do not match: " + openssl_last_error();
            reset();
            return false;
        }

        if (cfg.require_client_cert) {
            if (cfg.ca_file.empty()) {
                err = "mTLS (--tls-auth-clients yes) requires --tls-ca";
                reset();
                return false;
            }
            if (SSL_CTX_load_verify_locations(ctx_, cfg.ca_file.c_str(), nullptr) != 1) {
                err = "Failed to load CA bundle: " + openssl_last_error();
                reset();
                return false;
            }
            SSL_CTX_set_verify(ctx_, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
            SSL_CTX_set_verify_depth(ctx_, 4);
        } else if (!cfg.ca_file.empty()) {
            if (SSL_CTX_load_verify_locations(ctx_, cfg.ca_file.c_str(), nullptr) != 1) {
                err = "Failed to load CA bundle: " + openssl_last_error();
                reset();
                return false;
            }
            SSL_CTX_set_verify(ctx_, SSL_VERIFY_NONE, nullptr);
        } else {
            SSL_CTX_set_verify(ctx_, SSL_VERIFY_NONE, nullptr);
        }

        return true;
    }

    SSL_CTX* raw() const noexcept { return ctx_; }
    bool valid() const noexcept { return ctx_ != nullptr; }
    bool pq_hybrid_active() const noexcept { return pq_hybrid_; }

private:
    SSL_CTX* ctx_ = nullptr;
    bool pq_hybrid_ = false;
};

#else

class TlsServerContext {
public:
    bool init(const TlsConfig&, std::string& err) {
        err = "TLS support not compiled in. Rebuild with: make TLS=1";
        return false;
    }
    bool valid() const noexcept { return false; }
    bool pq_hybrid_active() const noexcept { return false; }
};

#endif

}  // namespace oxnb::search
