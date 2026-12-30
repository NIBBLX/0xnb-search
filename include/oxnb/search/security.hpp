#pragma once
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifdef __linux__
#include <sys/prctl.h>
#endif

#include "crypto_aead.hpp"
#include "json.hpp"

namespace oxnb::search {

enum class AuthRole : uint8_t {
    Read = 1,
    Write = 2,
    Admin = 3
};

// Domain-agnostic, schema-driven RBAC + ILS + DLS + FLS + Anti-Oracle rule.
struct ApiKeyRule {
    std::string key;
    AuthRole role = AuthRole::Read;
    std::unordered_set<std::string> allowed_indexes;        // ILS: empty = all indexes
    std::unordered_map<std::string, std::string> dls_eq;    // DLS: forced tag eq filters
    std::unordered_set<std::string> fls_exclude;            // FLS: payload fields stripped from hits
    bool hide_scores = false;                               // OWASP LLM09:2026 anti-membership-inference
};

inline bool ct_equals(std::string_view a, std::string_view b) noexcept {
    volatile uint8_t diff = static_cast<uint8_t>(a.size() ^ b.size());
    size_t max_len = a.size() > b.size() ? a.size() : b.size();
    for (size_t i = 0; i < max_len; ++i) {
        uint8_t ca = (i < a.size()) ? static_cast<uint8_t>(a[i]) : 0;
        uint8_t cb = (i < b.size()) ? static_cast<uint8_t>(b[i]) : 0;
        diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(ca ^ cb));
    }
    return diff == 0 && a.size() == b.size();
}

// Per-Key / Per-IP Token-Bucket Rate Limiter (defends against Score-Oracle & DoS)
class RateLimiter {
public:
    void configure(double rps, double burst) {
        std::lock_guard<std::mutex> lk(mtx_);
        rps_ = rps;
        burst_ = (burst > 0.0) ? burst : rps;
        enabled_ = (rps_ > 0.0);
        buckets_.clear();
    }

    bool enabled() const noexcept { return enabled_; }

    bool allow(const std::string& subject) {
        if (!enabled_) return true;
        std::lock_guard<std::mutex> lk(mtx_);
        auto now = std::chrono::steady_clock::now();
        // Prevent unbounded bucket map growth under IP spoofing
        if (buckets_.size() > 65536) buckets_.clear();
        auto& b = buckets_[subject];
        if (!b.init) {
            b.init = true;
            b.tokens = burst_;
            b.last = now;
        } else {
            double dt = std::chrono::duration<double>(now - b.last).count();
            b.last = now;
            b.tokens = std::min(burst_, b.tokens + dt * rps_);
        }
        if (b.tokens >= 1.0) {
            b.tokens -= 1.0;
            return true;
        }
        return false;
    }

private:
    struct Bucket {
        bool init = false;
        double tokens = 0.0;
        std::chrono::steady_clock::time_point last{};
    };
    mutable std::mutex mtx_;
    bool enabled_ = false;
    double rps_ = 0.0;
    double burst_ = 0.0;
    std::unordered_map<std::string, Bucket> buckets_;
};

// Tamper-Evident SHA-256 Hash-Chained Audit Log (SOC2 / OWASP LLM09:2026)
class AuditLogger {
public:
    static constexpr const char* GENESIS_HASH =
        "0000000000000000000000000000000000000000000000000000000000000000";

    void enable(const std::string& path = "") {
        std::lock_guard<std::mutex> lk(mtx_);
        enabled_ = true;
        file_path_ = path;
        if (!file_path_.empty()) {
            std::ofstream f(file_path_, std::ios::app);
            (void)f;
        }
    }

    bool enabled() const noexcept { return enabled_; }

    void record(const std::string& action, const std::string& actor,
                const std::string& target, const std::string& outcome) {
        if (!enabled_) return;
        std::lock_guard<std::mutex> lk(mtx_);
        uint64_t ts = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
        uint64_t seq = entries_.size() + 1;
        std::string prev = entries_.empty() ? std::string(GENESIS_HASH) : entries_.back().hash;
        std::string preimage = prev + "|" + std::to_string(seq) + "|" + std::to_string(ts) +
                               "|" + action + "|" + actor + "|" + target + "|" + outcome;
        std::string h = Sha256::hex(preimage);
        Entry e{seq, ts, action, actor, target, outcome, prev, h};
        if (!file_path_.empty()) {
            std::ofstream out(file_path_, std::ios::app);
            if (out.is_open()) {
                JsonValue::Object o;
                o["seq"] = static_cast<int64_t>(e.seq);
                o["ts_ms"] = static_cast<int64_t>(e.ts_ms);
                o["action"] = e.action;
                o["actor"] = e.actor;
                o["target"] = e.target;
                o["outcome"] = e.outcome;
                o["prev_hash"] = e.prev_hash;
                o["hash"] = e.hash;
                out << json_serialize(JsonValue(std::move(o))) << "\n";
            }
        }
        entries_.push_back(std::move(e));
    }

    bool verify_chain(size_t& out_count, std::string& out_head_hash) const {
        std::lock_guard<std::mutex> lk(mtx_);
        out_count = entries_.size();
        std::string expected_prev = GENESIS_HASH;
        for (const auto& e : entries_) {
            if (e.prev_hash != expected_prev) return false;
            std::string preimage = e.prev_hash + "|" + std::to_string(e.seq) + "|" +
                                   std::to_string(e.ts_ms) + "|" + e.action + "|" +
                                   e.actor + "|" + e.target + "|" + e.outcome;
            if (Sha256::hex(preimage) != e.hash) return false;
            expected_prev = e.hash;
        }
        out_head_hash = expected_prev;
        return true;
    }

private:
    struct Entry {
        uint64_t seq = 0;
        uint64_t ts_ms = 0;
        std::string action;
        std::string actor;
        std::string target;
        std::string outcome;
        std::string prev_hash;
        std::string hash;
    };
    mutable std::mutex mtx_;
    bool enabled_ = false;
    std::string file_path_;
    std::vector<Entry> entries_;
};

// OS-level Process Hardening (PR_SET_NO_NEW_PRIVS + disable ptrace/core-dump leaks)
inline bool enable_process_sandbox() noexcept {
#ifdef __linux__
    bool ok1 = (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    bool ok2 = (::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0);
    return ok1 && ok2;
#else
    return false;
#endif
}

class SecurityManager {
public:
    bool enabled() const {
        std::shared_lock<std::shared_mutex> lk(mtx_);
        return !rules_.empty();
    }

    void add_rule(ApiKeyRule rule) {
        if (rule.key.empty()) return;
        std::unique_lock<std::shared_mutex> lk(mtx_);
        for (auto& existing : rules_) {
            if (ct_equals(existing.key, rule.key)) {
                existing = std::move(rule);
                return;
            }
        }
        rules_.push_back(std::move(rule));
    }

    bool add_rule_from_json(const JsonValue& j, std::string& err) {
        if (!j.is_object()) {
            err = "Key rule must be a JSON object";
            return false;
        }
        const auto* kv = j.get("key");
        if (!kv || !kv->is_string() || kv->as_string().size() < 8) {
            err = "API key must be a string of at least 8 characters";
            return false;
        }
        ApiKeyRule r;
        r.key = kv->as_string();

        if (const auto* rv = j.get("role"); rv && rv->is_string()) {
            const auto& rs = rv->as_string();
            if (rs == "admin") r.role = AuthRole::Admin;
            else if (rs == "write") r.role = AuthRole::Write;
            else if (rs == "read") r.role = AuthRole::Read;
            else {
                err = "Invalid role (expected 'read', 'write', or 'admin')";
                return false;
            }
        }
        if (const auto* iv = j.get("allowed_indexes"); iv && iv->is_array()) {
            for (const auto& e : iv->as_array()) {
                if (e.is_string() && !e.as_string().empty()) {
                    r.allowed_indexes.insert(e.as_string());
                }
            }
        }
        if (const auto* dv = j.get("dls"); dv && dv->is_object()) {
            for (const auto& [k, v] : dv->as_object()) {
                if (v.is_string()) r.dls_eq[k] = v.as_string();
            }
        }
        if (const auto* fv = j.get("fls_exclude"); fv && fv->is_array()) {
            for (const auto& e : fv->as_array()) {
                if (e.is_string() && !e.as_string().empty()) {
                    r.fls_exclude.insert(e.as_string());
                }
            }
        }
        if (const auto* hs = j.get("hide_scores"); hs && hs->is_bool()) {
            r.hide_scores = hs->as_bool();
        }
        add_rule(std::move(r));
        return true;
    }

    bool load_keys_file(const std::string& path, std::string& err) {
        std::ifstream in(path);
        if (!in.is_open()) {
            err = "Failed to open keys file: " + path;
            return false;
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        JsonValue j;
        if (!JsonParser::parse(ss.str(), j, err)) return false;
        if (j.is_array()) {
            for (const auto& item : j.as_array()) {
                if (!add_rule_from_json(item, err)) return false;
            }
            return true;
        }
        if (j.is_object()) {
            const auto* keys = j.get("keys");
            if (!keys || !keys->is_array()) {
                err = "Keys file JSON object must contain 'keys' array";
                return false;
            }
            for (const auto& item : keys->as_array()) {
                if (!add_rule_from_json(item, err)) return false;
            }
            return true;
        }
        err = "Keys file must be a JSON array or object with 'keys'";
        return false;
    }

    // Constant-time lookup across all rules (avoids timing oracle on key table)
    bool authenticate(std::string_view token, ApiKeyRule& out_rule) const {
        std::shared_lock<std::shared_mutex> lk(mtx_);
        if (rules_.empty()) return true;  // Auth disabled (zero-overhead opt-in)
        bool found = false;
        size_t match_idx = 0;
        for (size_t i = 0; i < rules_.size(); ++i) {
            if (ct_equals(token, rules_[i].key)) {
                found = true;
                match_idx = i;
            }
        }
        if (found) out_rule = rules_[match_idx];
        return found;
    }

    static bool authorize_role(const ApiKeyRule& rule, AuthRole required) noexcept {
        return static_cast<uint8_t>(rule.role) >= static_cast<uint8_t>(required);
    }

    static bool authorize_index(const ApiKeyRule& rule, const std::string& index_name) {
        if (rule.allowed_indexes.empty()) return true;
        return rule.allowed_indexes.find(index_name) != rule.allowed_indexes.end();
    }

    // Apply Field-Level Security (FLS) to a hit payload object
    static void apply_fls(JsonValue& payload, const std::unordered_set<std::string>& fls_exclude) {
        if (fls_exclude.empty() || !payload.is_object()) return;
        auto& obj = payload.as_object();
        for (const auto& field : fls_exclude) {
            obj.erase(field);
        }
    }

private:
    mutable std::shared_mutex mtx_;
    std::vector<ApiKeyRule> rules_;
};

}  // namespace oxnb::search
