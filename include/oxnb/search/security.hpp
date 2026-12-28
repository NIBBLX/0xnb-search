#pragma once
#include <cstdint>
#include <fstream>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "json.hpp"

namespace oxnb::search {

enum class AuthRole : uint8_t {
    Read = 1,
    Write = 2,
    Admin = 3
};

// Domain-agnostic, schema-driven RBAC + ILS + DLS + FLS rule.
// Never hardcodes any domain field name; users can bind DLS/FLS to any field
// (e.g. tenant_id, org_id, workspace_id, region, user_id, etc.).
struct ApiKeyRule {
    std::string key;
    AuthRole role = AuthRole::Read;
    std::unordered_set<std::string> allowed_indexes;        // ILS: empty = all indexes
    std::unordered_map<std::string, std::string> dls_eq;    // DLS: forced tag eq filters
    std::unordered_set<std::string> fls_exclude;            // FLS: payload fields stripped from hits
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
