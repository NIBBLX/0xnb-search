#pragma once
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace oxnb::search {

struct JsonValue {
    using Array = std::vector<JsonValue>;
    using Object = std::map<std::string, JsonValue, std::less<>>;
    using Storage = std::variant<std::nullptr_t, bool, double, std::string, Array, Object>;

    Storage data{nullptr};

    JsonValue() = default;
    JsonValue(std::nullptr_t) : data(nullptr) {}
    JsonValue(bool b) : data(b) {}
    JsonValue(int v) : data(static_cast<double>(v)) {}
    JsonValue(int64_t v) : data(static_cast<double>(v)) {}
    JsonValue(uint64_t v) : data(static_cast<double>(v)) {}
    JsonValue(double d) : data(d) {}
    JsonValue(const char* s) : data(std::string(s)) {}
    JsonValue(std::string s) : data(std::move(s)) {}
    JsonValue(Array a) : data(std::move(a)) {}
    JsonValue(Object o) : data(std::move(o)) {}

    bool is_null() const { return std::holds_alternative<std::nullptr_t>(data); }
    bool is_bool() const { return std::holds_alternative<bool>(data); }
    bool is_number() const { return std::holds_alternative<double>(data); }
    bool is_string() const { return std::holds_alternative<std::string>(data); }
    bool is_array() const { return std::holds_alternative<Array>(data); }
    bool is_object() const { return std::holds_alternative<Object>(data); }

    bool as_bool(bool def = false) const { return is_bool() ? std::get<bool>(data) : def; }
    double as_number(double def = 0.0) const { return is_number() ? std::get<double>(data) : def; }
    int64_t as_int(int64_t def = 0) const { return is_number() ? static_cast<int64_t>(std::get<double>(data)) : def; }
    const std::string& as_string() const { return std::get<std::string>(data); }
    const Array& as_array() const { return std::get<Array>(data); }
    const Object& as_object() const { return std::get<Object>(data); }
    Object& as_object() { return std::get<Object>(data); }
    Object& as_object_mut() { return std::get<Object>(data); }
    Array& as_array_mut() { return std::get<Array>(data); }

    const JsonValue* get(std::string_view key) const {
        if (!is_object()) return nullptr;
        const auto& obj = std::get<Object>(data);
        auto it = obj.find(key);
        return it == obj.end() ? nullptr : &it->second;
    }
};

class JsonParser {
public:
    static constexpr int MAX_DEPTH = 32;
    static constexpr size_t MAX_INPUT_BYTES = 4 * 1024 * 1024;

    static bool parse(std::string_view input, JsonValue& out, std::string& err) {
        if (input.size() > MAX_INPUT_BYTES) {
            err = "JSON exceeds 4 MiB safety limit";
            return false;
        }
        JsonParser p(input);
        p.skip_ws();
        if (!p.parse_value(out, 0)) {
            err = p.err_.empty() ? "Invalid JSON" : p.err_;
            return false;
        }
        p.skip_ws();
        if (p.pos_ != p.src_.size()) {
            err = "Trailing characters after JSON value";
            return false;
        }
        return true;
    }

private:
    std::string_view src_;
    size_t pos_ = 0;
    std::string err_;

    explicit JsonParser(std::string_view s) : src_(s) {}

    void skip_ws() {
        while (pos_ < src_.size() &&
               (src_[pos_] == ' ' || src_[pos_] == '\t' || src_[pos_] == '\n' || src_[pos_] == '\r')) {
            ++pos_;
        }
    }

    bool parse_value(JsonValue& out, int depth) {
        if (depth > MAX_DEPTH) {
            err_ = "JSON max nesting depth (32) exceeded";
            return false;
        }
        skip_ws();
        if (pos_ >= src_.size()) {
            err_ = "Unexpected end of JSON";
            return false;
        }
        char c = src_[pos_];
        if (c == '{') return parse_object(out, depth);
        if (c == '[') return parse_array(out, depth);
        if (c == '"') {
            std::string s;
            if (!parse_string(s)) return false;
            out = JsonValue(std::move(s));
            return true;
        }
        if (c == 't' && src_.substr(pos_, 4) == "true") {
            pos_ += 4;
            out = JsonValue(true);
            return true;
        }
        if (c == 'f' && src_.substr(pos_, 5) == "false") {
            pos_ += 5;
            out = JsonValue(false);
            return true;
        }
        if (c == 'n' && src_.substr(pos_, 4) == "null") {
            pos_ += 4;
            out = JsonValue(nullptr);
            return true;
        }
        if (c == '-' || (c >= '0' && c <= '9')) return parse_number(out);
        err_ = "Unexpected character in JSON";
        return false;
    }

    bool parse_string(std::string& out) {
        if (pos_ >= src_.size() || src_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < src_.size()) {
            char c = src_[pos_++];
            if (c == '"') return true;
            if (static_cast<unsigned char>(c) < 0x20) {
                err_ = "Unescaped control char in JSON string";
                return false;
            }
            if (c == '\\') {
                if (pos_ >= src_.size()) {
                    err_ = "Unterminated escape";
                    return false;
                }
                char e = src_[pos_++];
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        if (pos_ + 4 > src_.size()) {
                            err_ = "Invalid unicode escape";
                            return false;
                        }
                        uint32_t cp = 0;
                        for (int i = 0; i < 4; ++i) {
                            char h = src_[pos_++];
                            cp <<= 4;
                            if (h >= '0' && h <= '9') cp |= static_cast<uint32_t>(h - '0');
                            else if (h >= 'a' && h <= 'f') cp |= static_cast<uint32_t>(10 + h - 'a');
                            else if (h >= 'A' && h <= 'F') cp |= static_cast<uint32_t>(10 + h - 'A');
                            else {
                                err_ = "Invalid hex in unicode escape";
                                return false;
                            }
                        }
                        if (cp < 0x80) {
                            out.push_back(static_cast<char>(cp));
                        } else if (cp < 0x800) {
                            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                        } else {
                            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                        }
                        break;
                    }
                    default:
                        err_ = "Invalid escape sequence";
                        return false;
                }
            } else {
                out.push_back(c);
            }
        }
        err_ = "Unterminated JSON string";
        return false;
    }

    bool parse_number(JsonValue& out) {
        size_t start = pos_;
        if (src_[pos_] == '-') ++pos_;
        if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
            err_ = "Invalid number";
            return false;
        }
        while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
        if (pos_ < src_.size() && src_[pos_] == '.') {
            ++pos_;
            if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
                err_ = "Invalid decimal";
                return false;
            }
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
        }
        if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-')) ++pos_;
            if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
                err_ = "Invalid exponent";
                return false;
            }
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
        }
        std::string tmp(src_.substr(start, pos_ - start));
        char* endp = nullptr;
        double val = std::strtod(tmp.c_str(), &endp);
        if (!std::isfinite(val) || endp != tmp.c_str() + tmp.size()) {
            err_ = "Non-finite or invalid number";
            return false;
        }
        out = JsonValue(val);
        return true;
    }

    bool parse_array(JsonValue& out, int depth) {
        ++pos_;
        JsonValue::Array arr;
        skip_ws();
        if (pos_ < src_.size() && src_[pos_] == ']') {
            ++pos_;
            out = JsonValue(std::move(arr));
            return true;
        }
        while (pos_ < src_.size()) {
            JsonValue elem;
            if (!parse_value(elem, depth + 1)) return false;
            arr.push_back(std::move(elem));
            skip_ws();
            if (pos_ >= src_.size()) break;
            if (src_[pos_] == ']') {
                ++pos_;
                out = JsonValue(std::move(arr));
                return true;
            }
            if (src_[pos_] != ',') {
                err_ = "Expected ',' or ']' in array";
                return false;
            }
            ++pos_;
        }
        err_ = "Unterminated JSON array";
        return false;
    }

    bool parse_object(JsonValue& out, int depth) {
        ++pos_;
        JsonValue::Object obj;
        skip_ws();
        if (pos_ < src_.size() && src_[pos_] == '}') {
            ++pos_;
            out = JsonValue(std::move(obj));
            return true;
        }
        while (pos_ < src_.size()) {
            skip_ws();
            std::string key;
            if (!parse_string(key)) return false;
            skip_ws();
            if (pos_ >= src_.size() || src_[pos_] != ':') {
                err_ = "Expected ':' in object";
                return false;
            }
            ++pos_;
            JsonValue val;
            if (!parse_value(val, depth + 1)) return false;
            obj.insert_or_assign(std::move(key), std::move(val));
            skip_ws();
            if (pos_ >= src_.size()) break;
            if (src_[pos_] == '}') {
                ++pos_;
                out = JsonValue(std::move(obj));
                return true;
            }
            if (src_[pos_] != ',') {
                err_ = "Expected ',' or '}' in object";
                return false;
            }
            ++pos_;
        }
        err_ = "Unterminated JSON object";
        return false;
    }
};

inline void json_escape_append(std::string& out, std::string_view s) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
}

inline void json_serialize_into(const JsonValue& v, std::string& out) {
    if (v.is_null()) {
        out += "null";
    } else if (v.is_bool()) {
        out += v.as_bool() ? "true" : "false";
    } else if (v.is_number()) {
        double d = v.as_number();
        if (!std::isfinite(d)) {
            out += "0";
        } else if (d == std::floor(d) && std::fabs(d) < 9007199254740992.0) {
            out += std::to_string(static_cast<int64_t>(d));
        } else {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "%.6g", d);
            out += buf;
        }
    } else if (v.is_string()) {
        json_escape_append(out, v.as_string());
    } else if (v.is_array()) {
        out.push_back('[');
        const auto& a = v.as_array();
        for (size_t i = 0; i < a.size(); ++i) {
            if (i > 0) out.push_back(',');
            json_serialize_into(a[i], out);
        }
        out.push_back(']');
    } else if (v.is_object()) {
        out.push_back('{');
        const auto& o = v.as_object();
        bool first = true;
        for (const auto& [k, val] : o) {
            if (!first) out.push_back(',');
            first = false;
            json_escape_append(out, k);
            out.push_back(':');
            json_serialize_into(val, out);
        }
        out.push_back('}');
    }
}

inline std::string json_serialize(const JsonValue& v) {
    std::string out;
    out.reserve(256);
    json_serialize_into(v, out);
    return out;
}

}  // namespace oxnb::search
