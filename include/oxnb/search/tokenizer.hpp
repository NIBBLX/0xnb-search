#pragma once
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace oxnb::search {

enum class AnalyzerMode : uint8_t {
    Standard = 0,
    IndianAddress = 1
};

inline std::string normalize_indian_token(std::string_view tok) {
    static const std::unordered_map<std::string_view, std::string_view> kAbbrev = {
        {"rd", "road"}, {"st", "street"}, {"nr", "near"}, {"opp", "opposite"},
        {"chwk", "chowk"}, {"chk", "chowk"}, {"twr", "tower"}, {"bldg", "building"},
        {"blk", "block"}, {"sec", "sector"}, {"apt", "apartment"}, {"flr", "floor"},
        {"mkt", "market"}, {"stn", "station"}, {"hosp", "hospital"}, {"schl", "school"},
        {"clny", "colony"}, {"ngr", "nagar"}, {"vhr", "vihar"}, {"marg", "road"},
        {"gali", "lane"}, {"ln", "lane"}, {"dist", "district"}, {"po", "postoffice"},
        {"ps", "policestation"}, {"jn", "junction"}, {"bazar", "bazaar"}, {"bzr", "bazaar"}
    };
    auto it = kAbbrev.find(tok);
    if (it != kAbbrev.end()) return std::string(it->second);

    // Lightweight phonetic folding for Indian Hinglish spelling variance (preserving numbers)
    bool all_digits = !tok.empty();
    for (char c : tok) {
        if (!std::isdigit(static_cast<unsigned char>(c))) {
            all_digits = false;
            break;
        }
    }
    if (all_digits || tok.size() <= 2) return std::string(tok);

    std::string s;
    s.reserve(tok.size());
    for (size_t i = 0; i < tok.size(); ++i) {
        char c = tok[i];
        char nxt = (i + 1 < tok.size()) ? tok[i + 1] : '\0';
        if (c == 'p' && nxt == 'h') { s.push_back('f'); ++i; continue; }
        if (c == 'w') { s.push_back('v'); continue; }
        if (c == 'e' && nxt == 'e') { s.push_back('i'); ++i; continue; }
        if (c == 'o' && nxt == 'o') { s.push_back('u'); ++i; continue; }
        if (c == 'k' && nxt == 'h') { s.push_back('k'); ++i; continue; }
        if (c == 'g' && nxt == 'h') { s.push_back('g'); ++i; continue; }
        if (c == 'b' && nxt == 'h') { s.push_back('b'); ++i; continue; }
        if (c == 'd' && nxt == 'h') { s.push_back('d'); ++i; continue; }
        if (c == 't' && nxt == 'h') { s.push_back('t'); ++i; continue; }
        if (c == 's' && nxt == 'h') { s.push_back('s'); ++i; continue; }
        if (c == 'z') { s.push_back('j'); continue; }
        // Collapse consecutive duplicate letters (e.g. "lallpur" -> "lalpur")
        if (!s.empty() && s.back() == c) continue;
        s.push_back(c);
    }
    return s;
}

inline std::vector<std::string> tokenize_text(std::string_view text, AnalyzerMode mode) {
    std::vector<std::string> tokens;
    std::string cur;
    cur.reserve(32);

    auto flush = [&]() {
        if (cur.empty()) return;
        if (mode == AnalyzerMode::IndianAddress) {
            std::string norm = normalize_indian_token(cur);
            if (!norm.empty()) tokens.push_back(std::move(norm));
        } else {
            tokens.push_back(cur);
        }
        cur.clear();
    };

    for (unsigned char ch : text) {
        if (std::isalnum(ch)) {
            cur.push_back(static_cast<char>(std::tolower(ch)));
        } else {
            flush();
        }
    }
    flush();
    return tokens;
}

// Fast bounded Damerau-Levenshtein distance (returns > max_dist immediately if exceeded)
inline int damerau_levenshtein_bounded(std::string_view a, std::string_view b, int max_dist) {
    const int n = static_cast<int>(a.size());
    const int m = static_cast<int>(b.size());
    if (std::abs(n - m) > max_dist) return max_dist + 1;
    if (n == 0) return m;
    if (m == 0) return n;
    if (n > 64 || m > 64) return max_dist + 1;

    int d[66][66];
    for (int i = 0; i <= n; ++i) d[i][0] = i;
    for (int j = 0; j <= m; ++j) d[0][j] = j;

    for (int i = 1; i <= n; ++i) {
        int row_min = max_dist + 1;
        for (int j = 1; j <= m; ++j) {
            int cost = (a[static_cast<size_t>(i - 1)] == b[static_cast<size_t>(j - 1)]) ? 0 : 1;
            int v = std::min({d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost});
            if (i > 1 && j > 1 &&
                a[static_cast<size_t>(i - 1)] == b[static_cast<size_t>(j - 2)] &&
                a[static_cast<size_t>(i - 2)] == b[static_cast<size_t>(j - 1)]) {
                v = std::min(v, d[i - 2][j - 2] + 1);
            }
            d[i][j] = v;
            if (v < row_min) row_min = v;
        }
        if (row_min > max_dist) return max_dist + 1;
    }
    return d[n][m];
}

// Extract character 3-grams for fast fuzzy candidate retrieval
inline std::vector<std::string> extract_trigrams(std::string_view tok) {
    std::vector<std::string> grams;
    if (tok.size() < 3) {
        if (!tok.empty()) grams.emplace_back(tok);
        return grams;
    }
    grams.reserve(tok.size() - 2);
    for (size_t i = 0; i + 3 <= tok.size(); ++i) {
        grams.emplace_back(tok.substr(i, 3));
    }
    return grams;
}

}  // namespace oxnb::search
