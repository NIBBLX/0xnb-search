#pragma once
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <queue>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "roaring_bitset.hpp"
#include "tokenizer.hpp"

namespace oxnb::search {

struct ScoredDoc {
    uint32_t doc_id = 0;
    float score = 0.0f;
};

// Block-Max WAND (128-doc blocks) BM25 Inverted Index with opt-in Fuzzy (3-gram + Damerau-Levenshtein).
// Search path is 100% immutable (zero const_cast, zero lazy writes) for lock-free concurrent readers.
class Bm25BmwIndex {
public:
    static constexpr uint32_t BLOCK_SIZE = 128;
    static constexpr float K1 = 1.2f;
    static constexpr float B = 0.75f;

    struct Posting {
        uint32_t doc_id = 0;
        uint32_t tf = 0;
    };

    struct BlockMeta {
        uint32_t max_doc_id = 0;
        uint32_t max_tf = 0;
        uint32_t min_dl = UINT32_MAX;
    };

    struct PostingList {
        std::vector<Posting> postings;
        std::vector<BlockMeta> blocks;
    };

    void set_analyzer(AnalyzerMode m) { analyzer_ = m; }
    AnalyzerMode analyzer() const { return analyzer_; }

    void add_document(uint32_t doc_id, std::string_view text) {
        if (doc_id >= doc_len_.size()) {
            doc_len_.resize(static_cast<size_t>(doc_id) + 1, 0);
            alive_.resize(static_cast<size_t>(doc_id) + 1, 0);
        }
        if (alive_[doc_id]) {
            remove_document(doc_id);
        }

        auto toks = tokenize_text(text, analyzer_);
        uint32_t dl = static_cast<uint32_t>(toks.size());
        doc_len_[doc_id] = dl;
        alive_[doc_id] = 1;
        total_docs_++;
        total_tokens_ += dl;

        std::unordered_map<std::string, uint32_t> tf_map;
        tf_map.reserve(toks.size());
        for (auto& t : toks) {
            tf_map[t]++;
        }

        for (const auto& [term, tf] : tf_map) {
            auto& pl = index_[term];
            if (pl.postings.empty()) {
                for (const auto& g : extract_trigrams(term)) {
                    trigram_terms_[g].push_back(term);
                }
            }
            if (pl.postings.empty() || pl.postings.back().doc_id < doc_id) {
                size_t pos = pl.postings.size();
                pl.postings.push_back({doc_id, tf});
                size_t bidx = pos / BLOCK_SIZE;
                if (bidx >= pl.blocks.size()) {
                    pl.blocks.push_back({doc_id, tf, std::max<uint32_t>(1, dl)});
                } else {
                    auto& bm = pl.blocks[bidx];
                    if (doc_id > bm.max_doc_id) bm.max_doc_id = doc_id;
                    if (tf > bm.max_tf) bm.max_tf = tf;
                    uint32_t safe_dl = std::max<uint32_t>(1, dl);
                    if (safe_dl < bm.min_dl) bm.min_dl = safe_dl;
                }
            } else {
                auto it = std::lower_bound(pl.postings.begin(), pl.postings.end(), doc_id,
                    [](const Posting& p, uint32_t id) { return p.doc_id < id; });
                if (it != pl.postings.end() && it->doc_id == doc_id) {
                    it->tf = tf;
                } else {
                    pl.postings.insert(it, {doc_id, tf});
                }
                rebuild_blocks_mut(pl);
            }
        }
    }

    void remove_document(uint32_t doc_id) {
        if (doc_id >= alive_.size() || !alive_[doc_id]) return;
        alive_[doc_id] = 0;
        if (total_docs_ > 0) --total_docs_;
        if (total_tokens_ >= doc_len_[doc_id]) total_tokens_ -= doc_len_[doc_id];
        doc_len_[doc_id] = 0;
    }

    size_t live_docs() const { return total_docs_; }

    // 100% const, thread-safe under shared_lock: Block-Max WAND + optional filter bitset + fuzzy + prefix
    std::vector<ScoredDoc> search(std::string_view query,
                                  size_t top_k,
                                  const CompactBitset* allowed_bitset = nullptr,
                                  int max_typos = 0,
                                  bool prefix_last = false) const {
        if (top_k == 0 || total_docs_ == 0 || query.empty()) return {};
        max_typos = std::clamp(max_typos, 0, 2);

        auto qtoks = tokenize_text(query, analyzer_);
        if (qtoks.empty()) return {};

        const float avgdl = std::max(1.0f, static_cast<float>(total_tokens_) / static_cast<float>(total_docs_));
        const float N = static_cast<float>(total_docs_);

        struct TermCursor {
            const PostingList* pl = nullptr;
            float idf = 0.0f;
            float weight = 1.0f;
            size_t pos = 0;
            uint32_t cur_doc() const {
                return pos < pl->postings.size() ? pl->postings[pos].doc_id : UINT32_MAX;
            }
            float block_upper(float avgdl_val) const {
                if (pos >= pl->postings.size()) return 0.0f;
                size_t bidx = pos / BLOCK_SIZE;
                if (bidx < pl->blocks.size()) {
                    const auto& bm = pl->blocks[bidx];
                    float tf = static_cast<float>(bm.max_tf);
                    float dl = static_cast<float>(bm.min_dl == UINT32_MAX ? 1u : bm.min_dl);
                    float norm = K1 * (1.0f - B + B * (dl / avgdl_val));
                    return weight * idf * ((tf * (K1 + 1.0f)) / (tf + norm) + 1e-4f);
                }
                return weight * idf * (K1 + 1.0f);
            }
            void advance_to(uint32_t target_doc) {
                const auto& posts = pl->postings;
                if (pos >= posts.size() || posts[pos].doc_id >= target_doc) return;
                size_t bidx = pos / BLOCK_SIZE;
                while (bidx < pl->blocks.size() && pl->blocks[bidx].max_doc_id < target_doc) {
                    ++bidx;
                }
                size_t start = std::max(pos, bidx * BLOCK_SIZE);
                if (start >= posts.size()) {
                    pos = posts.size();
                    return;
                }
                size_t end = std::min(posts.size(), (bidx + 1) * BLOCK_SIZE);
                auto it = std::lower_bound(posts.begin() + static_cast<ptrdiff_t>(start),
                                           posts.begin() + static_cast<ptrdiff_t>(end),
                                           target_doc,
                                           [](const Posting& p, uint32_t id) { return p.doc_id < id; });
                pos = static_cast<size_t>(it - posts.begin());
            }
        };

        std::vector<TermCursor> cursors;
        std::unordered_set<std::string> seen_terms;

        auto add_term_cursor = [&](const std::string& term, float weight) {
            if (!seen_terms.insert(term).second) return;
            auto it = index_.find(term);
            if (it == index_.end() || it->second.postings.empty()) return;
            const auto& pl = it->second;
            float df = static_cast<float>(pl.postings.size());
            float idf = std::log(1.0f + (N - df + 0.5f) / (df + 0.5f));
            if (idf < 0.01f) idf = 0.01f;
            cursors.push_back({&pl, idf, weight, 0});
        };

        for (size_t qi = 0; qi < qtoks.size(); ++qi) {
            const auto& qt = qtoks[qi];
            bool is_last = (qi + 1 == qtoks.size());
            if (index_.find(qt) != index_.end()) {
                add_term_cursor(qt, 1.0f);
            }
            if (prefix_last && is_last && qt.size() >= 2) {
                size_t added = 0;
                for (const auto& [term, pl] : index_) {
                    if (term.size() > qt.size() && term.compare(0, qt.size(), qt) == 0) {
                        add_term_cursor(term, 0.85f);
                        if (++added >= 16) break;
                    }
                }
            }
            if (max_typos > 0 && qt.size() >= 3) {
                int allowed_d = (qt.size() < 5) ? 1 : max_typos;
                std::unordered_set<std::string_view> cand_terms;
                for (const auto& g : extract_trigrams(qt)) {
                    auto tit = trigram_terms_.find(g);
                    if (tit == trigram_terms_.end()) continue;
                    for (const auto& cand : tit->second) {
                        cand_terms.insert(cand);
                    }
                }
                size_t fuzzy_added = 0;
                for (std::string_view cand : cand_terms) {
                    if (cand == qt) continue;
                    int dist = damerau_levenshtein_bounded(qt, cand, allowed_d);
                    if (dist <= allowed_d) {
                        float w = (dist == 1) ? 0.72f : 0.48f;
                        add_term_cursor(std::string(cand), w);
                        if (++fuzzy_added >= 16) break;
                    }
                }
            }
        }

        if (cursors.empty()) return {};

        auto cmp = [](const ScoredDoc& a, const ScoredDoc& b) {
            return (a.score != b.score) ? (a.score > b.score) : (a.doc_id < b.doc_id);
        };
        std::priority_queue<ScoredDoc, std::vector<ScoredDoc>, decltype(cmp)> heap(cmp);
        float threshold = 0.0f;

        while (true) {
            std::sort(cursors.begin(), cursors.end(),
                      [](const TermCursor& a, const TermCursor& b) { return a.cur_doc() < b.cur_doc(); });
            while (!cursors.empty() && cursors.back().cur_doc() == UINT32_MAX) {
                cursors.pop_back();
            }
            if (cursors.empty()) break;

            float acc_upper = 0.0f;
            size_t pivot_idx = cursors.size();
            for (size_t i = 0; i < cursors.size(); ++i) {
                acc_upper += cursors[i].block_upper(avgdl);
                if (acc_upper > threshold) {
                    pivot_idx = i;
                    break;
                }
            }
            if (pivot_idx == cursors.size()) break;

            uint32_t pivot_doc = cursors[pivot_idx].cur_doc();
            if (pivot_doc == UINT32_MAX) break;

            if (cursors[0].cur_doc() == pivot_doc) {
                bool ok = (pivot_doc < alive_.size() && alive_[pivot_doc] != 0);
                if (ok && allowed_bitset != nullptr) {
                    ok = allowed_bitset->test(pivot_doc);
                }
                float total_score = 0.0f;
                if (ok) {
                    float dl = static_cast<float>(doc_len_[pivot_doc]);
                    float norm = K1 * (1.0f - B + B * (dl / avgdl));
                    for (auto& cur : cursors) {
                        if (cur.cur_doc() == pivot_doc) {
                            float tf = static_cast<float>(cur.pl->postings[cur.pos].tf);
                            total_score += cur.weight * cur.idf * ((tf * (K1 + 1.0f)) / (tf + norm));
                            ++cur.pos;
                        } else {
                            break;
                        }
                    }
                    if (heap.size() < top_k) {
                        heap.push({pivot_doc, total_score});
                        if (heap.size() == top_k) threshold = heap.top().score;
                    } else if (total_score > threshold) {
                        heap.pop();
                        heap.push({pivot_doc, total_score});
                        threshold = heap.top().score;
                    }
                } else {
                    for (auto& cur : cursors) {
                        if (cur.cur_doc() == pivot_doc) ++cur.pos;
                        else break;
                    }
                }
            } else {
                cursors[0].advance_to(pivot_doc);
            }
        }

        std::vector<ScoredDoc> res;
        res.reserve(heap.size());
        while (!heap.empty()) {
            res.push_back(heap.top());
            heap.pop();
        }
        std::reverse(res.begin(), res.end());
        return res;
    }

private:
    void rebuild_blocks_mut(PostingList& pl) {
        pl.blocks.clear();
        const size_t n = pl.postings.size();
        const size_t num_blocks = (n + BLOCK_SIZE - 1) / BLOCK_SIZE;
        pl.blocks.reserve(num_blocks);
        for (size_t b = 0; b < num_blocks; ++b) {
            size_t s = b * BLOCK_SIZE;
            size_t e = std::min(n, s + BLOCK_SIZE);
            BlockMeta meta;
            meta.max_doc_id = pl.postings[e - 1].doc_id;
            for (size_t i = s; i < e; ++i) {
                uint32_t did = pl.postings[i].doc_id;
                uint32_t dl = (did < doc_len_.size() && doc_len_[did] > 0) ? doc_len_[did] : 1u;
                if (pl.postings[i].tf > meta.max_tf) meta.max_tf = pl.postings[i].tf;
                if (dl < meta.min_dl) meta.min_dl = dl;
            }
            pl.blocks.push_back(meta);
        }
    }

    AnalyzerMode analyzer_ = AnalyzerMode::Standard;
    std::unordered_map<std::string, PostingList> index_;
    std::unordered_map<std::string, std::vector<std::string>> trigram_terms_;
    std::vector<uint32_t> doc_len_;
    std::vector<uint8_t> alive_;
    size_t total_docs_ = 0;
    size_t total_tokens_ = 0;
};

}  // namespace oxnb::search
