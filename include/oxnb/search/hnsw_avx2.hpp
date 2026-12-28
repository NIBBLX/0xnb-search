#pragma once
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <limits>
#include <queue>
#include <random>
#include <string>
#include <unordered_set>
#include <vector>

#if defined(__AVX2__)
#include <immintrin.h>
#endif

#include "bm25_bmw.hpp"
#include "mmap_vectors.hpp"
#include "rabitq.hpp"

namespace oxnb::search {

inline int64_t steady_now_ns() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

enum class QuantMode : uint8_t {
    Float32 = 0,
    SQ8 = 1,
    RaBitQ1 = 2,   // 1-bit XNOR-POPCNT fast path (32x compression) + exact rescore
    RaBitQ4 = 3    // 4-bit Multi-Bit RaBitQ (8x compression) + exact rescore
};

// Adaptive Filtered HNSW (AVX2 + Scalar) with:
// 1. Multi-Path Quantization: SQ8 Int8, 1-Bit RaBitQ (XNOR-POPCNT), 4-Bit Extended RaBitQ + Exact Float32 Rescore
// 2. Optional POSIX mmap Disk-Backed Float32 Vector Store (0 FP32 RAM overhead when enabled)
// 3. Adaptive Selectivity Planner (Exact AVX2 Scan when filtered <= 10,000; ACORN-style 2-hop HNSW otherwise)
// 4. IP-DiskANN-inspired In-Place Neighbor Rewiring on Delete/Update
// 5. Ada-ef (SIGMOD '26) Declarative Recall Target Auto-Tuning + Patience Early Termination + Time Circuit Breaker
class AdaptiveHnswIndex {
public:
    static constexpr size_t MAX_DIMS = 4096;
    static constexpr size_t EXACT_FALLBACK_THRESHOLD = 10000;

    explicit AdaptiveHnswIndex(size_t M = 16, size_t ef_construction = 64)
        : M_(M), M0_(M * 2), ef_construction_(ef_construction), rng_(0x9E3779B97F4A7C15ULL) {}

    void set_mmap_path(std::string path) { mmap_path_ = std::move(path); }
    bool mmap_active() const noexcept { return mmap_store_.is_open(); }

    size_t dims() const { return dims_; }
    size_t live_count() const { return live_count_; }

    const float* get_f32_ptr(uint32_t doc_id) const noexcept {
        if (doc_id >= nodes_.size() || !nodes_[doc_id].alive) return nullptr;
        if (mmap_store_.is_open()) return mmap_store_.read_vector(doc_id);
        return nodes_[doc_id].vec_f32.empty() ? nullptr : nodes_[doc_id].vec_f32.data();
    }

    static float dot_f32(const float* a, const float* b, size_t d) noexcept {
#if defined(__AVX2__)
        __m256 acc = _mm256_setzero_ps();
        size_t i = 0;
        for (; i + 8 <= d; i += 8) {
            __m256 va = _mm256_loadu_ps(a + i);
            __m256 vb = _mm256_loadu_ps(b + i);
#if defined(__FMA__)
            acc = _mm256_fmadd_ps(va, vb, acc);
#else
            acc = _mm256_add_ps(acc, _mm256_mul_ps(va, vb));
#endif
        }
        alignas(32) float tmp[8];
        _mm256_store_ps(tmp, acc);
        float sum = tmp[0] + tmp[1] + tmp[2] + tmp[3] + tmp[4] + tmp[5] + tmp[6] + tmp[7];
        for (; i < d; ++i) sum += a[i] * b[i];
        return sum;
#else
        float sum = 0.0f;
        for (size_t i = 0; i < d; ++i) sum += a[i] * b[i];
        return sum;
#endif
    }

    static float dot_sq8(const int8_t* a, const int8_t* b, size_t d) noexcept {
        int32_t acc = 0;
        for (size_t i = 0; i < d; ++i) {
            acc += static_cast<int32_t>(a[i]) * static_cast<int32_t>(b[i]);
        }
        return static_cast<float>(acc) * (1.0f / (127.0f * 127.0f));
    }

    static bool normalize_and_quantize(const std::vector<float>& raw,
                                       std::vector<float>& unit_out,
                                       std::vector<int8_t>& sq8_out) {
        if (raw.empty() || raw.size() > MAX_DIMS) return false;
        double norm2 = 0.0;
        for (float v : raw) {
            if (!std::isfinite(v)) return false;
            norm2 += static_cast<double>(v) * static_cast<double>(v);
        }
        float inv_norm = (norm2 > 1e-12) ? static_cast<float>(1.0 / std::sqrt(norm2)) : 0.0f;
        unit_out.resize(raw.size());
        sq8_out.resize(raw.size());
        for (size_t i = 0; i < raw.size(); ++i) {
            float u = raw[i] * inv_norm;
            unit_out[i] = u;
            int q = static_cast<int>(std::lround(std::clamp(u, -1.0f, 1.0f) * 127.0f));
            sq8_out[i] = static_cast<int8_t>(std::clamp(q, -127, 127));
        }
        return true;
    }

    bool add_vector(uint32_t doc_id, const std::vector<float>& raw_vec, std::string& err) {
        if (raw_vec.empty() || raw_vec.size() > MAX_DIMS) {
            err = "Vector dimension must be between 1 and 4096";
            return false;
        }
        if (dims_ == 0) {
            dims_ = raw_vec.size();
            rabitq_.init(dims_);
            if (!mmap_path_.empty()) {
                if (!mmap_store_.open(mmap_path_, dims_)) {
                    err = "Failed to open mmap vector store: " + mmap_path_;
                    return false;
                }
            }
        } else if (raw_vec.size() != dims_) {
            err = "Vector dimension mismatch";
            return false;
        }

        std::vector<float> unit;
        std::vector<int8_t> sq8;
        if (!normalize_and_quantize(raw_vec, unit, sq8)) {
            err = "Vector contains NaN or Inf";
            return false;
        }

        std::vector<float> rot;
        rabitq_.rotate(unit.data(), rot);
        auto code1 = rabitq_.encode_1bit(rot);
        auto code4 = rabitq_.encode_4bit(rot);

        if (doc_id >= nodes_.size()) {
            nodes_.resize(static_cast<size_t>(doc_id) + 1);
        }
        if (nodes_[doc_id].alive) {
            remove_vector(doc_id);
        }

        if (mmap_store_.is_open()) {
            if (!mmap_store_.write_vector(doc_id, unit.data())) {
                err = "Failed to write vector to mmap store";
                return false;
            }
        }

        int level = sample_level();
        Node& node = nodes_[doc_id];
        node.alive = true;
        node.level = level;
        if (!mmap_store_.is_open()) {
            node.vec_f32 = unit;
        } else {
            node.vec_f32.clear();
            node.vec_f32.shrink_to_fit();
        }
        node.vec_sq8 = std::move(sq8);
        node.rbq1 = std::move(code1);
        node.rbq4 = std::move(code4);
        node.links.assign(static_cast<size_t>(level) + 1, {});
        ++live_count_;

        if (entry_point_ == UINT32_MAX || !nodes_[entry_point_].alive) {
            entry_point_ = doc_id;
            max_level_ = level;
            return true;
        }

        QueryBundle qb;
        qb.f32 = unit.data();
        qb.mode = QuantMode::Float32;

        uint32_t curr = entry_point_;
        float curr_sim = sim_f32(unit.data(), curr);
        for (int l = max_level_; l > level; --l) {
            bool changed = true;
            while (changed) {
                changed = false;
                if (static_cast<size_t>(l) >= nodes_[curr].links.size()) break;
                for (uint32_t nb : nodes_[curr].links[static_cast<size_t>(l)]) {
                    if (!nodes_[nb].alive) continue;
                    float s = sim_f32(unit.data(), nb);
                    if (s > curr_sim) {
                        curr_sim = s;
                        curr = nb;
                        changed = true;
                    }
                }
            }
        }

        int top_l = std::min(level, max_level_);
        for (int l = top_l; l >= 0; --l) {
            auto cands = search_layer(qb, curr, ef_construction_, l, nullptr, 0, 0, 0, nullptr);
            size_t max_m = (l == 0) ? M0_ : M_;
            auto& my_links = nodes_[doc_id].links[static_cast<size_t>(l)];
            my_links.clear();
            for (size_t i = 0; i < cands.size() && my_links.size() < max_m; ++i) {
                if (cands[i].doc_id != doc_id) my_links.push_back(cands[i].doc_id);
            }
            for (uint32_t nb : my_links) {
                if (static_cast<size_t>(l) >= nodes_[nb].links.size()) continue;
                auto& nb_links = nodes_[nb].links[static_cast<size_t>(l)];
                if (std::find(nb_links.begin(), nb_links.end(), doc_id) == nb_links.end()) {
                    nb_links.push_back(doc_id);
                    if (nb_links.size() > max_m) {
                        prune_links(nb, l, max_m);
                    }
                }
            }
            if (!cands.empty()) curr = cands[0].doc_id;
        }

        if (level > max_level_) {
            entry_point_ = doc_id;
            max_level_ = level;
        }
        return true;
    }

    // IP-DiskANN-inspired In-Place Delete Rewiring
    void remove_vector(uint32_t doc_id) {
        if (doc_id >= nodes_.size() || !nodes_[doc_id].alive) return;
        nodes_[doc_id].alive = false;
        if (live_count_ > 0) --live_count_;

        if (!nodes_[doc_id].links.empty()) {
            const auto& l0 = nodes_[doc_id].links[0];
            std::vector<uint32_t> active_nbs;
            active_nbs.reserve(l0.size());
            for (uint32_t nb : l0) {
                if (nb < nodes_.size() && nodes_[nb].alive) active_nbs.push_back(nb);
            }
            for (size_t i = 0; i < active_nbs.size(); ++i) {
                uint32_t u = active_nbs[i];
                auto& u_links = nodes_[u].links[0];
                u_links.erase(std::remove(u_links.begin(), u_links.end(), doc_id), u_links.end());
                size_t added = 0;
                for (size_t j = 0; j < active_nbs.size() && added < 2; ++j) {
                    if (i == j) continue;
                    uint32_t v = active_nbs[j];
                    if (std::find(u_links.begin(), u_links.end(), v) == u_links.end()) {
                        u_links.push_back(v);
                        ++added;
                    }
                }
                if (u_links.size() > M0_) prune_links(u, 0, M0_);
            }
        }
        nodes_[doc_id].links.clear();
        nodes_[doc_id].vec_f32.clear();
        nodes_[doc_id].vec_sq8.clear();
        nodes_[doc_id].rbq1.bits.clear();
        nodes_[doc_id].rbq4.nibbles.clear();

        if (entry_point_ == doc_id) {
            entry_point_ = UINT32_MAX;
            max_level_ = 0;
            for (uint32_t i = 0; i < nodes_.size(); ++i) {
                if (nodes_[i].alive && (entry_point_ == UINT32_MAX || nodes_[i].level > max_level_)) {
                    entry_point_ = i;
                    max_level_ = nodes_[i].level;
                }
            }
        }
    }

    std::vector<ScoredDoc> search(const std::vector<float>& raw_query,
                                  size_t top_k,
                                  const CompactBitset* allowed_bitset = nullptr,
                                  size_t allowed_count = 0,
                                  size_t ef_search = 64,
                                  bool use_sq8_rescore = true,
                                  size_t oversample = 3,
                                  float recall_target = 0.0f,
                                  size_t patience = 0,
                                  int64_t deadline_ns = 0,
                                  bool* timed_out = nullptr,
                                  size_t* effective_ef_out = nullptr,
                                  QuantMode qmode = QuantMode::SQ8) const {
        if (top_k == 0 || live_count_ == 0 || dims_ == 0 || raw_query.size() != dims_) return {};
        std::vector<float> q_f32;
        std::vector<int8_t> q_sq8;
        if (!normalize_and_quantize(raw_query, q_f32, q_sq8)) return {};

        if (!use_sq8_rescore && qmode == QuantMode::SQ8) {
            qmode = QuantMode::Float32;
        }

        bool use_exact = (live_count_ <= 2000) ||
                         (allowed_bitset != nullptr && allowed_count <= EXACT_FALLBACK_THRESHOLD);
        if (use_exact) {
            if (effective_ef_out) *effective_ef_out = top_k;
            return exact_avx2_scan(q_f32.data(), top_k, allowed_bitset, deadline_ns, timed_out);
        }

        if (entry_point_ == UINT32_MAX || !nodes_[entry_point_].alive) {
            if (effective_ef_out) *effective_ef_out = top_k;
            return exact_avx2_scan(q_f32.data(), top_k, allowed_bitset, deadline_ns, timed_out);
        }

        QueryBundle qb;
        qb.f32 = q_f32.data();
        qb.sq8 = q_sq8.data();
        qb.mode = qmode;
        if (qmode == QuantMode::RaBitQ1 || qmode == QuantMode::RaBitQ4) {
            rabitq_.rotate(q_f32.data(), qb.rot);
            if (qmode == QuantMode::RaBitQ1) {
                qb.rbq1 = rabitq_.encode_1bit(qb.rot);
            }
        }

        uint32_t curr = entry_point_;
        float curr_sim = eval_bundle(qb, curr);
        for (int l = max_level_; l > 0; --l) {
            bool changed = true;
            while (changed) {
                changed = false;
                if (static_cast<size_t>(l) >= nodes_[curr].links.size()) break;
                for (uint32_t nb : nodes_[curr].links[static_cast<size_t>(l)]) {
                    if (!nodes_[nb].alive) continue;
                    float s = eval_bundle(qb, nb);
                    if (s > curr_sim) {
                        curr_sim = s;
                        curr = nb;
                        changed = true;
                    }
                }
            }
        }

        size_t ef = ef_search;
        if (recall_target > 0.0f) {
            ef = estimate_adaptive_ef(qb, curr, top_k, recall_target);
        }
        ef = std::max({ef, top_k * std::max<size_t>(1, oversample), static_cast<size_t>(24)});
        ef = std::min(ef, static_cast<size_t>(512));
        if (effective_ef_out) *effective_ef_out = ef;

        auto cands = search_layer(qb, curr, ef, 0, allowed_bitset, top_k, patience, deadline_ns, timed_out);

        // Exact Float32 Rescore (reads from RAM or OS page-cached mmap!)
        if (qmode != QuantMode::Float32) {
            for (auto& c : cands) {
                c.score = sim_f32(q_f32.data(), c.doc_id);
            }
            std::sort(cands.begin(), cands.end(), [](const ScoredDoc& a, const ScoredDoc& b) {
                return (a.score != b.score) ? (a.score > b.score) : (a.doc_id < b.doc_id);
            });
        }
        if (cands.size() > top_k) cands.resize(top_k);
        return cands;
    }

private:
    struct Node {
        bool alive = false;
        int level = 0;
        std::vector<float> vec_f32;
        std::vector<int8_t> vec_sq8;
        RaBitQQuantizer::Code1Bit rbq1;
        RaBitQQuantizer::Code4Bit rbq4;
        std::vector<std::vector<uint32_t>> links;
    };

    struct QueryBundle {
        const float* f32 = nullptr;
        const int8_t* sq8 = nullptr;
        std::vector<float> rot;
        RaBitQQuantizer::Code1Bit rbq1;
        QuantMode mode = QuantMode::SQ8;
    };

    float sim_f32(const float* q, uint32_t id) const noexcept {
        const float* p = get_f32_ptr(id);
        return p ? dot_f32(q, p, dims_) : -1.0f;
    }

    float eval_bundle(const QueryBundle& qb, uint32_t id) const noexcept {
        switch (qb.mode) {
            case QuantMode::RaBitQ1:
                return rabitq_.sim_1bit_sym(qb.rbq1, nodes_[id].rbq1);
            case QuantMode::RaBitQ4:
                return rabitq_.sim_4bit_asym(qb.rot, nodes_[id].rbq4);
            case QuantMode::SQ8:
                return dot_sq8(qb.sq8, nodes_[id].vec_sq8.data(), dims_);
            case QuantMode::Float32:
            default:
                return sim_f32(qb.f32, id);
        }
    }

    size_t estimate_adaptive_ef(const QueryBundle& qb, uint32_t ep,
                                size_t top_k, float recall_target) const {
        std::vector<float> samples;
        samples.reserve(64);
        samples.push_back(eval_bundle(qb, ep));

        if (!nodes_[ep].links.empty()) {
            for (uint32_t nb : nodes_[ep].links[0]) {
                if (nb >= nodes_.size() || !nodes_[nb].alive) continue;
                samples.push_back(eval_bundle(qb, nb));
                if (samples.size() >= 48) break;
                if (!nodes_[nb].links.empty()) {
                    size_t inner = 0;
                    for (uint32_t nb2 : nodes_[nb].links[0]) {
                        if (nb2 >= nodes_.size() || !nodes_[nb2].alive) continue;
                        samples.push_back(eval_bundle(qb, nb2));
                        if (++inner >= 2 || samples.size() >= 48) break;
                    }
                }
            }
        }

        float r = std::clamp(recall_target, 0.50f, 0.999f);
        double base_mult = std::max(1.5, -std::log(1.0 - static_cast<double>(r)) * 1.4);
        double difficulty = 1.0;
        if (samples.size() >= 4) {
            std::sort(samples.begin(), samples.end());
            float gap = std::max(0.0f, samples.back() - samples[samples.size() / 2]);
            if (gap > 0.25f) difficulty = 0.70;
            else if (gap > 0.12f) difficulty = 1.00;
            else if (gap > 0.05f) difficulty = 1.45;
            else difficulty = 2.00;
        }
        size_t est = static_cast<size_t>(std::ceil(static_cast<double>(std::max<size_t>(top_k, 10)) * base_mult * difficulty));
        return std::clamp<size_t>(est, 24, 512);
    }

    int sample_level() {
        std::uniform_real_distribution<double> dist(1e-9, 1.0);
        double r = -std::log(dist(rng_)) * (1.0 / std::log(static_cast<double>(M_)));
        return std::min(static_cast<int>(r), 12);
    }

    void prune_links(uint32_t id, int level, size_t max_m) {
        auto& links = nodes_[id].links[static_cast<size_t>(level)];
        const float* self_ptr = get_f32_ptr(id);
        if (!self_ptr) return;
        std::vector<ScoredDoc> scored;
        scored.reserve(links.size());
        for (uint32_t nb : links) {
            if (nb < nodes_.size() && nodes_[nb].alive) {
                scored.push_back({nb, sim_f32(self_ptr, nb)});
            }
        }
        std::sort(scored.begin(), scored.end(),
                  [](const ScoredDoc& a, const ScoredDoc& b) { return a.score > b.score; });
        links.clear();
        for (size_t i = 0; i < scored.size() && i < max_m; ++i) {
            links.push_back(scored[i].doc_id);
        }
    }

    std::vector<ScoredDoc> exact_avx2_scan(const float* q_f32, size_t top_k,
                                           const CompactBitset* allowed_bitset,
                                           int64_t deadline_ns,
                                           bool* timed_out) const {
        auto cmp = [](const ScoredDoc& a, const ScoredDoc& b) {
            return (a.score != b.score) ? (a.score > b.score) : (a.doc_id < b.doc_id);
        };
        std::priority_queue<ScoredDoc, std::vector<ScoredDoc>, decltype(cmp)> heap(cmp);
        for (uint32_t id = 0; id < nodes_.size(); ++id) {
            if (deadline_ns > 0 && (id & 255u) == 0 && steady_now_ns() >= deadline_ns) {
                if (timed_out) *timed_out = true;
                break;
            }
            if (!nodes_[id].alive) continue;
            if (allowed_bitset && !allowed_bitset->test(id)) continue;
            float s = sim_f32(q_f32, id);
            if (heap.size() < top_k) {
                heap.push({id, s});
            } else if (s > heap.top().score) {
                heap.pop();
                heap.push({id, s});
            }
        }
        std::vector<ScoredDoc> out;
        out.reserve(heap.size());
        while (!heap.empty()) {
            out.push_back(heap.top());
            heap.pop();
        }
        std::reverse(out.begin(), out.end());
        return out;
    }

    std::vector<ScoredDoc> search_layer(const QueryBundle& qb,
                                        uint32_t ep,
                                        size_t ef,
                                        int level,
                                        const CompactBitset* allowed_bitset,
                                        size_t patience_k,
                                        size_t patience,
                                        int64_t deadline_ns,
                                        bool* timed_out) const {
        auto passes = [&](uint32_t id) {
            return !allowed_bitset || allowed_bitset->test(id);
        };

        std::vector<uint8_t> visited(nodes_.size(), 0);
        auto max_cmp = [](const ScoredDoc& a, const ScoredDoc& b) { return a.score < b.score; };
        auto min_cmp = [](const ScoredDoc& a, const ScoredDoc& b) { return a.score > b.score; };
        std::priority_queue<ScoredDoc, std::vector<ScoredDoc>, decltype(max_cmp)> candidates(max_cmp);
        std::priority_queue<ScoredDoc, std::vector<ScoredDoc>, decltype(min_cmp)> results(min_cmp);

        visited[ep] = 1;
        float ep_s = eval_bundle(qb, ep);
        candidates.push({ep, ep_s});
        if (passes(ep)) results.push({ep, ep_s});

        bool improved_this_step = false;
        size_t stagnant_steps = 0;
        size_t steps = 0;

        auto consider = [&](uint32_t nb) {
            if (nb >= nodes_.size() || !nodes_[nb].alive || visited[nb]) return;
            visited[nb] = 1;
            float s = eval_bundle(qb, nb);
            float worst = results.size() < ef ? -std::numeric_limits<float>::infinity() : results.top().score;
            if (s > worst || results.size() < ef) {
                candidates.push({nb, s});
                if (passes(nb)) {
                    if (results.size() < ef || s > worst) improved_this_step = true;
                    results.push({nb, s});
                    if (results.size() > ef) results.pop();
                }
            }
        };

        while (!candidates.empty()) {
            if (deadline_ns > 0 && ((++steps) & 31u) == 0 && steady_now_ns() >= deadline_ns) {
                if (timed_out) *timed_out = true;
                break;
            }
            ScoredDoc cur = candidates.top();
            candidates.pop();
            if (results.size() >= ef && cur.score < results.top().score) break;
            if (static_cast<size_t>(level) >= nodes_[cur.doc_id].links.size()) continue;

            improved_this_step = false;
            for (uint32_t nb : nodes_[cur.doc_id].links[static_cast<size_t>(level)]) {
                if (nb >= nodes_.size() || !nodes_[nb].alive) continue;
                if (passes(nb)) {
                    consider(nb);
                } else if (level == 0 && allowed_bitset != nullptr) {
                    if (!visited[nb]) {
                        visited[nb] = 1;
                        if (!nodes_[nb].links.empty()) {
                            for (uint32_t nb2 : nodes_[nb].links[0]) {
                                if (nb2 < nodes_.size() && nodes_[nb2].alive && passes(nb2)) {
                                    consider(nb2);
                                }
                            }
                        }
                    }
                }
            }

            if (patience > 0 && results.size() >= std::max<size_t>(patience_k, 1)) {
                if (improved_this_step) {
                    stagnant_steps = 0;
                } else if (++stagnant_steps >= patience) {
                    break;
                }
            }
        }

        std::vector<ScoredDoc> out;
        out.reserve(results.size());
        while (!results.empty()) {
            out.push_back(results.top());
            results.pop();
        }
        std::reverse(out.begin(), out.end());
        return out;
    }

    size_t M_ = 16;
    size_t M0_ = 32;
    size_t ef_construction_ = 64;
    size_t dims_ = 0;
    size_t live_count_ = 0;
    uint32_t entry_point_ = UINT32_MAX;
    int max_level_ = 0;
    std::mt19937_64 rng_;
    RaBitQQuantizer rabitq_;
    std::string mmap_path_;
    MmapVectorStore mmap_store_;
    std::vector<Node> nodes_;
};

}  // namespace oxnb::search
