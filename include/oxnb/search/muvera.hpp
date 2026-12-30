#pragma once

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <vector>

namespace oxnb::search {

// Google MUVERA (Multi-Vector Retrieval via Fixed Dimensional Encodings, 2025/2026)
// Reduces ColBERT / ColPali multi-vector Chamfer similarity into single-vector MIPS
// via deterministic SimHash hyperplane space partitioning + asymmetric sum/mean encoding,
// followed by exact Chamfer re-ranking on top-K candidates.
class MuveraEncoder {
public:
    struct Config {
        size_t num_repetitions = 4;   // R independent SimHash partitions
        size_t k_sim = 3;             // 2^k_sim = 8 partitions per repetition
        size_t d_proj = 16;           // Sub-vector projection dim (0 = use raw dim)
        uint64_t seed = 0x9E3779B97F4A7C15ULL;
    };

    explicit MuveraEncoder(size_t token_dim) : MuveraEncoder(token_dim, Config{}) {}
    MuveraEncoder(size_t token_dim, Config cfg)
        : token_dim_(token_dim), cfg_(cfg) {
        num_partitions_ = size_t{1} << cfg_.k_sim;
        sub_dim_ = (cfg_.d_proj > 0 && cfg_.d_proj < token_dim_) ? cfg_.d_proj : token_dim_;
        fde_dim_ = cfg_.num_repetitions * num_partitions_ * sub_dim_;
        init_matrices();
    }

    size_t token_dim() const noexcept { return token_dim_; }
    size_t fde_dim() const noexcept { return fde_dim_; }

    // Asymmetric Document FDE: averages token vectors in each SimHash partition
    // (fills empty partitions with nearest-Hamming occupied partition centroid)
    std::vector<float> encode_document(const std::vector<std::vector<float>>& tokens) const {
        std::vector<float> fde(fde_dim_, 0.0f);
        if (tokens.empty() || token_dim_ == 0) return fde;

        const float inv_r = 1.0f / static_cast<float>(cfg_.num_repetitions);
        for (size_t r = 0; r < cfg_.num_repetitions; ++r) {
            std::vector<uint32_t> counts(num_partitions_, 0);
            std::vector<std::vector<float>> sums(num_partitions_, std::vector<float>(sub_dim_, 0.0f));

            for (const auto& tok : tokens) {
                if (tok.size() != token_dim_) continue;
                size_t p = partition_id(r, tok);
                counts[p]++;
                if (sub_dim_ == token_dim_) {
                    for (size_t j = 0; j < sub_dim_; ++j) sums[p][j] += tok[j];
                } else {
                    project_add(r, tok, sums[p]);
                }
            }

            // Average occupied partitions
            for (size_t p = 0; p < num_partitions_; ++p) {
                if (counts[p] > 0) {
                    float inv_c = 1.0f / static_cast<float>(counts[p]);
                    for (size_t j = 0; j < sub_dim_; ++j) sums[p][j] *= inv_c;
                }
            }

            // Fill empty partitions with closest occupied partition in Hamming distance
            for (size_t p = 0; p < num_partitions_; ++p) {
                if (counts[p] > 0) continue;
                size_t best_p = 0;
                int best_dist = 999;
                for (size_t q = 0; q < num_partitions_; ++q) {
                    if (counts[q] == 0) continue;
                    int hd = __builtin_popcountll(static_cast<unsigned long long>(p ^ q));
                    if (hd < best_dist) {
                        best_dist = hd;
                        best_p = q;
                    }
                }
                if (best_dist < 999) sums[p] = sums[best_p];
            }

            // Write into FDE output slice
            size_t base = r * num_partitions_ * sub_dim_;
            for (size_t p = 0; p < num_partitions_; ++p) {
                size_t off = base + p * sub_dim_;
                for (size_t j = 0; j < sub_dim_; ++j) {
                    fde[off + j] = sums[p][j] * inv_r;
                }
            }
        }
        return fde;
    }

    // Asymmetric Query FDE: sums query token vectors in each SimHash partition
    // so <FDE(Q), FDE(P)> approximates Chamfer(Q, P) = sum_{q in Q} max_{p in P} <q, p>
    std::vector<float> encode_query(const std::vector<std::vector<float>>& q_tokens) const {
        std::vector<float> fde(fde_dim_, 0.0f);
        if (q_tokens.empty() || token_dim_ == 0) return fde;

        for (size_t r = 0; r < cfg_.num_repetitions; ++r) {
            size_t base = r * num_partitions_ * sub_dim_;
            for (const auto& tok : q_tokens) {
                if (tok.size() != token_dim_) continue;
                size_t p = partition_id(r, tok);
                size_t off = base + p * sub_dim_;
                if (sub_dim_ == token_dim_) {
                    for (size_t j = 0; j < sub_dim_; ++j) fde[off + j] += tok[j];
                } else {
                    std::vector<float> tmp(sub_dim_, 0.0f);
                    project_add(r, tok, tmp);
                    for (size_t j = 0; j < sub_dim_; ++j) fde[off + j] += tmp[j];
                }
            }
        }
        return fde;
    }

    // Exact Chamfer Similarity (MaxSim): sum_{q in Q} max_{p in P} dot(q, p)
    static double exact_chamfer(const std::vector<std::vector<float>>& q_tokens,
                                const std::vector<std::vector<float>>& doc_tokens) {
        if (q_tokens.empty() || doc_tokens.empty()) return 0.0;
        double total = 0.0;
        for (const auto& q : q_tokens) {
            double best = -std::numeric_limits<double>::infinity();
            for (const auto& p : doc_tokens) {
                if (q.size() != p.size()) continue;
                double d = 0.0;
                for (size_t i = 0; i < q.size(); ++i) {
                    d += static_cast<double>(q[i]) * static_cast<double>(p[i]);
                }
                if (d > best) best = d;
            }
            if (std::isfinite(best)) total += best;
        }
        return total;
    }

private:
    static uint64_t splitmix64(uint64_t& state) noexcept {
        uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }

    static float rand_sign(uint64_t& state) noexcept {
        return (splitmix64(state) & 1ULL) ? 1.0f : -1.0f;
    }

    void init_matrices() {
        uint64_t st = cfg_.seed ^ (static_cast<uint64_t>(token_dim_) * 0x9E3779B9ULL);
        hyperplanes_.resize(cfg_.num_repetitions * cfg_.k_sim * token_dim_);
        for (auto& v : hyperplanes_) v = rand_sign(st);

        if (sub_dim_ < token_dim_) {
            float scale = 1.0f / std::sqrt(static_cast<float>(sub_dim_));
            proj_.resize(cfg_.num_repetitions * sub_dim_ * token_dim_);
            for (auto& v : proj_) v = rand_sign(st) * scale;
        }
    }

    size_t partition_id(size_t r, const std::vector<float>& tok) const noexcept {
        size_t mask = 0;
        size_t r_off = r * cfg_.k_sim * token_dim_;
        for (size_t b = 0; b < cfg_.k_sim; ++b) {
            const float* hp = &hyperplanes_[r_off + b * token_dim_];
            float dot = 0.0f;
            for (size_t i = 0; i < token_dim_; ++i) dot += hp[i] * tok[i];
            if (dot >= 0.0f) mask |= (size_t{1} << b);
        }
        return mask;
    }

    void project_add(size_t r, const std::vector<float>& tok, std::vector<float>& dst) const noexcept {
        size_t r_off = r * sub_dim_ * token_dim_;
        for (size_t j = 0; j < sub_dim_; ++j) {
            const float* row = &proj_[r_off + j * token_dim_];
            float acc = 0.0f;
            for (size_t i = 0; i < token_dim_; ++i) acc += row[i] * tok[i];
            dst[j] += acc;
        }
    }

    size_t token_dim_ = 0;
    Config cfg_;
    size_t num_partitions_ = 8;
    size_t sub_dim_ = 0;
    size_t fde_dim_ = 0;
    std::vector<float> hyperplanes_;
    std::vector<float> proj_;
};

}  // namespace oxnb::search
