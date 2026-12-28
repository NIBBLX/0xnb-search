#pragma once
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <vector>

namespace oxnb::search {

// Multi-Bit RaBitQ Quantizer (SIGMOD '24-'26):
// - Strictly orthogonal 2-round Randomized Fast Walsh-Hadamard Transform (FWHT):
//   R = (1/sqrt(P)) * H * D2 * (1/sqrt(P)) * H * D1, where P = next_pow2(D).
//   Runs in O(P log P) time and preserves inner products <Rx, Ry> == <x, y> exactly.
// - 1-bit RaBitQ path: packs signs into uint64_t words (32x compression vs FP32)
//   with unbiased corrective factor c_x = <x_bar, R*x>, scored via XOR+POPCNT.
// - 4-bit Multi-Bit RaBitQ path: packs 2x 4-bit shifted-grid codes per byte (8x compression)
//   with unbiased scale factor alpha_x = 1 / (||x_hat|| * cos(R*x, x_hat)).
class RaBitQQuantizer {
public:
    struct Code1Bit {
        std::vector<uint64_t> bits;  // P / 64 words
        float corr = 1.0f;           // <x_bar, R*x>
    };

    struct Code4Bit {
        std::vector<uint8_t> nibbles;  // P / 2 bytes (2x 4-bit codes per byte)
        float alpha = 1.0f;            // unbiased inner-product scale
    };

    explicit RaBitQQuantizer(size_t dims = 0, uint64_t seed = 0x517CC1B727220A95ULL) {
        if (dims > 0) init(dims, seed);
    }

    void init(size_t dims, uint64_t seed = 0x517CC1B727220A95ULL) {
        dims_ = dims;
        padded_ = 64;  // minimum 64 so bits fit cleanly in uint64_t words
        while (padded_ < dims) padded_ <<= 1;
        words_ = padded_ / 64;
        inv_sqrt_p_ = 1.0f / std::sqrt(static_cast<float>(padded_));

        sign1_.resize(padded_);
        sign2_.resize(padded_);
        uint64_t st = seed;
        auto next_sign = [&]() -> float {
            // SplitMix64 deterministic Rademacher (+1/-1)
            st += 0x9E3779B97F4A7C15ULL;
            uint64_t z = st;
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
            z = z ^ (z >> 31);
            return (z & 1ULL) ? 1.0f : -1.0f;
        };
        for (size_t i = 0; i < padded_; ++i) sign1_[i] = next_sign();
        for (size_t i = 0; i < padded_; ++i) sign2_[i] = next_sign();
    }

    size_t dims() const noexcept { return dims_; }
    size_t padded_dims() const noexcept { return padded_; }
    size_t words() const noexcept { return words_; }

    // Strictly orthogonal randomized FWHT rotation: O(P log P)
    void rotate(const float* unit_in, std::vector<float>& rot_out) const {
        rot_out.assign(padded_, 0.0f);
        for (size_t i = 0; i < dims_; ++i) rot_out[i] = unit_in[i] * sign1_[i];
        fwht_inplace(rot_out.data(), padded_, inv_sqrt_p_);
        for (size_t i = 0; i < padded_; ++i) rot_out[i] *= sign2_[i];
        fwht_inplace(rot_out.data(), padded_, inv_sqrt_p_);
    }

    // Encode rotated unit vector to 1-bit RaBitQ code (32x compression vs FP32)
    Code1Bit encode_1bit(const std::vector<float>& rot) const {
        Code1Bit c;
        c.bits.assign(words_, 0ULL);
        double abs_sum = 0.0;
        for (size_t i = 0; i < padded_; ++i) {
            if (rot[i] >= 0.0f) {
                c.bits[i >> 6] |= (1ULL << (i & 63));
                abs_sum += static_cast<double>(rot[i]);
            } else {
                abs_sum -= static_cast<double>(rot[i]);
            }
        }
        // <x_bar, rot> = (1 / sqrt(P)) * sum(|rot_i|)
        double corr = abs_sum * static_cast<double>(inv_sqrt_p_);
        c.corr = static_cast<float>(std::max(corr, 1e-4));
        return c;
    }

    // Encode rotated unit vector to 4-bit Multi-Bit RaBitQ code (8x compression vs FP32)
    Code4Bit encode_4bit(const std::vector<float>& rot) const {
        Code4Bit c;
        c.nibbles.assign(padded_ / 2, 0);
        // After random rotation, coordinates are ~N(0, 1/P), std = 1/sqrt(P).
        // Optimal 4-bit Gaussian clip range is approx +/- 3.0 * std.
        float max_abs = 0.0f;
        for (float v : rot) {
            float a = std::fabs(v);
            if (a > max_abs) max_abs = a;
        }
        float clip = std::max(max_abs, 3.0f * inv_sqrt_p_);
        float scale = 7.5f / clip;

        double dot_xh = 0.0;
        double norm2_h = 0.0;
        for (size_t i = 0; i < padded_; ++i) {
            int q = static_cast<int>(std::lround(rot[i] * scale + 7.5f));
            q = std::clamp(q, 0, 15);
            if ((i & 1u) == 0) {
                c.nibbles[i >> 1] = static_cast<uint8_t>(q & 0x0F);
            } else {
                c.nibbles[i >> 1] |= static_cast<uint8_t>((q & 0x0F) << 4);
            }
            double h = static_cast<double>(q) - 7.5;
            dot_xh += static_cast<double>(rot[i]) * h;
            norm2_h += h * h;
        }
        // Unbiased inner-product estimator: E[<h, q_rot> * alpha] = <x, q>
        // where alpha = 1 / <rot, h> (since ||rot|| == 1 => <rot, h> = ||h|| * cos(rot, h))
        c.alpha = (dot_xh > 1e-6 && norm2_h > 1e-6) ? static_cast<float>(1.0 / dot_xh) : 0.0f;
        return c;
    }

    // Ultra-fast 1-bit Symmetric XNOR-POPCNT similarity (16 CPU instructions for 1024-dim!)
    float sim_1bit_sym(const Code1Bit& q, const Code1Bit& x) const noexcept {
        uint64_t hamming = 0;
        for (size_t w = 0; w < words_; ++w) {
            hamming += static_cast<uint64_t>(__builtin_popcountll(q.bits[w] ^ x.bits[w]));
        }
        float raw = 1.0f - (2.0f * static_cast<float>(hamming)) / static_cast<float>(padded_);
        float est = raw / (q.corr * x.corr);
        return std::clamp(est, -1.0f, 1.0f);
    }

    // Higher-accuracy 1-bit Asymmetric similarity (<x_bar, q_rot> / x.corr)
    float sim_1bit_asym(const std::vector<float>& q_rot, const Code1Bit& x) const noexcept {
        float acc = 0.0f;
        for (size_t w = 0; w < words_; ++w) {
            uint64_t bits = x.bits[w];
            const float* qp = q_rot.data() + (w << 6);
            for (size_t b = 0; b < 64; ++b) {
                acc += ((bits >> b) & 1ULL) ? qp[b] : -qp[b];
            }
        }
        float est = (acc * inv_sqrt_p_) / x.corr;
        return std::clamp(est, -1.0f, 1.0f);
    }

    // High-recall 4-bit Multi-Bit RaBitQ similarity (<x_hat, q_rot> * x.alpha)
    float sim_4bit_asym(const std::vector<float>& q_rot, const Code4Bit& x) const noexcept {
        float acc = 0.0f;
        const size_t pairs = padded_ >> 1;
        const float* qp = q_rot.data();
        const uint8_t* np = x.nibbles.data();
        for (size_t i = 0; i < pairs; ++i) {
            uint8_t packed = np[i];
            float h0 = static_cast<float>(packed & 0x0F) - 7.5f;
            float h1 = static_cast<float>(packed >> 4) - 7.5f;
            acc += h0 * qp[2 * i] + h1 * qp[2 * i + 1];
        }
        return std::clamp(acc * x.alpha, -1.0f, 1.0f);
    }

private:
    static void fwht_inplace(float* a, size_t n, float norm_scale) noexcept {
        for (size_t len = 1; len < n; len <<= 1) {
            size_t step = len << 1;
            for (size_t i = 0; i < n; i += step) {
                for (size_t j = 0; j < len; ++j) {
                    float u = a[i + j];
                    float v = a[i + j + len];
                    a[i + j] = u + v;
                    a[i + j + len] = u - v;
                }
            }
        }
        for (size_t i = 0; i < n; ++i) a[i] *= norm_scale;
    }

    size_t dims_ = 0;
    size_t padded_ = 64;
    size_t words_ = 1;
    float inv_sqrt_p_ = 0.125f;
    std::vector<float> sign1_;
    std::vector<float> sign2_;
};

}  // namespace oxnb::search
