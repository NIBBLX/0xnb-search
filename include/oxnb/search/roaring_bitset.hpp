#pragma once
#include <cstdint>
#include <vector>

namespace oxnb::search {

// 64-bit word-packed CompactBitset:
// - 8x lower memory than std::vector<uint8_t> (125 KB per 1M docs, fits in L2 cache)
// - Hardware popcount & fast word-level bitwise AND/OR for multi-filter intersection
class CompactBitset {
public:
    CompactBitset() = default;
    explicit CompactBitset(size_t num_bits, bool initial_value = false) {
        resize(num_bits, initial_value);
    }

    void resize(size_t num_bits, bool initial_value = false) {
        num_bits_ = num_bits;
        size_t w = (num_bits + 63) >> 6;
        words_.assign(w, initial_value ? ~0ULL : 0ULL);
        if (initial_value && (num_bits & 63) != 0) {
            words_.back() = (1ULL << (num_bits & 63)) - 1ULL;
        }
    }

    size_t size() const noexcept { return num_bits_; }

    void set(size_t idx) noexcept {
        if (idx < num_bits_) words_[idx >> 6] |= (1ULL << (idx & 63));
    }

    void clear(size_t idx) noexcept {
        if (idx < num_bits_) words_[idx >> 6] &= ~(1ULL << (idx & 63));
    }

    bool test(size_t idx) const noexcept {
        return idx < num_bits_ && ((words_[idx >> 6] >> (idx & 63)) & 1ULL) != 0;
    }

    size_t count() const noexcept {
        size_t c = 0;
        for (uint64_t w : words_) c += static_cast<size_t>(__builtin_popcountll(w));
        return c;
    }

    void intersect_with(const CompactBitset& other) noexcept {
        size_t n = words_.size() < other.words_.size() ? words_.size() : other.words_.size();
        for (size_t i = 0; i < n; ++i) words_[i] &= other.words_[i];
        for (size_t i = n; i < words_.size(); ++i) words_[i] = 0ULL;
    }

    template <typename Fn>
    void for_each_set(Fn&& fn) const {
        for (size_t wi = 0; wi < words_.size(); ++wi) {
            uint64_t w = words_[wi];
            uint32_t base = static_cast<uint32_t>(wi << 6);
            while (w != 0) {
                uint32_t bit = static_cast<uint32_t>(__builtin_ctzll(w));
                fn(base + bit);
                w &= (w - 1ULL);
            }
        }
    }

private:
    size_t num_bits_ = 0;
    std::vector<uint64_t> words_;
};

}  // namespace oxnb::search
