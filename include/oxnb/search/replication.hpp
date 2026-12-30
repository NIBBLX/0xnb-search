#pragma once
#include <algorithm>
#include <cstdint>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <vector>

namespace oxnb::search {

// 64-bit FNV-1a hash for deterministic zero-dependency consistent hashing.
inline uint64_t fnv1a_64(std::string_view s) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : s) {
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ULL;
    }
    // SplitMix64 avalanche finalizer for uniform ring distribution on short sequential keys
    h ^= h >> 30;
    h *= 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 27;
    h *= 0x94d049bb133111ebULL;
    h ^= h >> 31;
    return h;
}

// Consistent-Hash Shard Ring (v2.0.0):
// Maps document IDs or tenant keys to shards with 128 virtual nodes per shard so
// adding/removing a shard only moves ~1/N keys without full reindexing.
class ConsistentHashRing {
public:
    static constexpr uint32_t DEFAULT_VNODES = 128;

    explicit ConsistentHashRing(uint32_t vnodes = DEFAULT_VNODES) : vnodes_(vnodes ? vnodes : DEFAULT_VNODES) {}

    void add_shard(const std::string& shard_id) {
        if (shard_id.empty()) return;
        std::unique_lock<std::shared_mutex> lk(mtx_);
        if (std::find(shards_.begin(), shards_.end(), shard_id) != shards_.end()) return;
        shards_.push_back(shard_id);
        for (uint32_t v = 0; v < vnodes_; ++v) {
            std::string vkey = shard_id;
            vkey.push_back('#');
            vkey.append(std::to_string(v));
            ring_[fnv1a_64(vkey)] = shard_id;
        }
    }

    void remove_shard(const std::string& shard_id) {
        std::unique_lock<std::shared_mutex> lk(mtx_);
        auto it = std::find(shards_.begin(), shards_.end(), shard_id);
        if (it == shards_.end()) return;
        shards_.erase(it);
        for (auto rit = ring_.begin(); rit != ring_.end(); ) {
            if (rit->second == shard_id) rit = ring_.erase(rit);
            else ++rit;
        }
    }

    std::string route_key(std::string_view key) const {
        std::shared_lock<std::shared_mutex> lk(mtx_);
        if (ring_.empty()) return {};
        uint64_t h = fnv1a_64(key);
        auto it = ring_.lower_bound(h);
        if (it == ring_.end()) it = ring_.begin();
        return it->second;
    }

    std::vector<std::string> shards() const {
        std::shared_lock<std::shared_mutex> lk(mtx_);
        return shards_;
    }

    size_t shard_count() const {
        std::shared_lock<std::shared_mutex> lk(mtx_);
        return shards_.size();
    }

private:
    uint32_t vnodes_ = DEFAULT_VNODES;
    mutable std::shared_mutex mtx_;
    std::vector<std::string> shards_;
    std::map<uint64_t, std::string> ring_;
};

}  // namespace oxnb::search
