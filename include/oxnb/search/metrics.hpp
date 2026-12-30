#pragma once
#include <array>
#include <atomic>
#include <cstdint>
#include <fstream>
#include <sstream>
#include <string>
#include <unistd.h>

namespace oxnb::search {

// Read current process Resident Set Size (RSS) in bytes from Linux /proc/self/statm.
// Returns 0 if unavailable. Zero external dependencies, sub-microsecond kernel read.
inline uint64_t current_process_rss_bytes() noexcept {
    std::ifstream in("/proc/self/statm");
    if (!in.is_open()) return 0;
    uint64_t total_pages = 0;
    uint64_t rss_pages = 0;
    if (!(in >> total_pages >> rss_pages)) return 0;
    long page_sz = ::sysconf(_SC_PAGESIZE);
    if (page_sz <= 0) page_sz = 4096;
    return rss_pages * static_cast<uint64_t>(page_sz);
}

// Lock-free Prometheus metrics registry + hard memory admission guard (v2.0.0).
class MetricsRegistry {
public:
    static constexpr size_t NUM_BUCKETS = 8;
    static constexpr std::array<double, NUM_BUCKETS> BUCKET_BOUNDS_MS = {
        0.5, 1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 500.0
    };

    MetricsRegistry() = default;

    void set_max_memory_mb(uint64_t mb) noexcept {
        max_memory_bytes_.store(mb * 1024ull * 1024ull, std::memory_order_relaxed);
    }

    uint64_t max_memory_bytes() const noexcept {
        return max_memory_bytes_.load(std::memory_order_relaxed);
    }

    // Returns true if memory budget allows a new write; false if RSS >= configured cap.
    bool check_write_memory_budget() noexcept {
        uint64_t cap = max_memory_bytes_.load(std::memory_order_relaxed);
        if (cap == 0) return true;
        uint64_t rss = current_process_rss_bytes();
        if (rss >= cap) {
            oom_rejects_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        return true;
    }

    void record_search(double latency_ms) noexcept {
        search_requests_.fetch_add(1, std::memory_order_relaxed);
        latency_sum_us_.fetch_add(
            static_cast<uint64_t>(latency_ms > 0.0 ? latency_ms * 1000.0 : 0.0),
            std::memory_order_relaxed);
        for (size_t i = 0; i < NUM_BUCKETS; ++i) {
            if (latency_ms <= BUCKET_BOUNDS_MS[i]) {
                latency_buckets_[i].fetch_add(1, std::memory_order_relaxed);
            }
        }
        latency_inf_.fetch_add(1, std::memory_order_relaxed);
    }

    void record_write(uint64_t count = 1) noexcept {
        writes_.fetch_add(count, std::memory_order_relaxed);
    }

    void record_delete() noexcept {
        deletes_.fetch_add(1, std::memory_order_relaxed);
    }

    void record_error() noexcept {
        errors_.fetch_add(1, std::memory_order_relaxed);
    }

    void set_replication_lag(uint64_t lag) noexcept {
        repl_lag_.store(lag, std::memory_order_relaxed);
    }

    uint64_t oom_rejects() const noexcept {
        return oom_rejects_.load(std::memory_order_relaxed);
    }

    uint64_t search_requests() const noexcept {
        return search_requests_.load(std::memory_order_relaxed);
    }

    // Render Prometheus text exposition format (0.0.4).
    std::string render_prometheus(uint64_t total_indexes,
                                  uint64_t total_docs,
                                  uint64_t wal_seq,
                                  uint64_t wal_bytes,
                                  uint64_t snapshot_bytes,
                                  bool is_replica) const {
        uint64_t rss = current_process_rss_bytes();
        std::ostringstream oss;
        oss << "# HELP oxnb_search_requests_total Total search queries executed.\n"
            << "# TYPE oxnb_search_requests_total counter\n"
            << "oxnb_search_requests_total " << search_requests_.load(std::memory_order_relaxed) << "\n"
            << "# HELP oxnb_search_writes_total Total document upserts executed.\n"
            << "# TYPE oxnb_search_writes_total counter\n"
            << "oxnb_search_writes_total " << writes_.load(std::memory_order_relaxed) << "\n"
            << "# HELP oxnb_search_deletes_total Total document deletes executed.\n"
            << "# TYPE oxnb_search_deletes_total counter\n"
            << "oxnb_search_deletes_total " << deletes_.load(std::memory_order_relaxed) << "\n"
            << "# HELP oxnb_search_errors_total Total HTTP 4xx/5xx error responses.\n"
            << "# TYPE oxnb_search_errors_total counter\n"
            << "oxnb_search_errors_total " << errors_.load(std::memory_order_relaxed) << "\n"
            << "# HELP oxnb_search_oom_rejects_total Writes rejected by --max-memory-mb guard.\n"
            << "# TYPE oxnb_search_oom_rejects_total counter\n"
            << "oxnb_search_oom_rejects_total " << oom_rejects_.load(std::memory_order_relaxed) << "\n"
            << "# HELP oxnb_search_query_latency_ms Search query latency histogram in milliseconds.\n"
            << "# TYPE oxnb_search_query_latency_ms histogram\n";
        for (size_t i = 0; i < NUM_BUCKETS; ++i) {
            oss << "oxnb_search_query_latency_ms_bucket{le=\"" << BUCKET_BOUNDS_MS[i] << "\"} "
                << latency_buckets_[i].load(std::memory_order_relaxed) << "\n";
        }
        oss << "oxnb_search_query_latency_ms_bucket{le=\"+Inf\"} "
            << latency_inf_.load(std::memory_order_relaxed) << "\n"
            << "oxnb_search_query_latency_ms_sum "
            << (static_cast<double>(latency_sum_us_.load(std::memory_order_relaxed)) / 1000.0) << "\n"
            << "oxnb_search_query_latency_ms_count "
            << latency_inf_.load(std::memory_order_relaxed) << "\n"
            << "# HELP oxnb_search_rss_bytes Process resident set size in bytes.\n"
            << "# TYPE oxnb_search_rss_bytes gauge\n"
            << "oxnb_search_rss_bytes " << rss << "\n"
            << "# HELP oxnb_search_max_memory_bytes Configured memory budget in bytes (0 = unlimited).\n"
            << "# TYPE oxnb_search_max_memory_bytes gauge\n"
            << "oxnb_search_max_memory_bytes " << max_memory_bytes_.load(std::memory_order_relaxed) << "\n"
            << "# HELP oxnb_search_indexes_total Active search indexes.\n"
            << "# TYPE oxnb_search_indexes_total gauge\n"
            << "oxnb_search_indexes_total " << total_indexes << "\n"
            << "# HELP oxnb_search_docs_total Live documents across all indexes.\n"
            << "# TYPE oxnb_search_docs_total gauge\n"
            << "oxnb_search_docs_total " << total_docs << "\n"
            << "# HELP oxnb_search_wal_seq Current monotonic WAL sequence number.\n"
            << "# TYPE oxnb_search_wal_seq gauge\n"
            << "oxnb_search_wal_seq " << wal_seq << "\n"
            << "# HELP oxnb_search_wal_bytes Current incremental WAL file size in bytes.\n"
            << "# TYPE oxnb_search_wal_bytes gauge\n"
            << "oxnb_search_wal_bytes " << wal_bytes << "\n"
            << "# HELP oxnb_search_snapshot_bytes Current compacted snapshot size in bytes.\n"
            << "# TYPE oxnb_search_snapshot_bytes gauge\n"
            << "oxnb_search_snapshot_bytes " << snapshot_bytes << "\n"
            << "# HELP oxnb_search_is_replica 1 if node is currently a read-only replica, 0 if primary.\n"
            << "# TYPE oxnb_search_is_replica gauge\n"
            << "oxnb_search_is_replica " << (is_replica ? 1 : 0) << "\n"
            << "# HELP oxnb_search_replication_lag_ops Estimated WAL operations behind primary.\n"
            << "# TYPE oxnb_search_replication_lag_ops gauge\n"
            << "oxnb_search_replication_lag_ops " << repl_lag_.load(std::memory_order_relaxed) << "\n";
        return oss.str();
    }

private:
    std::atomic<uint64_t> max_memory_bytes_{0};
    std::atomic<uint64_t> search_requests_{0};
    std::atomic<uint64_t> writes_{0};
    std::atomic<uint64_t> deletes_{0};
    std::atomic<uint64_t> errors_{0};
    std::atomic<uint64_t> oom_rejects_{0};
    std::atomic<uint64_t> latency_sum_us_{0};
    std::atomic<uint64_t> latency_inf_{0};
    std::array<std::atomic<uint64_t>, NUM_BUCKETS> latency_buckets_{};
    std::atomic<uint64_t> repl_lag_{0};
};

}  // namespace oxnb::search
