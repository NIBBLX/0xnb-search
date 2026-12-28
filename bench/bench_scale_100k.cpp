#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <random>
#include <string>
#include <vector>

#include "oxnb/search/engine.hpp"
#include "oxnb/search/metrics.hpp"

using namespace oxnb::search;

static double percentile(std::vector<double>& v, double p) {
    if (v.empty()) return 0.0;
    std::sort(v.begin(), v.end());
    size_t idx = static_cast<size_t>(std::min<double>(
        static_cast<double>(v.size() - 1),
        std::floor((p / 100.0) * static_cast<double>(v.size()))));
    return v[idx];
}

int main(int argc, char** argv) {
    size_t N = 100000;
    size_t D = 64;
    bool use_mmap = true;
    if (argc >= 2) N = static_cast<size_t>(std::strtoull(argv[1], nullptr, 10));
    if (argc >= 3) D = static_cast<size_t>(std::strtoull(argv[2], nullptr, 10));
    if (argc >= 4 && std::string(argv[3]) == "--ram") use_mmap = false;

    std::string tmp_dir = "/tmp/oxnb_bench_100k";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    std::filesystem::create_directories(tmp_dir, ec);

    std::cout << "=== 0xNB-Search v2.0.0 Scale Benchmark ===\n";
    std::cout << "Docs: " << N << " | Vector Dim: " << D
              << " | Storage: " << (use_mmap ? "POSIX mmap (vectors + payloads)" : "In-RAM")
#if defined(__AVX2__)
              << " | SIMD: AVX2\n";
#else
              << " | SIMD: Scalar\n";
#endif

    SearchEngine engine;
    if (use_mmap) {
        engine.set_mmap_vectors(true, tmp_dir);
        engine.set_mmap_payloads(true, tmp_dir);
    }
    std::string err;
    engine.create_index("scale", AnalyzerMode::Standard, err);
    auto idx = engine.get_index("scale");

    const char* vocab[] = {
        "wireless", "ergonomic", "keyboard", "mechanical", "bluetooth", "laptop",
        "monitor", "graphics", "storage", "nvme", "processor", "enterprise",
        "server", "security", "encryption", "router", "battery", "charger",
        "camera", "sensor", "analytics", "database", "vector", "hybrid"
    };
    constexpr size_t V = sizeof(vocab) / sizeof(vocab[0]);

    std::mt19937 rng(2026);
    std::uniform_real_distribution<float> fdist(-1.0f, 1.0f);

    constexpr size_t QN = 100;
    std::vector<std::vector<float>> sample_vecs;
    std::vector<uint32_t> sample_ids;
    sample_vecs.reserve(QN);
    sample_ids.reserve(QN);

    auto rss_before = current_process_rss_bytes();
    auto t0 = std::chrono::steady_clock::now();

    std::vector<float> vec(D);
    for (size_t i = 0; i < N; ++i) {
        std::string text;
        text.reserve(96);
        text += vocab[i % V];
        text += ' ';
        text += vocab[(i * 7 + 3) % V];
        text += ' ';
        text += vocab[(i * 13 + 5) % V];
        text += " sku_";
        text += std::to_string(i);

        for (size_t d = 0; d < D; ++d) vec[d] = fdist(rng);

        std::unordered_map<std::string, std::string> tags{
            {"tenant", "t" + std::to_string(i % 16)},
            {"category", vocab[i % 8]}
        };
        std::unordered_map<std::string, double> nums{
            {"price", static_cast<double>(10 + (i % 500))}
        };

        JsonValue::Object pay;
        pay["title"] = text;
        pay["sku"] = static_cast<uint64_t>(i);
        pay["summary"] = "0xNB-Search v2.0.0 disk-backed mmap payload benchmark record with structured metadata";

        // Index vectors for first 20,000 docs (keeps 100K bench fast ~10s while proving HNSW + 100K BM25 + 100K mmap payloads)
        const std::vector<float>* vptr = (i < std::min<size_t>(N, 20000)) ? &vec : nullptr;
        if (vptr && sample_vecs.size() < QN && (i % 200 == 0)) {
            sample_vecs.push_back(vec);
            sample_ids.push_back(static_cast<uint32_t>(i));
        }

        if (!idx->upsert("doc_" + std::to_string(i), text, vptr, nullptr, tags, nums, JsonValue(std::move(pay)), err)) {
            std::cerr << "Upsert failed at " << i << ": " << err << "\n";
            return 1;
        }
    }

    auto t1 = std::chrono::steady_clock::now();
    double ingest_s = std::chrono::duration<double>(t1 - t0).count();
    auto rss_after = current_process_rss_bytes();
    double rss_mb = static_cast<double>(rss_after) / (1024.0 * 1024.0);
    double rss_delta_mb = (rss_after > rss_before)
                              ? static_cast<double>(rss_after - rss_before) / (1024.0 * 1024.0)
                              : 0.0;

    std::cout << std::fixed << std::setprecision(2);
    std::cout << "Ingest (" << N << " BM25+Payload, " << std::min<size_t>(N, 20000) << " HNSW+RaBitQ+SQ8): "
              << ingest_s << " s (" << (static_cast<double>(N) / ingest_s) << " docs/sec)\n";
    std::cout << "Process RSS: " << rss_mb << " MB (delta +" << rss_delta_mb << " MB)\n";

    // 1. BM25 Block-Max WAND over all N docs
    {
        std::vector<double> lats;
        lats.reserve(200);
        auto b0 = std::chrono::steady_clock::now();
        for (size_t q = 0; q < 200; ++q) {
            SearchRequest req;
            req.query = std::string(vocab[q % V]) + " " + vocab[(q * 7 + 3) % V];
            req.top_k = 10;
            req.eq_filters["tenant"] = "t" + std::to_string(q % 16);
            auto q0 = std::chrono::steady_clock::now();
            auto resp = idx->search(req);
            double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - q0).count();
            lats.push_back(ms);
            if (resp.hits.empty()) { std::cerr << "Unexpected empty BM25\n"; return 1; }
        }
        double total_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - b0).count();
        std::cout << "BM25 + Tenant Filter (" << N << " docs): "
                  << (200.0 / total_s) << " QPS | p50=" << percentile(lats, 50)
                  << " ms | p99=" << percentile(lats, 99) << " ms\n";
    }

    // 2. Vector Search: SQ8 vs RaBitQ1 vs RaBitQ4 (Self-Recall@1 + p50/p99)
    auto run_vec_bench = [&](const char* label, QuantMode qm) {
        std::vector<double> lats;
        lats.reserve(sample_vecs.size());
        size_t hits1 = 0;
        auto b0 = std::chrono::steady_clock::now();
        for (size_t q = 0; q < sample_vecs.size(); ++q) {
            SearchRequest req;
            req.vector = sample_vecs[q];
            req.top_k = 10;
            req.quant_mode = qm;
            req.ef_search = 64;
            req.oversample = 3;
            auto q0 = std::chrono::steady_clock::now();
            auto resp = idx->search(req);
            double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - q0).count();
            lats.push_back(ms);
            if (!resp.hits.empty() && resp.hits[0].id == ("doc_" + std::to_string(sample_ids[q]))) {
                ++hits1;
            }
        }
        double total_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - b0).count();
        std::cout << label << ": " << (static_cast<double>(sample_vecs.size()) / total_s)
                  << " QPS | p50=" << percentile(lats, 50)
                  << " ms | p99=" << percentile(lats, 99)
                  << " ms | Top-1 Recall=" << (100.0 * static_cast<double>(hits1) / static_cast<double>(sample_vecs.size())) << "%\n";
    };

    run_vec_bench("HNSW SQ8 + Exact Rescore", QuantMode::SQ8);
    run_vec_bench("HNSW RaBitQ-1bit + Exact Rescore", QuantMode::RaBitQ1);
    run_vec_bench("HNSW RaBitQ-4bit + Exact Rescore", QuantMode::RaBitQ4);

    // 3. Full Hybrid (BM25 + RaBitQ4 + DBSF + Facets + Tenant Filter)
    {
        std::vector<double> lats;
        lats.reserve(sample_vecs.size());
        auto b0 = std::chrono::steady_clock::now();
        for (size_t q = 0; q < sample_vecs.size(); ++q) {
            SearchRequest req;
            req.query = std::string(vocab[q % V]) + " " + vocab[(q * 7 + 3) % V];
            req.vector = sample_vecs[q];
            req.top_k = 10;
            req.fusion = FusionMode::DBSF;
            req.quant_mode = QuantMode::RaBitQ4;
            req.recall_target = 0.95f;
            req.patience = 16;
            req.facet_fields = {"category"};
            auto q0 = std::chrono::steady_clock::now();
            auto resp = idx->search(req);
            double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - q0).count();
            lats.push_back(ms);
            if (resp.hits.empty() || resp.facets.empty()) { std::cerr << "Hybrid failed\n"; return 1; }
        }
        double total_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - b0).count();
        std::cout << "Full Hybrid (BM25+RaBitQ4+DBSF+Ada-ef+Facets): "
                  << (static_cast<double>(sample_vecs.size()) / total_s)
                  << " QPS | p50=" << percentile(lats, 50)
                  << " ms | p99=" << percentile(lats, 99) << " ms\n";
    }

    std::filesystem::remove_all(tmp_dir, ec);
    return 0;
}
