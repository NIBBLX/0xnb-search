#include <chrono>
#include <cstdio>
#include <random>
#include <string>
#include <vector>

#include "oxnb/search/engine.hpp"

using namespace oxnb::search;

int main() {
    SearchEngine eng;
    std::string err;
    eng.create_index("bench", AnalyzerMode::IndianAddress, err);
    auto idx = eng.get_index("bench");

    constexpr size_t N = 5000;
    constexpr size_t DIM = 64;
    std::mt19937 rng(42);
    std::uniform_real_distribution<float> dist(-1.0f, 1.0f);

    const char* hubs[] = {"Ranchi", "Jamshedpur", "Dhanbad", "Bokaro"};
    auto t0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < N; ++i) {
        std::vector<float> v(DIM);
        for (auto& x : v) x = dist(rng);
        GeoPoint g{23.30 + (i % 100) * 0.001, 85.25 + (i % 100) * 0.001, true};
        std::string text = std::string("Parcel AWB") + std::to_string(100000 + i) +
                           " Lalpur Chowk near Hari Om Tower " + hubs[i % 4];
        idx->upsert("doc_" + std::to_string(i), text, &v, &g,
                    {{"hub", hubs[i % 4]}, {"status", (i % 2 == 0) ? "FREE" : "BUSY"}},
                    {{"rating", 4.0 + (i % 10) * 0.1}, {"load", static_cast<double>(i % 5)}},
                    JsonValue(static_cast<int64_t>(i)), err);
    }
    double ingest_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();

#if defined(__AVX2__)
    const char* simd = "AVX2";
#else
    const char* simd = "Scalar";
#endif
    std::printf("=== 0xNB-Search v1.5.0 Embedded Benchmark (%s, N=%zu, dim=%zu) ===\n", simd, N, DIM);
    std::printf("  Hybrid Ingest (BM25 + HNSW/SQ8 + Geo): %8.0f docs/sec (%.2fs)\n", N / ingest_s, ingest_s);

    // 1. BM25 Block-Max WAND
    SearchRequest q_bm25;
    q_bm25.query = "lalpur ranchi awb102500";
    q_bm25.top_k = 10;
    auto t1 = std::chrono::steady_clock::now();
    for (int i = 0; i < 2000; ++i) {
        auto r = idx->search(q_bm25);
        (void)r;
    }
    double bm25_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t1).count();
    std::printf("  BM25 Block-Max WAND QPS              : %8.0f QPS (%.3f ms/q)\n", 2000.0 / bm25_s, bm25_s * 1000.0 / 2000.0);

    // 2. HNSW SQ8 + Exact Rescore
    SearchRequest q_vec;
    q_vec.vector.assign(DIM, 0.25f);
    q_vec.top_k = 10;
    q_vec.use_sq8 = true;
    auto t2 = std::chrono::steady_clock::now();
    for (int i = 0; i < 1000; ++i) {
        auto r = idx->search(q_vec);
        (void)r;
    }
    double vec_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t2).count();
    std::printf("  HNSW SQ8 + Exact Rescore QPS         : %8.0f QPS (%.3f ms/q)\n", 1000.0 / vec_s, vec_s * 1000.0 / 1000.0);

    // 3. Full Hybrid + Geo-Radius + Dispatch Boosts + Facets
    SearchRequest q_hyb;
    q_hyb.query = "lalpr chwk";
    q_hyb.typos = 1;
    q_hyb.vector.assign(DIM, 0.25f);
    q_hyb.eq_filters["hub"] = "Ranchi";
    q_hyb.eq_filters["status"] = "FREE";
    q_hyb.has_geo_radius = true;
    q_hyb.geo_lat = 23.35;
    q_hyb.geo_lon = 85.30;
    q_hyb.geo_radius_km = 5.0;
    q_hyb.facet_fields = {"hub", "status"};
    q_hyb.num_boosts["rating"] = 1.0;
    q_hyb.top_k = 10;
    auto t3 = std::chrono::steady_clock::now();
    for (int i = 0; i < 500; ++i) {
        auto r = idx->search(q_hyb);
        (void)r;
    }
    double hyb_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t3).count();
    std::printf("  Full Hybrid + Fuzzy + Geo + Facets   : %8.0f QPS (%.3f ms/q)\n", 500.0 / hyb_s, hyb_s * 1000.0 / 500.0);
    return 0;
}
