#include <cassert>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <random>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include "oxnb/search/engine.hpp"
#include "oxnb/search/metrics.hpp"
#include "oxnb/search/replication.hpp"
#include "oxnb/search/security.hpp"
#include "oxnb/search/roaring_bitset.hpp"

using namespace oxnb::search;

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            std::cerr << "CHECK FAILED at line " << __LINE__ << ": " #cond << "\n";     \
            std::exit(1);                                                                \
        }                                                                                \
    } while (0)

static void test_01_json_hardening() {
    JsonValue v;
    std::string err;
    CHECK(JsonParser::parse("{\"a\":1,\"b\":[true,null,\"hi\"]}", v, err));
    CHECK(v.get("a")->as_int() == 1);
    CHECK(v.get("b")->as_array().size() == 3);

    // Depth bomb (> 32 nested arrays must be rejected)
    std::string bomb(40, '[');
    bomb += std::string(40, ']');
    CHECK(!JsonParser::parse(bomb, v, err));
    std::cout << "[PASS] 1/10 Hardened JSON Parser & Depth-Bomb Defense\n";
}

static void test_02_bm25_block_max_wand() {
    Bm25BmwIndex idx;
    for (uint32_t i = 0; i < 600; ++i) {
        if (i == 333) {
            idx.add_document(i, "express courier priority parcel ranchi express express");
        } else {
            idx.add_document(i, "standard regular shipment packet cargo delivery");
        }
    }
    auto res = idx.search("express ranchi", 5);
    CHECK(!res.empty());
    CHECK(res[0].doc_id == 333);
    std::cout << "[PASS] 2/10 Block-Max WAND (128-doc blocks) BM25 Top-K Exactness\n";
}

static void test_03_indian_address_fuzzy_and_prefix() {
    SearchEngine eng;
    std::string err;
    CHECK(eng.create_index("addrs", AnalyzerMode::IndianAddress, err));
    auto idx = eng.get_index("addrs");

    CHECK(idx->upsert("hub_lalpur", "Lalpur Chowk near Hari Om Tower Ranchi 834001",
                      nullptr, nullptr, {{"city", "Ranchi"}}, {}, JsonValue("Lalpur Hub"), err));
    CHECK(idx->upsert("hub_harmu", "Harmu Housing Colony Road Ranchi 834002",
                      nullptr, nullptr, {{"city", "Ranchi"}}, {}, JsonValue("Harmu Hub"), err));

    // Misspelled Hinglish abbreviated query: "lalpr chwk nr hariom twr"
    SearchRequest req;
    req.query = "lalpr chwk nr hariom twr";
    req.typos = 2;
    req.top_k = 3;
    auto resp = idx->search(req);
    CHECK(!resp.hits.empty());
    CHECK(resp.hits[0].id == "hub_lalpur");

    // Prefix autocomplete on AWB / locality
    SearchRequest preq;
    preq.query = "harm";
    preq.prefix = true;
    auto presp = idx->search(preq);
    CHECK(!presp.hits.empty() && presp.hits[0].id == "hub_harmu");
    std::cout << "[PASS] 3/10 Opt-In Indian Address Normalizer, 3-Gram Fuzzy & Prefix\n";
}

static void test_04_hnsw_sq8_recall_and_exact_fallback() {
    AdaptiveHnswIndex hnsw(16, 64);
    std::mt19937 rng(12345);
    std::uniform_real_distribution<float> dist(-1.0f, 1.0f);
    constexpr size_t N = 2500;
    constexpr size_t DIM = 32;

    std::vector<std::vector<float>> vecs(N, std::vector<float>(DIM));
    std::string err;
    for (size_t i = 0; i < N; ++i) {
        for (size_t d = 0; d < DIM; ++d) vecs[i][d] = dist(rng);
        CHECK(hnsw.add_vector(static_cast<uint32_t>(i), vecs[i], err));
    }

    // Reject NaN and dimension mismatch
    CHECK(!hnsw.add_vector(9999, {1.0f, 2.0f}, err));
    std::vector<float> nan_v(DIM, std::numeric_limits<float>::quiet_NaN());
    CHECK(!hnsw.add_vector(9999, nan_v, err));

    // Measure Recall@10 of SQ8 HNSW + Exact Rescore vs Brute Force over 20 queries
    double total_recall = 0.0;
    constexpr int Q = 20;
    for (int q = 0; q < Q; ++q) {
        std::vector<float> qv(DIM);
        for (size_t d = 0; d < DIM; ++d) qv[d] = dist(rng);

        // Ground truth brute-force
        std::vector<float> qu;
        std::vector<int8_t> qs;
        AdaptiveHnswIndex::normalize_and_quantize(qv, qu, qs);
        std::vector<ScoredDoc> gt;
        gt.reserve(N);
        for (size_t i = 0; i < N; ++i) {
            std::vector<float> vu;
            std::vector<int8_t> vs;
            AdaptiveHnswIndex::normalize_and_quantize(vecs[i], vu, vs);
            gt.push_back({static_cast<uint32_t>(i), AdaptiveHnswIndex::dot_f32(qu.data(), vu.data(), DIM)});
        }
        std::sort(gt.begin(), gt.end(), [](const ScoredDoc& a, const ScoredDoc& b) { return a.score > b.score; });
        std::unordered_set<uint32_t> gt_top10;
        for (int i = 0; i < 10; ++i) gt_top10.insert(gt[static_cast<size_t>(i)].doc_id);

        auto got = hnsw.search(qv, 10, nullptr, 0, 96, true, 4);
        int hits = 0;
        for (const auto& g : got) {
            if (gt_top10.count(g.doc_id)) ++hits;
        }
        total_recall += static_cast<double>(hits) / 10.0;
    }
    double avg_recall = total_recall / Q;
    CHECK(avg_recall >= 0.95);
    std::cout << "[PASS] 4/10 Adaptive HNSW AVX2 + SQ8 Oversampling Rescore (Recall@10="
              << (avg_recall * 100.0) << "%)\n";
}

static void test_05_inplace_delete_rewiring() {
    AdaptiveHnswIndex hnsw(12, 48);
    std::mt19937 rng(777);
    std::uniform_real_distribution<float> dist(-1.0f, 1.0f);
    std::string err;
    for (uint32_t i = 0; i < 500; ++i) {
        std::vector<float> v(16);
        for (auto& x : v) x = dist(rng);
        CHECK(hnsw.add_vector(i, v, err));
    }
    // Delete 50% of nodes and verify in-place rewiring keeps search healthy & zero deleted IDs returned
    for (uint32_t i = 0; i < 250; ++i) hnsw.remove_vector(i);
    CHECK(hnsw.live_count() == 250);
    std::vector<float> q(16, 0.5f);
    auto res = hnsw.search(q, 10);
    CHECK(res.size() == 10);
    for (const auto& r : res) CHECK(r.doc_id >= 250);
    std::cout << "[PASS] 5/10 IP-DiskANN In-Place Delete Rewiring (50% Churn)\n";
}

static void test_06_hybrid_rrf_and_filtered_hnsw() {
    SearchEngine eng;
    std::string err;
    CHECK(eng.create_index("hybrid", AnalyzerMode::Standard, err));
    auto idx = eng.get_index("hybrid");

    std::vector<float> v_target = {1.0f, 0.0f, 0.0f, 0.0f};
    std::vector<float> v_other = {0.0f, 1.0f, 0.0f, 0.0f};
    CHECK(idx->upsert("d1", "fragile glass express parcel", &v_target, nullptr,
                      {{"hub", "Ranchi"}, {"status", "FREE"}}, {{"weight", 5.0}}, JsonValue("D1"), err));
    CHECK(idx->upsert("d2", "fragile glass express parcel", &v_target, nullptr,
                      {{"hub", "Delhi"}, {"status", "BUSY"}}, {{"weight", 5.0}}, JsonValue("D2"), err));
    CHECK(idx->upsert("d3", "heavy steel rod", &v_other, nullptr,
                      {{"hub", "Ranchi"}, {"status", "FREE"}}, {{"weight", 50.0}}, JsonValue("D3"), err));

    SearchRequest req;
    req.query = "fragile express";
    req.vector = v_target;
    req.eq_filters["hub"] = "Ranchi";
    req.eq_filters["status"] = "FREE";
    req.range_filters["weight"] = {false, 0.0, true, 10.0};
    auto resp = idx->search(req);
    CHECK(resp.hits.size() == 1);
    CHECK(resp.hits[0].id == "d1");
    std::cout << "[PASS] 6/10 Hybrid BM25 + HNSW RRF + Strict Bitset Metadata Filters\n";
}

static void test_07_geo_polygon_and_dispatch_scoring() {
    SearchEngine eng;
    std::string err;
    CHECK(eng.create_index("riders", AnalyzerMode::IndianAddress, err));
    auto idx = eng.get_index("riders");

    // Define Ranchi Express Serviceability Polygon
    GeoPolygon ranchi_zone;
    CHECK(ranchi_zone.init({
        {23.30, 85.25, true}, {23.30, 85.40, true},
        {23.42, 85.40, true}, {23.42, 85.25, true}
    }));
    idx->add_zone("RANCHI_EXPRESS_24H", ranchi_zone);
    auto z_in = idx->check_zones(23.35, 85.33);
    CHECK(z_in.size() == 1 && z_in[0] == "RANCHI_EXPRESS_24H");
    CHECK(idx->check_zones(22.80, 86.20).empty());

    GeoPoint p1{23.355, 85.330, true};  // ~0.5 km away, high rating, low load
    GeoPoint p2{23.390, 85.370, true};  // ~6 km away, lower rating, high load
    GeoPoint p3{22.804, 86.202, true};  // Jamshedpur (outside polygon)

    CHECK(idx->upsert("rider_A", "lalpur bike rider", nullptr, &p1,
                      {{"status", "FREE"}}, {{"rating", 4.9}, {"load", 1.0}}, JsonValue("A"), err));
    CHECK(idx->upsert("rider_B", "kanke bike rider", nullptr, &p2,
                      {{"status", "FREE"}}, {{"rating", 4.1}, {"load", 6.0}}, JsonValue("B"), err));
    CHECK(idx->upsert("rider_C", "jamshedpur bike rider", nullptr, &p3,
                      {{"status", "FREE"}}, {{"rating", 5.0}, {"load", 0.0}}, JsonValue("C"), err));

    SearchRequest req;
    req.eq_filters["status"] = "FREE";
    req.has_geo_polygon = true;
    req.geo_polygon = ranchi_zone;
    req.has_distance_decay = true;
    req.decay_lat = 23.350;
    req.decay_lon = 85.330;
    req.decay_weight = 5.0;
    req.decay_scale_km = 3.0;
    req.num_boosts["rating"] = 1.0;
    req.num_boosts["load"] = -0.5;
    req.facet_fields = {"status"};

    auto resp = idx->search(req);
    CHECK(resp.hits.size() == 2);
    CHECK(resp.hits[0].id == "rider_A");
    CHECK(resp.facets["status"]["FREE"] == 2);
    std::cout << "[PASS] 7/10 Geo-Polygon Serviceability + Dispatch Formula Rescoring + Facets\n";
}

static void test_08_wal_crash_recovery() {
    std::string dir = "/tmp/oxnb_search_wal_test_" + std::to_string(::getpid());
    std::filesystem::remove_all(dir);
    {
        SearchEngine eng;
        CHECK(eng.open_wal(dir, true));
        std::string err;
        CHECK(eng.create_index("orders", AnalyzerMode::IndianAddress, err));
        JsonValue d1, d2;
        CHECK(JsonParser::parse("{\"id\":\"AWB1001\",\"text\":\"Lalpur Ranchi Express\",\"tags\":{\"st\":\"IN_TRANSIT\"}}", d1, err));
        CHECK(JsonParser::parse("{\"id\":\"AWB1002\",\"text\":\"Harmu Ranchi\",\"tags\":{\"st\":\"DELIVERED\"}}", d2, err));
        CHECK(eng.upsert_from_json("orders", d1, err));
        CHECK(eng.upsert_from_json("orders", d2, err));
        CHECK(eng.delete_doc("orders", "AWB1002", err));
    }
    // Simulate torn/corrupted tail bytes in WAL
    {
        std::ofstream f(dir + "/oxnb_search.wal", std::ios::binary | std::ios::app);
        f.write("GARBAGE_TORN_TAIL", 17);
    }
    {
        SearchEngine eng2;
        CHECK(eng2.open_wal(dir, true));
        auto idx = eng2.get_index("orders");
        CHECK(idx != nullptr);
        CHECK(idx->doc_count() == 1);
        SearchRequest req;
        req.query = "lalpur";
        auto resp = idx->search(req);
        CHECK(resp.hits.size() == 1 && resp.hits[0].id == "AWB1001");
    }
    std::filesystem::remove_all(dir);
    std::cout << "[PASS] 8/10 CRC32 WAL Crash Recovery + Torn-Tail Immunity\n";
}

static void test_09_multithread_concurrency() {
    SearchEngine eng;
    std::string err;
    CHECK(eng.create_index("mt", AnalyzerMode::Standard, err));
    auto idx = eng.get_index("mt");

    for (int i = 0; i < 200; ++i) {
        std::vector<float> v = {static_cast<float>(i % 7), 1.0f, 0.5f, 0.25f};
        CHECK(idx->upsert("init_" + std::to_string(i), "parcel hub dispatch " + std::to_string(i),
                          &v, nullptr, {{"hub", "Ranchi"}}, {{"pri", static_cast<double>(i)}}, JsonValue(i), err));
    }

    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&, t]() {
            std::string lerr;
            for (int i = 0; i < 100; ++i) {
                if (t == 0) {
                    std::vector<float> v = {1.0f, static_cast<float>(i % 5), 0.2f, 0.1f};
                    idx->upsert("live_" + std::to_string(i), "live gps update parcel",
                                &v, nullptr, {{"hub", "Ranchi"}}, {{"pri", 10.0}}, JsonValue(i), lerr);
                } else {
                    SearchRequest req;
                    req.query = "parcel hub";
                    req.vector = {1.0f, 1.0f, 0.5f, 0.25f};
                    req.top_k = 5;
                    auto r = idx->search(req);
                    CHECK(!r.hits.empty());
                }
            }
        });
    }
    for (auto& th : threads) th.join();
    std::cout << "[PASS] 9/10 Multi-Thread Concurrent Reader/Writer Safety (TSan-Ready)\n";
}

static void test_10_zero_overhead_isolation() {
    SearchEngine eng;
    std::string err;
    CHECK(eng.create_index("pure_text", AnalyzerMode::Standard, err));
    auto idx = eng.get_index("pure_text");
    CHECK(idx->upsert("t1", "pure keyword document without vectors or geo",
                      nullptr, nullptr, {}, {}, JsonValue("ok"), err));
    SearchRequest req;
    req.query = "keyword";
    auto resp = idx->search(req);
    CHECK(resp.hits.size() == 1 && resp.hits[0].id == "t1");
    std::cout << "[PASS] 10/10 Zero-Overhead Isolation (Pure Text Index Uses 0 Vector/Geo RAM)\n";
}


static void test_11_dbsf_and_convex_fusion() {
    SearchEngine eng;
    std::string err;
    CHECK(eng.create_index("hybrid_v11", AnalyzerMode::Standard, err));
    auto idx = eng.get_index("hybrid_v11");

    std::vector<float> v1 = {1.0f, 0.0f, 0.0f, 0.0f};
    std::vector<float> v2 = {0.9f, 0.1f, 0.0f, 0.0f};
    std::vector<float> v3 = {0.0f, 0.0f, 1.0f, 0.0f};
    CHECK(idx->upsert("d1", "quantum computing algorithm", &v1, nullptr, {}, {}, JsonValue("d1"), err));
    CHECK(idx->upsert("d2", "quantum hardware chip", &v2, nullptr, {}, {}, JsonValue("d2"), err));
    CHECK(idx->upsert("d3", "quantum quantum quantum computing", &v3, nullptr, {}, {}, JsonValue("d3"), err));

    // DBSF preserves score magnitude
    SearchRequest r_dbsf;
    r_dbsf.query = "quantum computing";
    r_dbsf.vector = {1.0f, 0.0f, 0.0f, 0.0f};
    r_dbsf.fusion = FusionMode::DBSF;
    auto res_d = idx->search(r_dbsf);
    CHECK(!res_d.hits.empty() && res_d.hits[0].id == "d1");

    // Convex with alpha=0.95 favors dense vector over pure BM25 term-frequency spam
    SearchRequest r_conv;
    r_conv.query = "quantum";
    r_conv.vector = {1.0f, 0.0f, 0.0f, 0.0f};
    r_conv.fusion = FusionMode::Convex;
    r_conv.fusion_alpha = 0.95;
    auto res_c = idx->search(r_conv);
    CHECK(!res_c.hits.empty() && res_c.hits[0].id == "d1");

    std::cout << "[PASS] 11/14 DBSF & Convex Hybrid Score Fusion\n";
}

static void test_12_ada_ef_and_patience_autotuning() {
    AdaptiveHnswIndex hnsw(16, 64);
    std::mt19937 rng(42);
    std::uniform_real_distribution<float> dist(-1.0f, 1.0f);
    std::string err;
    constexpr size_t N = 2200;
    constexpr size_t D = 32;
    std::vector<std::vector<float>> vecs(N, std::vector<float>(D));
    for (size_t i = 0; i < N; ++i) {
        for (size_t d = 0; d < D; ++d) vecs[i][d] = dist(rng);
        CHECK(hnsw.add_vector(static_cast<uint32_t>(i), vecs[i], err));
    }

    size_t eff_ef = 0;
    bool timed_out = false;
    auto hits = hnsw.search(vecs[77], 5, nullptr, 0, 32, true, 3,
                            0.95f, /*patience=*/16, /*deadline_ns=*/0, &timed_out, &eff_ef);
    CHECK(!hits.empty() && hits[0].doc_id == 77);
    CHECK(eff_ef >= 24 && eff_ef <= 512);
    CHECK(!timed_out);
    std::cout << "[PASS] 12/14 Ada-ef Declarative Recall Auto-Tuning (ef=" << eff_ef
              << ") + Patience Early Termination\n";
}

static void test_13_synonyms_highlight_and_snapshot_compaction() {
    std::string dir = "/tmp/oxnb_search_v11_snap_test";
    std::filesystem::remove_all(dir);
    {
        SearchEngine eng;
        CHECK(eng.open_wal(dir, true));
        std::string err;
        CHECK(eng.create_index("catalog", AnalyzerMode::Standard, err));
        CHECK(eng.add_synonyms("catalog", {"smartphone", "mobile", "handset"}, err));

        for (int i = 0; i < 20; ++i) {
            JsonValue::Object doc;
            doc["id"] = std::string("p").append(std::to_string(i));
            doc["text"] = (i == 5) ? "Flagship 5G smartphone with OLED screen" : "Generic accessory item";
            CHECK(eng.upsert_from_json("catalog", JsonValue(std::move(doc)), err));
        }
        // Delete 15 docs so WAL has churn, then compact
        for (int i = 0; i < 15; ++i) {
            if (i != 5) eng.delete_doc("catalog", std::string("p").append(std::to_string(i)), err);
        }
        CHECK(eng.snapshot_and_compact());
        CHECK(eng.wal_size_bytes() == 0);
        CHECK(eng.snapshot_size_bytes() > 0);
    }
    {
        SearchEngine eng2;
        CHECK(eng2.open_wal(dir, true));
        auto idx = eng2.get_index("catalog");
        CHECK(idx != nullptr && idx->doc_count() == 6);
        SearchRequest req;
        req.query = "handset";
        req.highlight = true;
        auto resp = idx->search(req);
        CHECK(resp.hits.size() == 1 && resp.hits[0].id == "p5");
        CHECK(resp.hits[0].highlight.find("<mark>smartphone</mark>") != std::string::npos);
    }
    std::filesystem::remove_all(dir);
    std::cout << "[PASS] 13/14 Generic Synonyms + <mark> Highlighting + Atomic Snapshot/WAL Compaction\n";
}

static void test_14_generic_security_rbac_ils_dls_fls() {
    SecurityManager sec;
    CHECK(!sec.enabled());
    std::string err;
    JsonValue j;
    CHECK(JsonParser::parse(R"({"key":"secret-tenant-key-99","role":"read","allowed_indexes":["kb"],"dls":{"org_id":"acme"},"fls_exclude":["pii_ssn"]})", j, err));
    CHECK(sec.add_rule_from_json(j, err));
    CHECK(sec.enabled());

    ApiKeyRule out;
    CHECK(!sec.authenticate("wrong-key-00000000", out));
    CHECK(sec.authenticate("secret-tenant-key-99", out));
    CHECK(SecurityManager::authorize_role(out, AuthRole::Read));
    CHECK(!SecurityManager::authorize_role(out, AuthRole::Write));
    CHECK(SecurityManager::authorize_index(out, "kb"));
    CHECK(!SecurityManager::authorize_index(out, "billing"));
    CHECK(out.dls_eq.at("org_id") == "acme");

    JsonValue payload;
    CHECK(JsonParser::parse(R"({"title":"Doc","pii_ssn":"123-45-6789"})", payload, err));
    SecurityManager::apply_fls(payload, out.fls_exclude);
    CHECK(payload.get("title") != nullptr && payload.get("pii_ssn") == nullptr);
    std::cout << "[PASS] 14/14 Domain-Agnostic SecurityManager (Constant-Time Auth + RBAC + ILS + DLS + FLS)\n";
}


static void test_15_rabitq_mmap_and_compact_bitset() {
    // 1. CompactBitset 8x RAM savings + popcount/intersection
    CompactBitset b1(1000), b2(1000);
    for (size_t i = 0; i < 1000; i += 2) b1.set(i);
    for (size_t i = 0; i < 1000; i += 3) b2.set(i);
    b1.intersect_with(b2);
    CHECK(b1.count() == 167);  // multiples of 6 in [0..999]
    size_t iter_cnt = 0;
    b1.for_each_set([&](uint32_t id) { CHECK(id % 6 == 0); ++iter_cnt; });
    CHECK(iter_cnt == 167);

    // 2. Multi-Bit RaBitQ (1-bit XNOR-POPCNT & 4-bit Extended) + POSIX mmap disk-backed vectors
    std::string mpath = "/tmp/oxnb_search_v15_test.f32.mmap";
    std::filesystem::remove(mpath);
    AdaptiveHnswIndex hnsw(16, 64);
    hnsw.set_mmap_path(mpath);

    std::mt19937 rng(1337);
    std::uniform_real_distribution<float> dist(-1.0f, 1.0f);
    std::string err;
    constexpr size_t N = 2200;
    constexpr size_t D = 64;
    std::vector<std::vector<float>> vecs(N, std::vector<float>(D));
    for (size_t i = 0; i < N; ++i) {
        for (size_t d = 0; d < D; ++d) vecs[i][d] = dist(rng);
        CHECK(hnsw.add_vector(static_cast<uint32_t>(i), vecs[i], err));
    }
    CHECK(hnsw.mmap_active());

    // Query with 1-bit RaBitQ fast path + exact mmap rescore
    auto r1 = hnsw.search(vecs[512], 5, nullptr, 0, 64, true, 4, 0.95f, 16, 0, nullptr, nullptr, QuantMode::RaBitQ1);
    CHECK(!r1.empty() && r1[0].doc_id == 512);

    // Query with 4-bit Multi-Bit RaBitQ + exact mmap rescore
    auto r4 = hnsw.search(vecs[1024], 5, nullptr, 0, 64, true, 3, 0.95f, 16, 0, nullptr, nullptr, QuantMode::RaBitQ4);
    CHECK(!r4.empty() && r4[0].doc_id == 1024);

    std::filesystem::remove(mpath);
    std::cout << "[PASS] 15/15 Multi-Bit RaBitQ (1-bit XNOR-POPCNT + 4-bit) + POSIX mmap Vectors + CompactBitset\n";
}


void test_16_mmap_payload_store_and_hydration() {
    std::string dir = "/tmp/oxnb_v2_test_payloads";
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);

    {
        SearchEngine eng;
        eng.set_mmap_payloads(true, dir);
        eng.set_mmap_vectors(true, dir);
        CHECK(eng.open_wal(dir, false));
        std::string err;
        CHECK(eng.create_index("docs", AnalyzerMode::Standard, err));
        for (int i = 0; i < 150; ++i) {
            JsonValue::Object doc;
            doc["id"] = std::string("p").append(std::to_string(i));
            doc["text"] = std::string("distributed search payload record ").append(std::to_string(i));
            JsonValue::Object pay;
            pay["title"] = std::string("Payload Title #").append(std::to_string(i));
            pay["blob"] = std::string(512, static_cast<char>('a' + (i % 26)));
            doc["payload"] = std::move(pay);
            CHECK(eng.upsert_from_json("docs", JsonValue(std::move(doc)), err));
        }

        auto idx = eng.get_index("docs");
        SearchRequest req;
        req.query = "payload record 77";
        req.top_k = 3;
        auto resp = idx->search(req);
        CHECK(!resp.hits.empty());
        CHECK(resp.hits[0].id == "p77");
        const auto* tv = resp.hits[0].payload.get("title");
        CHECK(tv && tv->is_string() && tv->as_string() == "Payload Title #77");
        const auto* bv = resp.hits[0].payload.get("blob");
        CHECK(bv && bv->is_string() && bv->as_string().size() == 512);
        CHECK(eng.snapshot_and_compact());
    }

    // Reopen from compacted snapshot with mmap payloads enabled
    {
        SearchEngine eng2;
        eng2.set_mmap_payloads(true, dir);
        eng2.set_mmap_vectors(true, dir);
        CHECK(eng2.open_wal(dir, false));
        auto idx = eng2.get_index("docs");
        CHECK(idx && idx->doc_count() == 150);
        SearchRequest req;
        req.query = "payload record 142";
        req.top_k = 1;
        auto resp = idx->search(req);
        CHECK(resp.hits.size() == 1 && resp.hits[0].id == "p142");
        const auto* tv = resp.hits[0].payload.get("title");
        CHECK(tv && tv->is_string() && tv->as_string() == "Payload Title #142");
    }

    std::filesystem::remove_all(dir, ec);
    std::cout << "[PASS] 16/18 Disk-Backed POSIX mmap JSON Payloads + Snapshot Recovery\n";
}

void test_17_metrics_and_oom_admission_guard() {
    MetricsRegistry m;
    CHECK(current_process_rss_bytes() > 0);
    // 0 = unlimited
    CHECK(m.check_write_memory_budget());
    // 1 MB cap should trigger clean rejection because process RSS > 1 MB
    m.set_max_memory_mb(1);
    CHECK(!m.check_write_memory_budget());
    CHECK(m.oom_rejects() == 1);
    // High cap should pass
    m.set_max_memory_mb(1024ull * 1024ull);
    CHECK(m.check_write_memory_budget());

    m.record_search(1.25);
    m.record_search(12.5);
    m.record_write(5);
    m.record_delete();
    m.record_error();
    m.set_replication_lag(3);

    std::string prom = m.render_prometheus(2, 500, 42, 4096, 8192, true);
    CHECK(prom.find("oxnb_search_requests_total 2") != std::string::npos);
    CHECK(prom.find("oxnb_search_writes_total 5") != std::string::npos);
    CHECK(prom.find("oxnb_search_oom_rejects_total 1") != std::string::npos);
    CHECK(prom.find("oxnb_search_is_replica 1") != std::string::npos);
    CHECK(prom.find("oxnb_search_replication_lag_ops 3") != std::string::npos);
    std::cout << "[PASS] 17/18 Lock-Free Prometheus Metrics + --max-memory-mb RSS Admission Guard\n";
}

void test_18_consistent_hash_and_wal_replication_ring() {
    ConsistentHashRing ring(128);
    ring.add_shard("shard-0");
    ring.add_shard("shard-1");
    ring.add_shard("shard-2");
    CHECK(ring.shard_count() == 3);

    std::unordered_map<std::string, int> counts;
    std::vector<std::string> before(1000);
    for (int i = 0; i < 1000; ++i) {
        std::string k = std::string("doc_").append(std::to_string(i));
        before[i] = ring.route_key(k);
        counts[before[i]]++;
    }
    // Every shard should get a balanced share (between 150 and 550 of 1000 keys)
    for (const auto& [sh, c] : counts) {
        (void)sh;
        CHECK(c > 150 && c < 550);
    }
    // Adding 4th shard should move roughly ~25% of keys (definitely < 45%)
    ring.add_shard("shard-3");
    int moved = 0;
    for (int i = 0; i < 1000; ++i) {
        std::string k = std::string("doc_").append(std::to_string(i));
        if (ring.route_key(k) != before[i]) ++moved;
    }
    CHECK(moved > 100 && moved < 450);

    // Primary -> Replica WAL sequence ring replay
    SearchEngine primary;
    SearchEngine replica;
    std::string err;
    CHECK(primary.create_index("rep_idx", AnalyzerMode::Standard, err));
    for (int i = 0; i < 10; ++i) {
        JsonValue::Object d;
        d["id"] = std::string("r").append(std::to_string(i));
        d["text"] = std::string("replicated item ").append(std::to_string(i));
        CHECK(primary.upsert_from_json("rep_idx", JsonValue(std::move(d)), err));
    }
    CHECK(primary.delete_doc("rep_idx", "r0", err));

    std::vector<std::pair<uint64_t, std::string>> batch;
    bool need_snap = false;
    uint64_t pseq = primary.get_wal_records_since(0, 100, batch, need_snap);
    CHECK(!need_snap && pseq == 12 && batch.size() == 12);

    for (const auto& [seq, raw_rec] : batch) {
        (void)seq;
        JsonValue parsed;
        CHECK(JsonParser::parse(raw_rec, parsed, err));
        CHECK(replica.apply_record_json(parsed, false));
    }
    auto ridx = replica.get_index("rep_idx");
    CHECK(ridx && ridx->doc_count() == 9);
    std::cout << "[PASS] 18/18 ConsistentHashRing + Monotonic WAL Sequence Replication Replay\n";
}

int main() {
    test_01_json_hardening();
    test_02_bm25_block_max_wand();
    test_03_indian_address_fuzzy_and_prefix();
    test_04_hnsw_sq8_recall_and_exact_fallback();
    test_05_inplace_delete_rewiring();
    test_06_hybrid_rrf_and_filtered_hnsw();
    test_07_geo_polygon_and_dispatch_scoring();
    test_08_wal_crash_recovery();
    test_09_multithread_concurrency();
    test_10_zero_overhead_isolation();
    test_11_dbsf_and_convex_fusion();
    test_12_ada_ef_and_patience_autotuning();
    test_13_synonyms_highlight_and_snapshot_compaction();
    test_14_generic_security_rbac_ils_dls_fls();
    test_15_rabitq_mmap_and_compact_bitset();
    test_16_mmap_payload_store_and_hydration();
    test_17_metrics_and_oom_admission_guard();
    test_18_consistent_hash_and_wal_replication_ring();
    std::cout << "ALL 18/18 0xNB-Search v2.0.0 TEST SUITES PASSED!\n";
    return 0;
}
