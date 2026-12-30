#pragma once
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "bm25_bmw.hpp"
#include "geo.hpp"
#include "hnsw_avx2.hpp"
#include "json.hpp"
#include "mmap_payloads.hpp"
#include "muvera.hpp"
#include "wal.hpp"

namespace oxnb::search {

enum class FusionMode : uint8_t {
    RRF = 0,     // Reciprocal Rank Fusion (k=60)
    DBSF = 1,    // Distribution-Based Score Fusion (mu +/- 3*sigma)
    Convex = 2   // Min-max normalized linear combination: alpha*dense + (1-alpha)*lexical
};

struct DocRecord {
    std::string ext_id;
    std::string text;
    GeoPoint geo;
    std::unordered_map<std::string, std::string> tags;
    std::unordered_map<std::string, double> nums;
    JsonValue payload;
    uint64_t payload_off = 0;
    uint32_t payload_len = 0;
    bool payload_on_disk = false;
    bool alive = false;
    std::unordered_map<std::string, float> sparse_vec;
    std::vector<std::vector<float>> multi_vecs;
    std::vector<float> muvera_fde;
};

struct SearchRequest {
    std::string query;
    std::vector<float> vector;
    size_t top_k = 10;
    int typos = 0;
    bool prefix = false;
    size_t ef_search = 64;
    bool use_sq8 = true;
    size_t oversample = 3;

    // Self-Tuning & Hybrid Fusion (v1.1.0, all opt-in)
    FusionMode fusion = FusionMode::RRF;
    double fusion_alpha = 0.5;   // Used by Convex fusion (dense weight in [0, 1])
    float recall_target = 0.0f;  // >0 enables Ada-ef dynamic efSearch (e.g. 0.95, 0.99)
    size_t patience = 0;         // >0 enables Patience-in-Proximity early termination
    uint32_t timeout_ms = 0;     // >0 enables hard query time-budget circuit breaker
    bool highlight = false;      // true emits <mark>...</mark> snippet per hit
    QuantMode quant_mode = QuantMode::SQ8;  // "sq8", "rabitq1", "rabitq4", "float32"

    // Structured filters (all opt-in; 0 overhead when empty)
    std::unordered_map<std::string, std::string> eq_filters;
    struct RangeFilter {
        bool has_gte = false;
        double gte = 0.0;
        bool has_lte = false;
        double lte = 0.0;
        bool has_gt = false;
        double gt = 0.0;
        bool has_lt = false;
        double lt = 0.0;
    };
    std::unordered_map<std::string, RangeFilter> range_filters;

    // Custom numeric sort ("field:asc" or "field:desc", missing values placed last)
    bool has_sort = false;
    std::string sort_field;
    bool sort_asc = true;

    // Geo filters (opt-in)
    bool has_geo_radius = false;
    double geo_lat = 0.0;
    double geo_lon = 0.0;
    double geo_radius_km = 0.0;

    bool has_geo_polygon = false;
    GeoPolygon geo_polygon;

    // Instant facets (opt-in)
    std::vector<std::string> facet_fields;

    // Custom ranking formula boosts (domain-agnostic, opt-in)
    bool has_distance_decay = false;
    double decay_lat = 0.0;
    double decay_lon = 0.0;
    double decay_weight = 0.0;
    double decay_scale_km = 5.0;
    std::unordered_map<std::string, double> num_boosts;  // score += num_field * weight

    // v4.0.0 AI-Frontier: Learned Sparse (SPLADE/BGE-M3), Google MUVERA Multi-Vector, Query Profiler
    std::unordered_map<std::string, float> sparse_vector;
    std::vector<std::vector<float>> multi_vectors;
    bool explain = false;
};

struct SearchHit {
    std::string id;
    double score = 0.0;
    double distance_km = -1.0;
    std::string highlight;
    JsonValue payload;
};

struct SearchResponse {
    std::vector<SearchHit> hits;
    size_t total_candidates = 0;
    size_t effective_ef = 0;
    bool timed_out = false;
    std::unordered_map<std::string, std::unordered_map<std::string, size_t>> facets;
    struct QueryProfile {
        bool enabled = false;
        double filter_us = 0.0;
        double bm25_us = 0.0;
        double sparse_us = 0.0;
        double hnsw_us = 0.0;
        double muvera_us = 0.0;
        double total_us = 0.0;
    } profile;
};

class SearchIndex {
public:
    explicit SearchIndex(std::string name, AnalyzerMode analyzer,
                         std::string mmap_path = "", std::string payload_mmap_path = "")
        : name_(std::move(name)),
          mmap_path_(std::move(mmap_path)),
          payload_mmap_path_(std::move(payload_mmap_path)) {
        bm25_.set_analyzer(analyzer);
    }

    const std::string& name() const { return name_; }
    AnalyzerMode analyzer() const { return bm25_.analyzer(); }

    void add_synonym_group(const std::vector<std::string>& terms) {
        std::vector<std::string> norm;
        for (const auto& t : terms) {
            auto toks = tokenize_text(t, bm25_.analyzer());
            for (auto& tok : toks) {
                if (!tok.empty()) norm.push_back(std::move(tok));
            }
        }
        std::sort(norm.begin(), norm.end());
        norm.erase(std::unique(norm.begin(), norm.end()), norm.end());
        if (norm.size() < 2) return;

        std::unique_lock<std::shared_mutex> lk(mtx_);
        synonym_groups_.push_back(norm);
        for (const auto& a : norm) {
            auto& syns = synonyms_[a];
            for (const auto& b : norm) {
                if (a != b && std::find(syns.begin(), syns.end(), b) == syns.end()) {
                    syns.push_back(b);
                }
            }
        }
    }

    bool upsert(const std::string& ext_id,
                std::string_view text,
                const std::vector<float>* vec,
                const GeoPoint* geo,
                const std::unordered_map<std::string, std::string>& tags,
                const std::unordered_map<std::string, double>& nums,
                JsonValue payload,
                std::string& err) {
        std::unique_lock<std::shared_mutex> lk(mtx_);
        uint32_t doc_id = 0;
        auto it = ext_to_int_.find(ext_id);
        if (it != ext_to_int_.end()) {
            doc_id = it->second;
            if (docs_[doc_id].alive) {
                bm25_.remove_document(doc_id);
                if (hnsw_) hnsw_->remove_vector(doc_id);
                --live_docs_;
            }
        } else {
            doc_id = static_cast<uint32_t>(docs_.size());
            docs_.emplace_back();
            ext_to_int_[ext_id] = doc_id;
        }

        if (vec && !vec->empty()) {
            if (!hnsw_) {
                hnsw_ = std::make_unique<AdaptiveHnswIndex>();
                if (!mmap_path_.empty()) hnsw_->set_mmap_path(mmap_path_);
            }
            if (!hnsw_->add_vector(doc_id, *vec, err)) {
                return false;
            }
        }

        DocRecord& rec = docs_[doc_id];
        rec.ext_id = ext_id;
        rec.text = std::string(text);
        rec.geo = (geo && geo->valid) ? *geo : GeoPoint{};
        rec.tags = tags;
        rec.nums = nums;
        if (!payload_mmap_path_.empty()) {
            if (!payload_store_) {
                payload_store_ = std::make_unique<MmapPayloadStore>();
                if (!payload_store_->open(payload_mmap_path_)) {
                    payload_store_.reset();
                }
            }
            if (payload_store_ && payload_store_->is_open()) {
                std::string raw = json_serialize(payload);
                uint64_t off = 0;
                uint32_t len = 0;
                if (payload_store_->append_payload(raw, off, len)) {
                    rec.payload = JsonValue{};
                    rec.payload_off = off;
                    rec.payload_len = len;
                    rec.payload_on_disk = true;
                } else {
                    rec.payload = std::move(payload);
                    rec.payload_on_disk = false;
                }
            } else {
                rec.payload = std::move(payload);
                rec.payload_on_disk = false;
            }
        } else {
            rec.payload = std::move(payload);
            rec.payload_on_disk = false;
        }
        rec.alive = true;
        ++live_docs_;

        if (!text.empty()) {
            bm25_.add_document(doc_id, text);
        }
        return true;
    }


    bool check_doc_dls(const std::string& ext_id,
                       const std::unordered_map<std::string, std::string>& dls_eq) const {
        if (dls_eq.empty()) return true;
        std::shared_lock<std::shared_mutex> lk(mtx_);
        auto it = ext_to_int_.find(ext_id);
        if (it == ext_to_int_.end()) return true;
        const auto& d = docs_[it->second];
        if (!d.alive) return true;
        for (const auto& [dk, dv] : dls_eq) {
            auto tit = d.tags.find(dk);
            if (tit == d.tags.end() || tit->second != dv) return false;
        }
        return true;
    }

    // v4.0.0: Attach optional Learned Sparse (SPLADE) and/or Google MUVERA Multi-Vectors
    bool set_doc_ai_vectors(const std::string& ext_id,
                            const std::unordered_map<std::string, float>* sparse,
                            const std::vector<std::vector<float>>* multi,
                            std::string& err) {
        std::unique_lock<std::shared_mutex> lk(mtx_);
        auto it = ext_to_int_.find(ext_id);
        if (it == ext_to_int_.end()) {
            err = "Document not found for AI vector attach";
            return false;
        }
        uint32_t doc_id = it->second;
        auto& rec = docs_[doc_id];

        if (sparse != nullptr) {
            for (const auto& [term, _] : rec.sparse_vec) {
                auto pit = sparse_postings_.find(term);
                if (pit != sparse_postings_.end()) {
                    auto& pl = pit->second;
                    pl.erase(std::remove_if(pl.begin(), pl.end(),
                                            [doc_id](const auto& kv) { return kv.first == doc_id; }),
                             pl.end());
                }
            }
            rec.sparse_vec = *sparse;
            for (const auto& [term, w] : rec.sparse_vec) {
                if (!std::isfinite(w) || w == 0.0f) continue;
                sparse_postings_[term].emplace_back(doc_id, w);
            }
        }

        if (multi != nullptr && !multi->empty()) {
            size_t dim = (*multi)[0].size();
            if (dim == 0 || dim > AdaptiveHnswIndex::MAX_DIMS) {
                err = "Invalid multi_vectors token dimension";
                return false;
            }
            for (const auto& tv : *multi) {
                if (tv.size() != dim) {
                    err = "All multi_vectors tokens must share the same dimension";
                    return false;
                }
                for (float v : tv) {
                    if (!std::isfinite(v)) {
                        err = "Non-finite float rejected in multi_vectors";
                        return false;
                    }
                }
            }
            if (!muvera_) {
                muvera_ = std::make_unique<MuveraEncoder>(dim);
            } else if (muvera_->token_dim() != dim) {
                err = "multi_vectors dimension mismatch with existing index";
                return false;
            }
            rec.multi_vecs = *multi;
            rec.muvera_fde = muvera_->encode_document(rec.multi_vecs);
        }
        return true;
    }

    bool remove(const std::string& ext_id) {
        std::unique_lock<std::shared_mutex> lk(mtx_);
        auto it = ext_to_int_.find(ext_id);
        if (it == ext_to_int_.end()) return false;
        uint32_t doc_id = it->second;
        if (!docs_[doc_id].alive) return false;
        docs_[doc_id].alive = false;
        bm25_.remove_document(doc_id);
        if (hnsw_) hnsw_->remove_vector(doc_id);
        if (live_docs_ > 0) --live_docs_;
        return true;
    }

    bool add_zone(const std::string& zone_id, GeoPolygon poly) {
        std::unique_lock<std::shared_mutex> lk(mtx_);
        zones_[zone_id] = std::move(poly);
        return true;
    }

    std::vector<std::string> check_zones(double lat, double lon) const {
        std::shared_lock<std::shared_mutex> lk(mtx_);
        std::vector<std::string> matched;
        for (const auto& [zid, poly] : zones_) {
            if (poly.contains(lat, lon)) matched.push_back(zid);
        }
        std::sort(matched.begin(), matched.end());
        return matched;
    }

    size_t doc_count() const {
        std::shared_lock<std::shared_mutex> lk(mtx_);
        return live_docs_;
    }

    // Export all live state as WAL-compatible JSON records for atomic compaction
    void export_snapshot_records(std::vector<std::string>& out) const {
        std::shared_lock<std::shared_mutex> lk(mtx_);
        {
            JsonValue::Object rec;
            rec["op"] = "create_index";
            rec["index"] = name_;
            rec["analyzer"] = (bm25_.analyzer() == AnalyzerMode::IndianAddress) ? "indian_address" : (bm25_.analyzer() == AnalyzerMode::EnglishStem ? "english_stem" : "standard");
            out.push_back(json_serialize(JsonValue(std::move(rec))));
        }
        for (const auto& grp : synonym_groups_) {
            JsonValue::Object rec;
            rec["op"] = "synonyms";
            rec["index"] = name_;
            JsonValue::Array arr;
            for (const auto& t : grp) arr.emplace_back(t);
            rec["terms"] = std::move(arr);
            out.push_back(json_serialize(JsonValue(std::move(rec))));
        }
        for (const auto& [zid, poly] : zones_) {
            JsonValue::Object rec;
            rec["op"] = "add_zone";
            rec["index"] = name_;
            rec["zone_id"] = zid;
            JsonValue::Array pts;
            for (const auto& p : poly.vertices) {
                JsonValue::Array pt;
                pt.reserve(2);
                pt.emplace_back(p.lat);
                pt.emplace_back(p.lon);
                pts.emplace_back(std::move(pt));
            }
            rec["polygon"] = std::move(pts);
            out.push_back(json_serialize(JsonValue(std::move(rec))));
        }
        for (uint32_t id = 0; id < docs_.size(); ++id) {
            const auto& d = docs_[id];
            if (!d.alive) continue;
            JsonValue::Object doc;
            doc["id"] = d.ext_id;
            if (!d.text.empty()) doc["text"] = d.text;
            if (hnsw_) {
                if (const float* v = hnsw_->get_f32_ptr(id)) {
                    JsonValue::Array va;
                    va.reserve(hnsw_->dims());
                    for (size_t di = 0; di < hnsw_->dims(); ++di) va.emplace_back(static_cast<double>(v[di]));
                    doc["vector"] = std::move(va);
                }
            }
            if (d.geo.valid) {
                JsonValue::Object go;
                go["lat"] = d.geo.lat;
                go["lon"] = d.geo.lon;
                doc["geo"] = std::move(go);
            }
            if (!d.tags.empty()) {
                JsonValue::Object to;
                for (const auto& [k, v] : d.tags) to[k] = v;
                doc["tags"] = std::move(to);
            }
            if (!d.nums.empty()) {
                JsonValue::Object no;
                for (const auto& [k, v] : d.nums) no[k] = v;
                doc["nums"] = std::move(no);
            }
            doc["payload"] = load_payload_unlocked(d);

            JsonValue::Object rec;
            rec["op"] = "upsert";
            rec["index"] = name_;
            rec["doc"] = std::move(doc);
            out.push_back(json_serialize(JsonValue(std::move(rec))));
        }
    }

    SearchResponse search(const SearchRequest& req) const {
        std::shared_lock<std::shared_mutex> lk(mtx_);
        SearchResponse resp;
        const int64_t t_start_ns = req.explain ? steady_now_ns() : 0;
        resp.profile.enabled = req.explain;
        if (live_docs_ == 0 || req.top_k == 0) return resp;

        const int64_t deadline_ns = (req.timeout_ms > 0)
                                        ? (steady_now_ns() + static_cast<int64_t>(req.timeout_ms) * 1000000LL)
                                        : 0;

        const bool has_filters = !req.eq_filters.empty() || !req.range_filters.empty() ||
                                 req.has_geo_radius || req.has_geo_polygon;
        CompactBitset allowed;
        size_t allowed_cnt = live_docs_;

        if (has_filters || !req.facet_fields.empty()) {
            allowed.resize(docs_.size(), false);
            allowed_cnt = 0;
            for (uint32_t id = 0; id < docs_.size(); ++id) {
                if (deadline_ns > 0 && (id & 511u) == 0 && steady_now_ns() >= deadline_ns) {
                    resp.timed_out = true;
                    break;
                }
                const auto& d = docs_[id];
                if (!d.alive) continue;
                if (has_filters && !passes_filters(d, req)) continue;
                allowed.set(id);
                ++allowed_cnt;
                for (const auto& ff : req.facet_fields) {
                    auto tit = d.tags.find(ff);
                    if (tit != d.tags.end()) {
                        resp.facets[ff][tit->second]++;
                    }
                }
            }
            if (allowed_cnt == 0) return resp;
        }

        if (req.explain) resp.profile.filter_us = static_cast<double>(steady_now_ns() - t_start_ns) / 1000.0;

        const CompactBitset* bitset_ptr = has_filters ? &allowed : nullptr;
        const bool do_text = !req.query.empty();
        const bool do_vec = !req.vector.empty() && hnsw_ != nullptr && hnsw_->live_count() > 0;
        const bool do_sparse = !req.sparse_vector.empty() && !sparse_postings_.empty();
        const bool do_muvera = !req.multi_vectors.empty() && muvera_ != nullptr;
        const size_t fetch_k = std::min<size_t>(std::max<size_t>(req.top_k * 3, 20), 500);

        std::string expanded_query = do_text ? expand_synonyms_unlocked(req.query) : std::string{};
        std::vector<ScoredDoc> text_hits;
        std::vector<ScoredDoc> vec_hits;
        std::vector<ScoredDoc> sparse_hits;
        std::vector<ScoredDoc> muvera_hits;

        if (do_text && !resp.timed_out) {
            int64_t t0 = req.explain ? steady_now_ns() : 0;
            text_hits = bm25_.search(expanded_query, fetch_k, bitset_ptr, req.typos, req.prefix);
            if (req.explain) resp.profile.bm25_us = static_cast<double>(steady_now_ns() - t0) / 1000.0;
        }
        if (do_vec && !resp.timed_out) {
            int64_t t0 = req.explain ? steady_now_ns() : 0;
            size_t eff_ef = 0;
            vec_hits = hnsw_->search(req.vector, fetch_k, bitset_ptr, allowed_cnt,
                                     req.ef_search, req.use_sq8, req.oversample,
                                     req.recall_target, req.patience,
                                     deadline_ns, &resp.timed_out, &eff_ef, req.quant_mode);
            resp.effective_ef = eff_ef;
            if (req.explain) resp.profile.hnsw_us = static_cast<double>(steady_now_ns() - t0) / 1000.0;
        }
        if (do_sparse && !resp.timed_out) {
            int64_t t0 = req.explain ? steady_now_ns() : 0;
            std::unordered_map<uint32_t, double> acc;
            for (const auto& [term, qw] : req.sparse_vector) {
                if (!std::isfinite(qw) || qw == 0.0f) continue;
                auto pit = sparse_postings_.find(term);
                if (pit == sparse_postings_.end()) continue;
                for (const auto& [doc_id, dw] : pit->second) {
                    if (!docs_[doc_id].alive) continue;
                    if (bitset_ptr && !bitset_ptr->test(doc_id)) continue;
                    acc[doc_id] += static_cast<double>(qw) * static_cast<double>(dw);
                }
            }
            sparse_hits.reserve(acc.size());
            for (const auto& [doc_id, sc] : acc) sparse_hits.push_back({doc_id, static_cast<float>(sc)});
            std::sort(sparse_hits.begin(), sparse_hits.end(),
                      [](const ScoredDoc& a, const ScoredDoc& b) { return a.score > b.score; });
            if (sparse_hits.size() > fetch_k) sparse_hits.resize(fetch_k);
            if (req.explain) resp.profile.sparse_us = static_cast<double>(steady_now_ns() - t0) / 1000.0;
        }
        if (do_muvera && !resp.timed_out) {
            int64_t t0 = req.explain ? steady_now_ns() : 0;
            std::vector<float> q_fde = muvera_->encode_query(req.multi_vectors);
            std::vector<std::pair<float, uint32_t>> fde_cands;
            fde_cands.reserve(docs_.size());
            for (uint32_t id = 0; id < docs_.size(); ++id) {
                const auto& d = docs_[id];
                if (!d.alive || d.muvera_fde.size() != q_fde.size()) continue;
                if (bitset_ptr && !bitset_ptr->test(id)) continue;
                float dot = 0.0f;
                for (size_t i = 0; i < q_fde.size(); ++i) dot += q_fde[i] * d.muvera_fde[i];
                fde_cands.emplace_back(dot, id);
            }
            size_t rerank_k = std::min(fde_cands.size(), std::max<size_t>(fetch_k, req.top_k * 4));
            if (fde_cands.size() > rerank_k) {
                std::partial_sort(fde_cands.begin(), fde_cands.begin() + static_cast<ptrdiff_t>(rerank_k),
                                  fde_cands.end(),
                                  [](const auto& a, const auto& b) { return a.first > b.first; });
                fde_cands.resize(rerank_k);
            }
            muvera_hits.reserve(fde_cands.size());
            for (const auto& [_, doc_id] : fde_cands) {
                double ch = MuveraEncoder::exact_chamfer(req.multi_vectors, docs_[doc_id].multi_vecs);
                muvera_hits.push_back({doc_id, static_cast<float>(ch)});
            }
            std::sort(muvera_hits.begin(), muvera_hits.end(),
                      [](const ScoredDoc& a, const ScoredDoc& b) { return a.score > b.score; });
            if (muvera_hits.size() > fetch_k) muvera_hits.resize(fetch_k);
            if (req.explain) resp.profile.muvera_us = static_cast<double>(steady_now_ns() - t0) / 1000.0;
        }

        std::unordered_map<uint32_t, double> merged;
        int active_modes = (do_text ? 1 : 0) + (do_vec ? 1 : 0) + (do_sparse ? 1 : 0) + (do_muvera ? 1 : 0);
        if (active_modes == 2 && do_text && do_vec) {
            fuse_hybrid(text_hits, vec_hits, req.fusion, req.fusion_alpha, merged);
        } else if (active_modes >= 2) {
            constexpr double kRrf = 60.0;
            auto add_rrf = [&](const std::vector<ScoredDoc>& list) {
                for (size_t r = 0; r < list.size(); ++r) {
                    merged[list[r].doc_id] += 1.0 / (kRrf + static_cast<double>(r + 1));
                }
            };
            if (do_text) add_rrf(text_hits);
            if (do_vec) add_rrf(vec_hits);
            if (do_sparse) add_rrf(sparse_hits);
            if (do_muvera) add_rrf(muvera_hits);
        } else if (do_text) {
            for (const auto& h : text_hits) merged[h.doc_id] = static_cast<double>(h.score);
        } else if (do_vec) {
            for (const auto& h : vec_hits) merged[h.doc_id] = static_cast<double>(h.score);
        } else if (do_sparse) {
            for (const auto& h : sparse_hits) merged[h.doc_id] = static_cast<double>(h.score);
        } else if (do_muvera) {
            for (const auto& h : muvera_hits) merged[h.doc_id] = static_cast<double>(h.score);
        } else {
            for (uint32_t id = 0; id < docs_.size(); ++id) {
                if (!docs_[id].alive) continue;
                if (bitset_ptr && !bitset_ptr->test(id)) continue;
                merged[id] = 1.0;
            }
        }

        std::unordered_set<std::string> highlight_terms;
        if (req.highlight && do_text) {
            for (auto& tok : tokenize_text(expanded_query, bm25_.analyzer())) {
                if (!tok.empty()) highlight_terms.insert(std::move(tok));
            }
        }

        resp.total_candidates = merged.size();
        std::vector<SearchHit> final_hits;
        final_hits.reserve(merged.size());
        std::vector<uint32_t> hit_doc_ids;
        hit_doc_ids.reserve(merged.size());

        for (const auto& [doc_id, base_score] : merged) {
            const auto& d = docs_[doc_id];
            double s = base_score;
            double dist_km = -1.0;

            if (req.has_geo_radius && d.geo.valid) {
                dist_km = haversine_km(req.geo_lat, req.geo_lon, d.geo.lat, d.geo.lon);
            }
            if (req.has_distance_decay && d.geo.valid) {
                double dk = (dist_km >= 0.0) ? dist_km : haversine_km(req.decay_lat, req.decay_lon, d.geo.lat, d.geo.lon);
                dist_km = dk;
                double scale = std::max(0.1, req.decay_scale_km);
                s += req.decay_weight * std::exp(-dk / scale);
            }
            for (const auto& [field, w] : req.num_boosts) {
                auto nit = d.nums.find(field);
                if (nit != d.nums.end()) {
                    s += nit->second * w;
                }
            }
            final_hits.push_back({d.ext_id, s, dist_km, std::string{}, JsonValue{}});
            hit_doc_ids.push_back(doc_id);
        }

        std::vector<size_t> order(final_hits.size());
        for (size_t i = 0; i < order.size(); ++i) order[i] = i;
        std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
            if (req.has_sort) {
                const auto& da = docs_[hit_doc_ids[a]];
                const auto& db = docs_[hit_doc_ids[b]];
                auto ia = da.nums.find(req.sort_field);
                auto ib = db.nums.find(req.sort_field);
                bool ha = (ia != da.nums.end() && std::isfinite(ia->second));
                bool hb = (ib != db.nums.end() && std::isfinite(ib->second));
                if (ha != hb) return ha;  // docs with sort value always precede missing
                if (ha && hb && ia->second != ib->second) {
                    return req.sort_asc ? (ia->second < ib->second) : (ia->second > ib->second);
                }
            }
            return (final_hits[a].score != final_hits[b].score)
                       ? (final_hits[a].score > final_hits[b].score)
                       : (final_hits[a].id < final_hits[b].id);
        });
        if (order.size() > req.top_k) order.resize(req.top_k);
        resp.hits.reserve(order.size());
        for (size_t oi : order) {
            SearchHit h = std::move(final_hits[oi]);
            const auto& d = docs_[hit_doc_ids[oi]];
            if (req.highlight && !highlight_terms.empty() && !d.text.empty()) {
                h.highlight = build_highlight(d.text, highlight_terms, bm25_.analyzer());
            }
            h.payload = load_payload_unlocked(d);
            resp.hits.push_back(std::move(h));
        }
        if (req.explain) resp.profile.total_us = static_cast<double>(steady_now_ns() - t_start_ns) / 1000.0;
        return resp;
    }

private:
    std::string expand_synonyms_unlocked(std::string_view query) const {
        if (synonyms_.empty()) return std::string(query);
        auto toks = tokenize_text(query, bm25_.analyzer());
        std::string out(query);
        std::unordered_set<std::string> seen(toks.begin(), toks.end());
        for (const auto& tok : toks) {
            auto it = synonyms_.find(tok);
            if (it != synonyms_.end()) {
                for (const auto& syn : it->second) {
                    if (seen.insert(syn).second) {
                        out.push_back(' ');
                        out += syn;
                    }
                }
            }
        }
        return out;
    }

    static std::string build_highlight(std::string_view text,
                                       const std::unordered_set<std::string>& terms,
                                       AnalyzerMode mode) {
        std::string out;
        out.reserve(text.size() + 32);
        size_t i = 0;
        while (i < text.size()) {
            if (std::isalnum(static_cast<unsigned char>(text[i]))) {
                size_t j = i;
                while (j < text.size() && std::isalnum(static_cast<unsigned char>(text[j]))) ++j;
                std::string_view word = text.substr(i, j - i);
                auto norm = tokenize_text(word, mode);
                bool match = false;
                for (const auto& t : norm) {
                    if (terms.find(t) != terms.end()) {
                        match = true;
                        break;
                    }
                }
                if (match) {
                    out += "<mark>";
                    out.append(word.data(), word.size());
                    out += "</mark>";
                } else {
                    out.append(word.data(), word.size());
                }
                i = j;
            } else {
                out.push_back(text[i]);
                ++i;
            }
        }
        return out;
    }

    static void normalize_dbsf(const std::vector<ScoredDoc>& hits,
                               std::unordered_map<uint32_t, double>& out,
                               double weight) {
        if (hits.empty()) return;
        double sum = 0.0;
        for (const auto& h : hits) sum += static_cast<double>(h.score);
        double mean = sum / static_cast<double>(hits.size());
        double var = 0.0;
        for (const auto& h : hits) {
            double d = static_cast<double>(h.score) - mean;
            var += d * d;
        }
        double sd = std::sqrt(var / static_cast<double>(hits.size()));
        double lo = mean - 3.0 * sd;
        double hi = mean + 3.0 * sd;
        double span = (hi - lo > 1e-9) ? (hi - lo) : 1.0;
        for (const auto& h : hits) {
            double norm = (sd > 1e-9) ? std::clamp((static_cast<double>(h.score) - lo) / span, 0.0, 1.0) : 1.0;
            out[h.doc_id] += weight * norm;
        }
    }

    static void normalize_minmax(const std::vector<ScoredDoc>& hits,
                                 std::unordered_map<uint32_t, double>& out,
                                 double weight) {
        if (hits.empty()) return;
        double mn = static_cast<double>(hits[0].score);
        double mx = mn;
        for (const auto& h : hits) {
            double s = static_cast<double>(h.score);
            if (s < mn) mn = s;
            if (s > mx) mx = s;
        }
        double span = mx - mn;
        for (const auto& h : hits) {
            double norm = (span > 1e-9) ? ((static_cast<double>(h.score) - mn) / span) : 1.0;
            out[h.doc_id] += weight * norm;
        }
    }

    static void fuse_hybrid(const std::vector<ScoredDoc>& text_hits,
                            const std::vector<ScoredDoc>& vec_hits,
                            FusionMode mode,
                            double alpha,
                            std::unordered_map<uint32_t, double>& merged) {
        if (mode == FusionMode::DBSF) {
            normalize_dbsf(text_hits, merged, 1.0);
            normalize_dbsf(vec_hits, merged, 1.0);
        } else if (mode == FusionMode::Convex) {
            double a = std::clamp(alpha, 0.0, 1.0);
            normalize_minmax(text_hits, merged, 1.0 - a);
            normalize_minmax(vec_hits, merged, a);
        } else {
            // Default RRF (k=60)
            constexpr double RRF_K = 60.0;
            for (size_t r = 0; r < text_hits.size(); ++r) {
                merged[text_hits[r].doc_id] += 1.0 / (RRF_K + static_cast<double>(r + 1));
            }
            for (size_t r = 0; r < vec_hits.size(); ++r) {
                merged[vec_hits[r].doc_id] += 1.0 / (RRF_K + static_cast<double>(r + 1));
            }
        }
    }

    static bool passes_filters(const DocRecord& d, const SearchRequest& req) {
        for (const auto& [k, v] : req.eq_filters) {
            auto it = d.tags.find(k);
            if (it == d.tags.end() || it->second != v) return false;
        }
        for (const auto& [k, rf] : req.range_filters) {
            auto it = d.nums.find(k);
            if (it == d.nums.end()) return false;
            if (rf.has_gt && !(it->second > rf.gt)) return false;
            if (rf.has_gte && !(it->second >= rf.gte)) return false;
            if (rf.has_lt && !(it->second < rf.lt)) return false;
            if (rf.has_lte && !(it->second <= rf.lte)) return false;
        }
        if (req.has_geo_radius) {
            if (!d.geo.valid) return false;
            if (haversine_km(req.geo_lat, req.geo_lon, d.geo.lat, d.geo.lon) > req.geo_radius_km) {
                return false;
            }
        }
        if (req.has_geo_polygon) {
            if (!d.geo.valid || !req.geo_polygon.contains(d.geo.lat, d.geo.lon)) return false;
        }
        return true;
    }

    JsonValue load_payload_unlocked(const DocRecord& d) const {
        if (d.payload_on_disk && payload_store_ && payload_store_->is_open()) {
            std::string raw;
            if (payload_store_->read_payload(d.payload_off, d.payload_len, raw)) {
                JsonValue parsed;
                std::string perr;
                if (JsonParser::parse(raw, parsed, perr)) return parsed;
            }
            return JsonValue(JsonValue::Object{});
        }
        return d.payload;
    }

    std::string name_;
    std::string mmap_path_;
    std::string payload_mmap_path_;
    mutable std::shared_mutex mtx_;
    Bm25BmwIndex bm25_;
    std::unique_ptr<AdaptiveHnswIndex> hnsw_;  // Lazily allocated (0 bytes if no vectors)
    std::unique_ptr<MmapPayloadStore> payload_store_;  // Lazily allocated when --mmap-payloads enabled
    std::unordered_map<std::string, std::vector<std::pair<uint32_t, float>>> sparse_postings_;
    std::unique_ptr<MuveraEncoder> muvera_;
    std::vector<DocRecord> docs_;
    std::unordered_map<std::string, uint32_t> ext_to_int_;
    std::unordered_map<std::string, GeoPolygon> zones_;
    std::vector<std::vector<std::string>> synonym_groups_;
    std::unordered_map<std::string, std::vector<std::string>> synonyms_;
    size_t live_docs_ = 0;
};

class SearchEngine {
public:
    void set_mmap_vectors(bool enable, std::string dir = "") {
        mmap_vectors_ = enable;
        if (!dir.empty()) mmap_dir_ = std::move(dir);
    }
    bool mmap_vectors_enabled() const noexcept { return mmap_vectors_; }

    void set_mmap_payloads(bool enable, std::string dir = "") {
        mmap_payloads_ = enable;
        if (!dir.empty()) mmap_dir_ = std::move(dir);
    }
    bool mmap_payloads_enabled() const noexcept { return mmap_payloads_; }

    uint64_t wal_seq() const { return wal_.current_seq(); }

    uint64_t get_wal_records_since(uint64_t since,
                                   size_t limit,
                                   std::vector<std::pair<uint64_t, std::string>>& out,
                                   bool& need_snapshot) const {
        return wal_.get_records_since(since, limit, out, need_snapshot);
    }

    void export_full_snapshot_records(std::vector<std::string>& out) const {
        std::shared_lock<std::shared_mutex> lk(mtx_);
        for (const auto& [_, idx] : indexes_) {
            idx->export_snapshot_records(out);
        }
    }

    bool apply_record_json(const JsonValue& j, bool persist_wal = false) {
        if (!j.is_object()) return false;
        const auto* op = j.get("op");
        if (!op || !op->is_string()) return false;
        bool prev_replaying = replaying_;
        replaying_ = !persist_wal;
        std::string err;
        bool ok = false;
        if (op->as_string() == "create_index") {
            const auto* idx = j.get("index");
            const auto* an = j.get("analyzer");
            if (idx && idx->is_string()) {
                AnalyzerMode mode = AnalyzerMode::Standard;
                if (an && an->is_string()) {
                    if (an->as_string() == "indian_address") mode = AnalyzerMode::IndianAddress;
                    else if (an->as_string() == "english_stem") mode = AnalyzerMode::EnglishStem;
                }
                ok = create_index(idx->as_string(), mode, err);
            }
        } else if (op->as_string() == "synonyms") {
            const auto* idx = j.get("index");
            const auto* terms = j.get("terms");
            if (idx && idx->is_string() && terms && terms->is_array()) {
                std::vector<std::string> grp;
                for (const auto& t : terms->as_array()) {
                    if (t.is_string()) grp.push_back(t.as_string());
                }
                ok = add_synonyms(idx->as_string(), grp, err);
            }
        } else if (op->as_string() == "add_zone") {
            const auto* idx = j.get("index");
            const auto* zid = j.get("zone_id");
            const auto* poly = j.get("polygon");
            if (idx && idx->is_string() && zid && zid->is_string() && poly && poly->is_array()) {
                std::vector<GeoPoint> pts;
                for (const auto& p : poly->as_array()) {
                    if (p.is_array() && p.as_array().size() == 2 &&
                        p.as_array()[0].is_number() && p.as_array()[1].is_number()) {
                        pts.push_back({p.as_array()[0].as_number(), p.as_array()[1].as_number(), true});
                    }
                }
                ok = add_zone(idx->as_string(), zid->as_string(), std::move(pts), err);
            }
        } else if (op->as_string() == "upsert") {
            const auto* idx = j.get("index");
            const auto* body = j.get("doc");
            if (idx && idx->is_string() && body && body->is_object()) {
                ok = upsert_from_json(idx->as_string(), *body, err);
            }
        } else if (op->as_string() == "delete") {
            const auto* idx = j.get("index");
            const auto* id = j.get("id");
            if (idx && idx->is_string() && id && id->is_string()) {
                ok = delete_doc(idx->as_string(), id->as_string(), err);
            }
        }
        replaying_ = prev_replaying;
        return ok;
    }

    size_t total_indexes() const {
        std::shared_lock<std::shared_mutex> lk(mtx_);
        return indexes_.size();
    }

    size_t total_docs() const {
        std::shared_lock<std::shared_mutex> lk(mtx_);
        size_t total = 0;
        for (const auto& [_, idx] : indexes_) total += idx->doc_count();
        return total;
    }

    bool enable_encryption_hex(std::string_view key_hex, std::string& err) {
        return wal_.enable_encryption_hex(key_hex, err);
    }
    bool encryption_enabled() const { return wal_.encryption_enabled(); }
    size_t wal_tamper_failures() const { return wal_.tamper_failures(); }

    bool open_wal(const std::string& data_dir, bool fsync_each) {
        if (mmap_dir_.empty() && !data_dir.empty()) mmap_dir_ = data_dir;
        if (!wal_.open(data_dir, fsync_each)) return false;
        replaying_ = true;
        wal_.replay([this](std::string_view rec) {
            JsonValue j;
            std::string err;
            if (!JsonParser::parse(rec, j, err) || !j.is_object()) return;
            const auto* op = j.get("op");
            if (!op || !op->is_string()) return;
            if (op->as_string() == "create_index") {
                const auto* idx = j.get("index");
                const auto* an = j.get("analyzer");
                if (idx && idx->is_string()) {
                    AnalyzerMode mode = AnalyzerMode::Standard;
                    if (an && an->is_string()) {
                        if (an->as_string() == "indian_address") mode = AnalyzerMode::IndianAddress;
                        else if (an->as_string() == "english_stem") mode = AnalyzerMode::EnglishStem;
                    }
                    create_index(idx->as_string(), mode, err);
                }
            } else if (op->as_string() == "synonyms") {
                const auto* idx = j.get("index");
                const auto* terms = j.get("terms");
                if (idx && idx->is_string() && terms && terms->is_array()) {
                    std::vector<std::string> grp;
                    for (const auto& t : terms->as_array()) {
                        if (t.is_string()) grp.push_back(t.as_string());
                    }
                    add_synonyms(idx->as_string(), grp, err);
                }
            } else if (op->as_string() == "add_zone") {
                const auto* idx = j.get("index");
                const auto* zid = j.get("zone_id");
                const auto* poly = j.get("polygon");
                if (idx && idx->is_string() && zid && zid->is_string() && poly && poly->is_array()) {
                    std::vector<GeoPoint> pts;
                    for (const auto& p : poly->as_array()) {
                        if (p.is_array() && p.as_array().size() == 2 &&
                            p.as_array()[0].is_number() && p.as_array()[1].is_number()) {
                            pts.push_back({p.as_array()[0].as_number(), p.as_array()[1].as_number(), true});
                        }
                    }
                    add_zone(idx->as_string(), zid->as_string(), std::move(pts), err);
                }
            } else if (op->as_string() == "upsert") {
                const auto* idx = j.get("index");
                const auto* body = j.get("doc");
                if (idx && idx->is_string() && body && body->is_object()) {
                    upsert_from_json(idx->as_string(), *body, err);
                }
            } else if (op->as_string() == "delete") {
                const auto* idx = j.get("index");
                const auto* id = j.get("id");
                if (idx && idx->is_string() && id && id->is_string()) {
                    delete_doc(idx->as_string(), id->as_string(), err);
                }
            }
        });
        replaying_ = false;
        return true;
    }

    bool snapshot_and_compact() {
        std::vector<std::string> records;
        {
            std::shared_lock<std::shared_mutex> lk(mtx_);
            for (const auto& [_, idx] : indexes_) {
                idx->export_snapshot_records(records);
            }
        }
        return wal_.compact(records);
    }

    size_t wal_size_bytes() const { return wal_.wal_size_bytes(); }
    size_t snapshot_size_bytes() const { return wal_.snapshot_size_bytes(); }

    bool create_index(const std::string& name, AnalyzerMode mode, std::string& err) {
        if (name.empty() || name.size() > 64) {
            err = "Invalid index name";
            return false;
        }
        bool created = false;
        {
            std::unique_lock<std::shared_mutex> lk(mtx_);
            if (indexes_.find(name) == indexes_.end()) {
                std::string mp = (mmap_vectors_ && !mmap_dir_.empty()) ? (mmap_dir_ + "/" + name + ".f32.mmap") : std::string{};
                std::string pp = (mmap_payloads_ && !mmap_dir_.empty()) ? (mmap_dir_ + "/" + name + ".payload.mmap") : std::string{};
                indexes_[name] = std::make_shared<SearchIndex>(name, mode, std::move(mp), std::move(pp));
                created = true;
            }
        }
        if (created && !replaying_) {
            JsonValue::Object rec;
            rec["op"] = "create_index";
            rec["index"] = name;
            rec["analyzer"] = (mode == AnalyzerMode::IndianAddress) ? "indian_address" : (mode == AnalyzerMode::EnglishStem ? "english_stem" : "standard");
            wal_.append(json_serialize(JsonValue(std::move(rec))));
        }
        return true;
    }

    bool add_synonyms(const std::string& index_name, const std::vector<std::string>& terms, std::string& err) {
        auto idx = get_index(index_name);
        if (!idx) {
            err = "Index not found";
            return false;
        }
        if (terms.size() < 2) {
            err = "Synonym group requires at least 2 terms";
            return false;
        }
        idx->add_synonym_group(terms);
        if (!replaying_) {
            JsonValue::Object rec;
            rec["op"] = "synonyms";
            rec["index"] = index_name;
            JsonValue::Array arr;
            for (const auto& t : terms) arr.emplace_back(t);
            rec["terms"] = std::move(arr);
            wal_.append(json_serialize(JsonValue(std::move(rec))));
        }
        return true;
    }


    bool add_zone(const std::string& index_name,
                  const std::string& zone_id,
                  std::vector<GeoPoint> pts,
                  std::string& err) {
        auto idx = get_index(index_name);
        if (!idx) {
            err = "Index not found";
            return false;
        }
        if (zone_id.empty()) {
            err = "zone_id must be non-empty";
            return false;
        }
        GeoPolygon poly;
        if (!poly.init(pts)) {
            err = "Invalid polygon (requires 3..1024 valid [lat, lon] points)";
            return false;
        }
        idx->add_zone(zone_id, std::move(poly));
        if (!replaying_) {
            JsonValue::Object rec;
            rec["op"] = "add_zone";
            rec["index"] = index_name;
            rec["zone_id"] = zone_id;
            JsonValue::Array arr;
            for (const auto& p : pts) {
                JsonValue::Array pt;
                pt.reserve(2);
                pt.emplace_back(p.lat);
                pt.emplace_back(p.lon);
                arr.emplace_back(std::move(pt));
            }
            rec["polygon"] = std::move(arr);
            wal_.append(json_serialize(JsonValue(std::move(rec))));
        }
        return true;
    }

    std::shared_ptr<SearchIndex> get_index(const std::string& name) const {
        std::shared_lock<std::shared_mutex> lk(mtx_);
        auto it = indexes_.find(name);
        return it == indexes_.end() ? nullptr : it->second;
    }

    bool upsert_from_json(const std::string& index_name, const JsonValue& doc, std::string& err) {
        auto idx = get_index(index_name);
        if (!idx) {
            if (!create_index(index_name, AnalyzerMode::Standard, err)) return false;
            idx = get_index(index_name);
        }
        if (!doc.is_object()) {
            err = "Document must be a JSON object";
            return false;
        }
        const auto* id_v = doc.get("id");
        if (!id_v || !id_v->is_string() || id_v->as_string().empty()) {
            err = "Document requires non-empty string 'id'";
            return false;
        }

        std::string text;
        if (const auto* tv = doc.get("text"); tv && tv->is_string()) text = tv->as_string();

        std::vector<float> vec;
        if (const auto* vv = doc.get("vector"); vv && vv->is_array()) {
            const auto& arr = vv->as_array();
            if (arr.size() > AdaptiveHnswIndex::MAX_DIMS) {
                err = "Vector exceeds 4096 dimensions";
                return false;
            }
            vec.reserve(arr.size());
            for (const auto& e : arr) {
                if (!e.is_number()) {
                    err = "Vector elements must be finite numbers";
                    return false;
                }
                vec.push_back(static_cast<float>(e.as_number()));
            }
        }

        GeoPoint geo;
        if (const auto* gv = doc.get("geo"); gv && gv->is_object()) {
            const auto& gobj = gv->as_object();
            auto it_lat = gobj.find("lat");
            auto it_lon = gobj.find("lon");
            if (it_lat != gobj.end() && it_lon != gobj.end() &&
                it_lat->second.is_number() && it_lon->second.is_number()) {
                geo.lat = it_lat->second.as_number();
                geo.lon = it_lon->second.as_number();
                geo.valid = (geo.lat >= -90.0 && geo.lat <= 90.0 && geo.lon >= -180.0 && geo.lon <= 180.0);
            }
        }

        std::unordered_map<std::string, std::string> tags;
        if (const auto* tg = doc.get("tags"); tg && tg->is_object()) {
            for (const auto& [k, v] : tg->as_object()) {
                if (v.is_string()) tags[k] = v.as_string();
            }
        }

        std::unordered_map<std::string, double> nums;
        if (const auto* nm = doc.get("nums"); nm && nm->is_object()) {
            for (const auto& [k, v] : nm->as_object()) {
                if (v.is_number() && std::isfinite(v.as_number())) nums[k] = v.as_number();
            }
        }

        JsonValue payload = doc.get("payload") ? *doc.get("payload") : JsonValue(JsonValue::Object{});
        if (!idx->upsert(id_v->as_string(), text, vec.empty() ? nullptr : &vec,
                         geo.valid ? &geo : nullptr, tags, nums, std::move(payload), err)) {
            return false;
        }
        bool has_sparse = false;
        std::unordered_map<std::string, float> sparse_vec;
        if (const auto* sv = doc.get("sparse_vector"); sv && sv->is_object()) {
            has_sparse = true;
            for (const auto& [k, v] : sv->as_object()) {
                if (v.is_number() && std::isfinite(v.as_number())) {
                    sparse_vec[k] = static_cast<float>(v.as_number());
                }
            }
        }
        bool has_multi = false;
        std::vector<std::vector<float>> multi_vecs;
        if (const auto* mv = doc.get("multi_vectors"); mv && mv->is_array()) {
            has_multi = true;
            for (const auto& row : mv->as_array()) {
                if (!row.is_array()) continue;
                std::vector<float> tv;
                tv.reserve(row.as_array().size());
                for (const auto& e : row.as_array()) {
                    if (!e.is_number() || !std::isfinite(e.as_number())) {
                        err = "multi_vectors must contain finite numbers";
                        return false;
                    }
                    tv.push_back(static_cast<float>(e.as_number()));
                }
                if (!tv.empty()) multi_vecs.push_back(std::move(tv));
            }
        }
        if (has_sparse || has_multi) {
            if (!idx->set_doc_ai_vectors(id_v->as_string(),
                                         has_sparse ? &sparse_vec : nullptr,
                                         has_multi ? &multi_vecs : nullptr, err)) {
                return false;
            }
        }

        if (!replaying_) {
            JsonValue::Object rec;
            rec["op"] = "upsert";
            rec["index"] = index_name;
            rec["doc"] = doc;
            wal_.append(json_serialize(JsonValue(std::move(rec))));
        }
        return true;
    }

    bool delete_doc(const std::string& index_name, const std::string& id, std::string& err) {
        auto idx = get_index(index_name);
        if (!idx) {
            err = "Index not found";
            return false;
        }
        bool removed = idx->remove(id);
        if (removed && !replaying_) {
            JsonValue::Object rec;
            rec["op"] = "delete";
            rec["index"] = index_name;
            rec["id"] = id;
            wal_.append(json_serialize(JsonValue(std::move(rec))));
        }
        return removed;
    }

    static bool parse_search_request(const JsonValue& j, SearchRequest& req, std::string& err) {
        if (!j.is_object()) {
            err = "Search body must be a JSON object";
            return false;
        }
        if (const auto* q = j.get("query"); q && q->is_string()) req.query = q->as_string();
        if (const auto* k = j.get("top_k"); k && k->is_number()) {
            req.top_k = static_cast<size_t>(std::clamp<int64_t>(k->as_int(10), 1, 500));
        }
        if (const auto* ty = j.get("typos"); ty && ty->is_number()) {
            req.typos = static_cast<int>(std::clamp<int64_t>(ty->as_int(0), 0, 2));
        }
        if (const auto* pf = j.get("prefix"); pf && pf->is_bool()) req.prefix = pf->as_bool();
        if (const auto* ef = j.get("ef_search"); ef && ef->is_number()) {
            req.ef_search = static_cast<size_t>(std::clamp<int64_t>(ef->as_int(64), 16, 512));
        }
        if (const auto* sq = j.get("use_sq8"); sq && sq->is_bool()) req.use_sq8 = sq->as_bool();
        if (const auto* ov = j.get("oversample"); ov && ov->is_number()) {
            req.oversample = static_cast<size_t>(std::clamp<int64_t>(ov->as_int(3), 1, 10));
        }
        if (const auto* fu = j.get("fusion"); fu && fu->is_string()) {
            const auto& fs = fu->as_string();
            if (fs == "dbsf") req.fusion = FusionMode::DBSF;
            else if (fs == "convex") req.fusion = FusionMode::Convex;
            else req.fusion = FusionMode::RRF;
        }
        if (const auto* al = j.get("alpha"); al && al->is_number()) {
            req.fusion_alpha = std::clamp(al->as_number(), 0.0, 1.0);
        }
        if (const auto* rt = j.get("recall_target"); rt && rt->is_number()) {
            double v = rt->as_number();
            if (v > 0.0) req.recall_target = static_cast<float>(std::clamp(v, 0.50, 0.999));
        }
        if (const auto* pa = j.get("patience"); pa && pa->is_number()) {
            req.patience = static_cast<size_t>(std::clamp<int64_t>(pa->as_int(0), 0, 256));
        }
        if (const auto* tm = j.get("timeout_ms"); tm && tm->is_number()) {
            req.timeout_ms = static_cast<uint32_t>(std::clamp<int64_t>(tm->as_int(0), 0, 30000));
        }
        if (const auto* hl = j.get("highlight"); hl && hl->is_bool()) req.highlight = hl->as_bool();
        if (const auto* qm = j.get("quantization"); qm && qm->is_string()) {
            const auto& qs = qm->as_string();
            if (qs == "rabitq1") req.quant_mode = QuantMode::RaBitQ1;
            else if (qs == "rabitq4") req.quant_mode = QuantMode::RaBitQ4;
            else if (qs == "float32") req.quant_mode = QuantMode::Float32;
            else req.quant_mode = QuantMode::SQ8;
        }

        if (const auto* vv = j.get("vector"); vv && vv->is_array()) {
            const auto& arr = vv->as_array();
            if (arr.size() > AdaptiveHnswIndex::MAX_DIMS) {
                err = "Query vector exceeds 4096 dimensions";
                return false;
            }
            req.vector.reserve(arr.size());
            for (const auto& e : arr) {
                if (!e.is_number()) {
                    err = "Query vector elements must be numbers";
                    return false;
                }
                req.vector.push_back(static_cast<float>(e.as_number()));
            }
        }
        if (const auto* flt = j.get("filters"); flt && flt->is_object()) {
            if (const auto* eq = flt->get("eq"); eq && eq->is_object()) {
                for (const auto& [k, v] : eq->as_object()) {
                    if (v.is_string()) req.eq_filters[k] = v.as_string();
                }
            }
            if (const auto* rng = flt->get("range"); rng && rng->is_object()) {
                for (const auto& [k, v] : rng->as_object()) {
                    if (!v.is_object()) continue;
                    SearchRequest::RangeFilter rf;
                    if (const auto* g = v.get("gt"); g && g->is_number() && std::isfinite(g->as_number())) { rf.has_gt = true; rf.gt = g->as_number(); }
                    if (const auto* g = v.get("gte"); g && g->is_number() && std::isfinite(g->as_number())) { rf.has_gte = true; rf.gte = g->as_number(); }
                    if (const auto* l = v.get("lt"); l && l->is_number() && std::isfinite(l->as_number())) { rf.has_lt = true; rf.lt = l->as_number(); }
                    if (const auto* l = v.get("lte"); l && l->is_number() && std::isfinite(l->as_number())) { rf.has_lte = true; rf.lte = l->as_number(); }
                    req.range_filters[k] = rf;
                }
            }
            if (const auto* gr = flt->get("geo_radius"); gr && gr->is_object()) {
                const auto* lat = gr->get("lat");
                const auto* lon = gr->get("lon");
                const auto* km = gr->get("radius_km");
                if (lat && lon && km && lat->is_number() && lon->is_number() && km->is_number()) {
                    req.has_geo_radius = true;
                    req.geo_lat = lat->as_number();
                    req.geo_lon = lon->as_number();
                    req.geo_radius_km = std::max(0.0, km->as_number());
                }
            }
            if (const auto* gp = flt->get("geo_polygon"); gp && gp->is_array()) {
                std::vector<GeoPoint> pts;
                for (const auto& p : gp->as_array()) {
                    if (p.is_array() && p.as_array().size() == 2 &&
                        p.as_array()[0].is_number() && p.as_array()[1].is_number()) {
                        pts.push_back({p.as_array()[0].as_number(), p.as_array()[1].as_number(), true});
                    }
                }
                if (!req.geo_polygon.init(std::move(pts))) {
                    err = "Invalid geo_polygon (requires 3..1024 valid [lat, lon] points)";
                    return false;
                }
                req.has_geo_polygon = true;
            }
        }
        if (const auto* fc = j.get("facets"); fc && fc->is_array()) {
            for (const auto& f : fc->as_array()) {
                if (f.is_string()) req.facet_fields.push_back(f.as_string());
            }
        }
        if (const auto* bst = j.get("boosts"); bst && bst->is_object()) {
            if (const auto* dd = bst->get("distance_decay"); dd && dd->is_object()) {
                const auto* lat = dd->get("lat");
                const auto* lon = dd->get("lon");
                const auto* w = dd->get("weight");
                const auto* sc = dd->get("scale_km");
                if (lat && lon && w && lat->is_number() && lon->is_number() && w->is_number()) {
                    req.has_distance_decay = true;
                    req.decay_lat = lat->as_number();
                    req.decay_lon = lon->as_number();
                    req.decay_weight = w->as_number();
                    req.decay_scale_km = (sc && sc->is_number()) ? sc->as_number() : 5.0;
                }
            }
            if (const auto* nb = bst->get("nums"); nb && nb->is_object()) {
                for (const auto& [k, v] : nb->as_object()) {
                    if (v.is_number()) req.num_boosts[k] = v.as_number();
                }
            }
        }
        if (const auto* ex = j.get("explain"); ex && ex->is_bool()) req.explain = ex->as_bool();
        if (const auto* sv = j.get("sparse_vector"); sv && sv->is_object()) {
            for (const auto& [k, v] : sv->as_object()) {
                if (v.is_number() && std::isfinite(v.as_number())) {
                    req.sparse_vector[k] = static_cast<float>(v.as_number());
                }
            }
        }
        if (const auto* mv = j.get("multi_vectors"); mv && mv->is_array()) {
            for (const auto& row : mv->as_array()) {
                if (!row.is_array()) continue;
                std::vector<float> tv;
                tv.reserve(row.as_array().size());
                for (const auto& e : row.as_array()) {
                    if (!e.is_number() || !std::isfinite(e.as_number())) {
                        err = "Query multi_vectors must contain finite numbers";
                        return false;
                    }
                    tv.push_back(static_cast<float>(e.as_number()));
                }
                if (!tv.empty()) req.multi_vectors.push_back(std::move(tv));
            }
        }
        if (const auto* sb = j.get("sort_by"); sb && sb->is_string() && !sb->as_string().empty()) {
            const auto& s = sb->as_string();
            auto cpos = s.rfind(':');
            if (cpos != std::string::npos && cpos > 0) {
                req.sort_field = s.substr(0, cpos);
                std::string dir = s.substr(cpos + 1);
                req.sort_asc = (dir != "desc" && dir != "DESC");
            } else {
                req.sort_field = s;
                req.sort_asc = true;
            }
            req.has_sort = true;
        }
        return true;
    }

    static JsonValue serialize_response(const SearchResponse& resp) {
        JsonValue::Object out;
        out["total_candidates"] = static_cast<uint64_t>(resp.total_candidates);
        if (resp.effective_ef > 0) out["effective_ef"] = static_cast<uint64_t>(resp.effective_ef);
        if (resp.timed_out) out["timed_out"] = true;
        JsonValue::Array hits_arr;
        hits_arr.reserve(resp.hits.size());
        for (const auto& h : resp.hits) {
            JsonValue::Object ho;
            ho["id"] = h.id;
            ho["score"] = h.score;
            if (h.distance_km >= 0.0) ho["distance_km"] = h.distance_km;
            if (!h.highlight.empty()) ho["highlight"] = h.highlight;
            ho["payload"] = h.payload;
            hits_arr.emplace_back(std::move(ho));
        }
        out["hits"] = std::move(hits_arr);
        if (!resp.facets.empty()) {
            JsonValue::Object fobj;
            for (const auto& [field, counts] : resp.facets) {
                JsonValue::Object cobj;
                for (const auto& [val, cnt] : counts) {
                    cobj[val] = static_cast<uint64_t>(cnt);
                }
                fobj[field] = std::move(cobj);
            }
            out["facets"] = std::move(fobj);
        }
        if (resp.profile.enabled) {
            JsonValue::Object po;
            po["filter_us"] = resp.profile.filter_us;
            po["bm25_us"] = resp.profile.bm25_us;
            po["sparse_us"] = resp.profile.sparse_us;
            po["hnsw_us"] = resp.profile.hnsw_us;
            po["muvera_us"] = resp.profile.muvera_us;
            po["total_us"] = resp.profile.total_us;
            out["profile"] = JsonValue(std::move(po));
        }
        return JsonValue(std::move(out));
    }

private:
    mutable std::shared_mutex mtx_;
    std::unordered_map<std::string, std::shared_ptr<SearchIndex>> indexes_;
    SearchWal wal_;
    bool replaying_ = false;
    bool mmap_vectors_ = false;
    bool mmap_payloads_ = false;
    std::string mmap_dir_;
};

}  // namespace oxnb::search
