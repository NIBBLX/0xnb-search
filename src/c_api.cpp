#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "oxnb/search/engine.hpp"

using namespace oxnb::search;

extern "C" {

void* oxnb_search_create() {
    try {
        return new SearchEngine();
    } catch (...) {
        return nullptr;
    }
}

void oxnb_search_destroy(void* ptr) {
    try {
        delete static_cast<SearchEngine*>(ptr);
    } catch (...) {
    }
}

int oxnb_search_set_mmap_vectors(void* ptr, int enable, const char* dir) {
    if (!ptr) return -1;
    try {
        static_cast<SearchEngine*>(ptr)->set_mmap_vectors(enable != 0, dir ? dir : "");
        return 0;
    } catch (...) {
        return -1;
    }
}

int oxnb_search_set_mmap_payloads(void* ptr, int enable, const char* dir) {
    if (!ptr) return -1;
    try {
        static_cast<SearchEngine*>(ptr)->set_mmap_payloads(enable != 0, dir ? dir : "");
        return 0;
    } catch (...) {
        return -1;
    }
}

int oxnb_search_open_wal(void* ptr, const char* data_dir, int fsync_each) {
    if (!ptr || !data_dir) return -1;
    try {
        return static_cast<SearchEngine*>(ptr)->open_wal(data_dir, fsync_each != 0) ? 0 : -1;
    } catch (...) {
        return -1;
    }
}

int oxnb_search_snapshot(void* ptr) {
    if (!ptr) return -1;
    try {
        return static_cast<SearchEngine*>(ptr)->snapshot_and_compact() ? 0 : -1;
    } catch (...) {
        return -1;
    }
}

int oxnb_search_create_index(void* ptr, const char* name, int indian_address) {
    if (!ptr || !name) return -1;
    try {
        std::string err;
        auto mode = indian_address ? AnalyzerMode::IndianAddress : AnalyzerMode::Standard;
        return static_cast<SearchEngine*>(ptr)->create_index(name, mode, err) ? 0 : -1;
    } catch (...) {
        return -1;
    }
}

int oxnb_search_add_synonyms_json(void* ptr, const char* index_name, const char* terms_json) {
    if (!ptr || !index_name || !terms_json) return -1;
    try {
        JsonValue j;
        std::string err;
        if (!JsonParser::parse(terms_json, j, err) || !j.is_array()) return -2;
        std::vector<std::string> terms;
        for (const auto& t : j.as_array()) {
            if (t.is_string()) terms.push_back(t.as_string());
        }
        return static_cast<SearchEngine*>(ptr)->add_synonyms(index_name, terms, err) ? 0 : -3;
    } catch (...) {
        return -4;
    }
}

int oxnb_search_upsert_json(void* ptr, const char* index_name, const char* doc_json) {
    if (!ptr || !index_name || !doc_json) return -1;
    try {
        JsonValue j;
        std::string err;
        if (!JsonParser::parse(doc_json, j, err)) return -2;
        return static_cast<SearchEngine*>(ptr)->upsert_from_json(index_name, j, err) ? 0 : -3;
    } catch (...) {
        return -4;
    }
}

int oxnb_search_delete(void* ptr, const char* index_name, const char* doc_id) {
    if (!ptr || !index_name || !doc_id) return -1;
    try {
        std::string err;
        return static_cast<SearchEngine*>(ptr)->delete_doc(index_name, doc_id, err) ? 0 : -1;
    } catch (...) {
        return -1;
    }
}

char* oxnb_search_query_json(void* ptr, const char* index_name, const char* query_json) {
    if (!ptr || !index_name || !query_json) return nullptr;
    try {
        auto* eng = static_cast<SearchEngine*>(ptr);
        auto idx = eng->get_index(index_name);
        if (!idx) return nullptr;
        JsonValue j;
        std::string err;
        if (!JsonParser::parse(query_json, j, err)) return nullptr;
        SearchRequest req;
        if (!SearchEngine::parse_search_request(j, req, err)) return nullptr;
        std::string out = json_serialize(SearchEngine::serialize_response(idx->search(req)));
        char* cstr = static_cast<char*>(std::malloc(out.size() + 1));
        if (!cstr) return nullptr;
        std::memcpy(cstr, out.data(), out.size() + 1);
        return cstr;
    } catch (...) {
        return nullptr;
    }
}

void oxnb_search_free_str(char* s) {
    std::free(s);
}

}  // extern "C"
