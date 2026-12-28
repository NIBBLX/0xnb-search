#pragma once
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

namespace oxnb::search {

// POSIX mmap Disk-Backed JSON Payload Store (v2.0.0):
// Stores raw serialized JSON payload bytes in a contiguous append-only mmap file so
// RAM only holds a 12-byte (offset, length) descriptor per document instead of full
// heap-allocated JsonValue trees. Readers copy bytes under a shared lock so concurrent
// remaps during file growth can never cause use-after-unmap.
class MmapPayloadStore {
public:
    static constexpr size_t GROW_CHUNK_BYTES = 4u * 1024u * 1024u;  // 4 MiB chunks
    static constexpr uint32_t MAX_PAYLOAD_BYTES = 4u * 1024u * 1024u;

    MmapPayloadStore() = default;
    ~MmapPayloadStore() { close(); }

    MmapPayloadStore(const MmapPayloadStore&) = delete;
    MmapPayloadStore& operator=(const MmapPayloadStore&) = delete;

    bool open(const std::string& path) {
        std::unique_lock<std::shared_mutex> lk(mtx_);
        close_unlocked();
        if (path.empty()) return false;
        std::error_code ec;
        auto parent = std::filesystem::path(path).parent_path();
        if (!parent.empty()) std::filesystem::create_directories(parent, ec);

        fd_ = ::open(path.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0644);
        if (fd_ < 0) return false;
        write_pos_ = 0;
        if (!remap_unlocked(GROW_CHUNK_BYTES)) {
            close_unlocked();
            return false;
        }
        return true;
    }

    bool is_open() const {
        std::shared_lock<std::shared_mutex> lk(mtx_);
        return fd_ >= 0 && base_ != nullptr;
    }

    size_t used_bytes() const {
        std::shared_lock<std::shared_mutex> lk(mtx_);
        return write_pos_;
    }

    size_t mapped_bytes() const {
        std::shared_lock<std::shared_mutex> lk(mtx_);
        return mapped_bytes_;
    }

    bool append_payload(std::string_view json_bytes, uint64_t& out_off, uint32_t& out_len) {
        if (json_bytes.size() > MAX_PAYLOAD_BYTES) return false;
        std::unique_lock<std::shared_mutex> lk(mtx_);
        if (fd_ < 0 || !base_) return false;
        size_t need = write_pos_ + json_bytes.size();
        if (need > mapped_bytes_) {
            size_t next_sz = ((need + GROW_CHUNK_BYTES - 1) / GROW_CHUNK_BYTES) * GROW_CHUNK_BYTES;
            if (!remap_unlocked(next_sz)) return false;
        }
        out_off = static_cast<uint64_t>(write_pos_);
        out_len = static_cast<uint32_t>(json_bytes.size());
        if (!json_bytes.empty()) {
            std::memcpy(base_ + write_pos_, json_bytes.data(), json_bytes.size());
            write_pos_ += json_bytes.size();
        }
        return true;
    }

    bool read_payload(uint64_t off, uint32_t len, std::string& out) const {
        if (len == 0) {
            out = "{}";
            return true;
        }
        std::shared_lock<std::shared_mutex> lk(mtx_);
        if (fd_ < 0 || !base_) return false;
        if (off > write_pos_ || static_cast<size_t>(len) > write_pos_ - static_cast<size_t>(off)) {
            return false;
        }
        out.assign(reinterpret_cast<const char*>(base_ + off), static_cast<size_t>(len));
        return true;
    }

    void close() {
        std::unique_lock<std::shared_mutex> lk(mtx_);
        close_unlocked();
    }

private:
    void close_unlocked() {
        if (base_ && mapped_bytes_ > 0) {
            ::munmap(base_, mapped_bytes_);
            base_ = nullptr;
            mapped_bytes_ = 0;
        }
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        write_pos_ = 0;
    }

    bool remap_unlocked(size_t new_bytes) {
        if (base_ && mapped_bytes_ > 0) {
            ::munmap(base_, mapped_bytes_);
            base_ = nullptr;
            mapped_bytes_ = 0;
        }
        if (::ftruncate(fd_, static_cast<off_t>(new_bytes)) != 0) return false;
        void* ptr = ::mmap(nullptr, new_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd_, 0);
        if (ptr == MAP_FAILED) return false;
        base_ = static_cast<uint8_t*>(ptr);
        mapped_bytes_ = new_bytes;
        return true;
    }

    mutable std::shared_mutex mtx_;
    int fd_ = -1;
    uint8_t* base_ = nullptr;
    size_t mapped_bytes_ = 0;
    size_t write_pos_ = 0;
};

}  // namespace oxnb::search
