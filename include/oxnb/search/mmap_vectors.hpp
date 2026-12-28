#pragma once
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

namespace oxnb::search {

// POSIX mmap Disk-Backed Float32 Vector Store:
// Stores full-precision unit float32 vectors in a contiguous page-aligned file so RAM
// only holds compact quantized codes (RaBitQ 1-bit/4-bit or SQ8) + graph links, while
// exact float32 rescoring reads directly from OS page-cached mmap pages!
class MmapVectorStore {
public:
    static constexpr size_t GROW_CHUNK_BYTES = 4u * 1024u * 1024u;  // 4 MiB chunks

    MmapVectorStore() = default;
    ~MmapVectorStore() { close(); }

    MmapVectorStore(const MmapVectorStore&) = delete;
    MmapVectorStore& operator=(const MmapVectorStore&) = delete;

    bool open(const std::string& path, size_t dims) {
        close();
        if (path.empty() || dims == 0) return false;
        std::error_code ec;
        auto parent = std::filesystem::path(path).parent_path();
        if (!parent.empty()) std::filesystem::create_directories(parent, ec);

        fd_ = ::open(path.c_str(), O_CREAT | O_RDWR, 0644);
        if (fd_ < 0) return false;
        dims_ = dims;
        stride_bytes_ = dims * sizeof(float);

        struct stat st{};
        if (::fstat(fd_, &st) != 0) {
            close();
            return false;
        }
        size_t init_bytes = std::max<size_t>(static_cast<size_t>(st.st_size), GROW_CHUNK_BYTES);
        if (!remap_to(init_bytes)) {
            close();
            return false;
        }
        return true;
    }

    bool is_open() const noexcept { return fd_ >= 0 && base_ != nullptr; }
    size_t dims() const noexcept { return dims_; }
    size_t mapped_bytes() const noexcept { return mapped_bytes_; }

    bool write_vector(uint32_t doc_id, const float* unit_vec) {
        if (!is_open() || !unit_vec) return false;
        size_t need = (static_cast<size_t>(doc_id) + 1) * stride_bytes_;
        if (need > mapped_bytes_) {
            size_t next_sz = ((need + GROW_CHUNK_BYTES - 1) / GROW_CHUNK_BYTES) * GROW_CHUNK_BYTES;
            if (!remap_to(next_sz)) return false;
        }
        std::memcpy(base_ + static_cast<size_t>(doc_id) * stride_bytes_, unit_vec, stride_bytes_);
        return true;
    }

    const float* read_vector(uint32_t doc_id) const noexcept {
        if (!is_open()) return nullptr;
        size_t off = static_cast<size_t>(doc_id) * stride_bytes_;
        if (off + stride_bytes_ > mapped_bytes_) return nullptr;
        return reinterpret_cast<const float*>(base_ + off);
    }

    void close() {
        if (base_ && mapped_bytes_ > 0) {
            ::munmap(base_, mapped_bytes_);
            base_ = nullptr;
            mapped_bytes_ = 0;
        }
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        dims_ = 0;
        stride_bytes_ = 0;
    }

private:
    bool remap_to(size_t new_bytes) {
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

    int fd_ = -1;
    uint8_t* base_ = nullptr;
    size_t mapped_bytes_ = 0;
    size_t dims_ = 0;
    size_t stride_bytes_ = 0;
};

}  // namespace oxnb::search
