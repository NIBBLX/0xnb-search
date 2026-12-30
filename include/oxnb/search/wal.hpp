#pragma once
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <unistd.h>
#include <fcntl.h>

#include "crypto_aead.hpp"

namespace oxnb::search {

inline uint32_t crc32_ieee(const uint8_t* data, size_t len) noexcept {
    static uint32_t table[256];
    static bool init = false;
    if (!init) {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) {
                c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            }
            table[i] = c;
        }
        init = true;
    }
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc = table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
    }
    return crc ^ 0xFFFFFFFFu;
}

// Crash-safe CRC32-checksummed + Optional AES-256-GCM AEAD Encrypted Snapshot & WAL (v4.0.0):
// Frame format: [4B magic "OXSR"][4B payload_len][4B crc32][payload_bytes]
class SearchWal {
public:
    static constexpr uint32_t MAGIC = 0x5253584Fu;  // "OXSR"
    static constexpr size_t MAX_RING_RECORDS = 50000;

    SearchWal() = default;
    ~SearchWal() { close(); }

    bool enable_encryption_hex(std::string_view key_hex, std::string& err) {
        std::lock_guard<std::mutex> lk(mtx_);
        return aead_.set_key_hex(key_hex, err);
    }

    bool encryption_enabled() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return aead_.enabled();
    }

    size_t tamper_failures() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return tamper_failures_;
    }

    bool open(const std::string& data_dir, bool fsync_each) {
        std::lock_guard<std::mutex> lk(mtx_);
        close_unlocked();
        if (data_dir.empty()) return true;
        std::error_code ec;
        std::filesystem::create_directories(data_dir, ec);
        data_dir_ = data_dir;
        snap_path_ = data_dir + "/oxnb_search.snap";
        path_ = data_dir + "/oxnb_search.wal";
        fsync_ = fsync_each;
        fd_ = ::open(path_.c_str(), O_CREAT | O_RDWR | O_APPEND, 0600);
        return fd_ >= 0;
    }

    bool is_open() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return fd_ >= 0;
    }

    void close() {
        std::lock_guard<std::mutex> lk(mtx_);
        close_unlocked();
    }

    uint64_t current_seq() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return seq_;
    }

    void set_seq(uint64_t s) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (s > seq_) seq_ = s;
    }

    bool append(std::string_view payload) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (fd_ >= 0) {
            std::string wire;
            if (aead_.enabled()) {
                if (!aead_.encrypt_record(payload, "oxnb-wal", wire)) return false;
            } else {
                wire.assign(payload);
            }
            if (!write_frame(fd_, wire)) return false;
            if (fsync_) {
                if (::fsync(fd_) != 0) return false;
            }
        }
        ++seq_;
        ring_.emplace_back(seq_, std::string(payload));
        if (ring_.size() > MAX_RING_RECORDS) {
            ring_.pop_front();
        }
        return true;
    }

    // Fetch committed WAL records with seq > since for Primary->Replica streaming.
    uint64_t get_records_since(uint64_t since,
                               size_t limit,
                               std::vector<std::pair<uint64_t, std::string>>& out,
                               bool& need_snapshot) const {
        std::lock_guard<std::mutex> lk(mtx_);
        out.clear();
        need_snapshot = false;
        if (seq_ == 0 || since >= seq_) return seq_;
        if (ring_.empty() || since + 1 < ring_.front().first) {
            need_snapshot = true;
            return seq_;
        }
        size_t max_n = (limit == 0) ? 1000 : limit;
        for (const auto& [s, rec] : ring_) {
            if (s > since) {
                out.emplace_back(s, rec);
                if (out.size() >= max_n) break;
            }
        }
        return seq_;
    }

    // Replays binary snapshot first (if present), then incremental WAL frames.
    size_t replay(const std::function<void(std::string_view)>& on_record) {
        std::lock_guard<std::mutex> lk(mtx_);
        size_t count = 0;
        if (!snap_path_.empty()) {
            count += replay_file(snap_path_, "oxnb-snap", on_record);
        }
        if (!path_.empty()) {
            count += replay_file(path_, "oxnb-wal", on_record);
        }
        seq_ = static_cast<uint64_t>(count);
        return count;
    }

    // Crash-safe atomic snapshot + WAL compaction (encrypted when AEAD is enabled)
    bool compact(const std::vector<std::string>& snapshot_records) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (data_dir_.empty()) return true;

        std::string tmp_snap = snap_path_ + ".tmp";
        int sfd = ::open(tmp_snap.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (sfd < 0) return false;

        for (const auto& rec : snapshot_records) {
            std::string wire;
            if (aead_.enabled()) {
                if (!aead_.encrypt_record(rec, "oxnb-snap", wire)) {
                    ::close(sfd);
                    ::unlink(tmp_snap.c_str());
                    return false;
                }
            } else {
                wire = rec;
            }
            if (!write_frame(sfd, wire)) {
                ::close(sfd);
                ::unlink(tmp_snap.c_str());
                return false;
            }
        }
        if (::fsync(sfd) != 0) {
            ::close(sfd);
            ::unlink(tmp_snap.c_str());
            return false;
        }
        ::close(sfd);

        if (::rename(tmp_snap.c_str(), snap_path_.c_str()) != 0) {
            ::unlink(tmp_snap.c_str());
            return false;
        }

        close_unlocked();
        std::string tmp_wal = path_ + ".tmp";
        int wfd = ::open(tmp_wal.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (wfd < 0) return false;
        ::fsync(wfd);
        ::close(wfd);
        if (::rename(tmp_wal.c_str(), path_.c_str()) != 0) {
            ::unlink(tmp_wal.c_str());
            return false;
        }
        fd_ = ::open(path_.c_str(), O_CREAT | O_RDWR | O_APPEND, 0600);
        return fd_ >= 0;
    }

    size_t wal_size_bytes() const {
        std::lock_guard<std::mutex> lk(mtx_);
        if (path_.empty()) return 0;
        std::error_code ec;
        auto sz = std::filesystem::file_size(path_, ec);
        return ec ? 0 : static_cast<size_t>(sz);
    }

    size_t snapshot_size_bytes() const {
        std::lock_guard<std::mutex> lk(mtx_);
        if (snap_path_.empty()) return 0;
        std::error_code ec;
        auto sz = std::filesystem::file_size(snap_path_, ec);
        return ec ? 0 : static_cast<size_t>(sz);
    }

private:
    void close_unlocked() {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

    static bool write_all_fd(int fd, const char* buf, size_t len) {
        size_t off = 0;
        while (off < len) {
            ssize_t n = ::write(fd, buf + off, len - off);
            if (n <= 0) return false;
            off += static_cast<size_t>(n);
        }
        return true;
    }

    static bool write_frame(int fd, std::string_view payload) {
        uint32_t hdr[3];
        hdr[0] = MAGIC;
        hdr[1] = static_cast<uint32_t>(payload.size());
        hdr[2] = crc32_ieee(reinterpret_cast<const uint8_t*>(payload.data()), payload.size());
        if (!write_all_fd(fd, reinterpret_cast<const char*>(hdr), sizeof(hdr))) return false;
        if (!write_all_fd(fd, payload.data(), payload.size())) return false;
        return true;
    }

    size_t replay_file(const std::string& fpath,
                       std::string_view aad,
                       const std::function<void(std::string_view)>& on_record) {
        std::ifstream in(fpath, std::ios::binary);
        if (!in.is_open()) return 0;
        size_t count = 0;
        while (true) {
            uint32_t hdr[3];
            in.read(reinterpret_cast<char*>(hdr), sizeof(hdr));
            if (in.gcount() != static_cast<std::streamsize>(sizeof(hdr))) break;
            if (hdr[0] != MAGIC || hdr[1] > 16u * 1024u * 1024u) break;
            std::string raw_payload(hdr[1], '\0');
            in.read(raw_payload.data(), static_cast<std::streamsize>(hdr[1]));
            if (in.gcount() != static_cast<std::streamsize>(hdr[1])) break;
            uint32_t got_crc = crc32_ieee(reinterpret_cast<const uint8_t*>(raw_payload.data()), raw_payload.size());
            if (got_crc != hdr[2]) {
                ++tamper_failures_;
                break;  // Ignore corrupted/torn tail frame safely
            }
            std::string plain;
            if (!aead_.decrypt_record(raw_payload, aad, plain)) {
                ++tamper_failures_;
                break;  // Reject AEAD auth-tag failure or plaintext downgrade!
            }
            on_record(plain);
            explicit_zeroize(plain.data(), plain.size());
            ++count;
        }
        return count;
    }

    mutable std::mutex mtx_;
    std::string data_dir_;
    std::string snap_path_;
    std::string path_;
    int fd_ = -1;
    bool fsync_ = false;
    uint64_t seq_ = 0;
    size_t tamper_failures_ = 0;
    AeadCipher aead_;
    std::deque<std::pair<uint64_t, std::string>> ring_;
};

}  // namespace oxnb::search
