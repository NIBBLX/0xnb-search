#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#ifdef OXNB_ENABLE_TLS
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#endif

namespace oxnb::search {

// Constant-time / compiler-barrier memory zeroization
inline void explicit_zeroize(void* ptr, size_t len) noexcept {
    if (!ptr || len == 0) return;
#ifdef OXNB_ENABLE_TLS
    OPENSSL_cleanse(ptr, len);
#else
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) *p++ = 0;
#endif
}

inline std::string bytes_to_hex(const uint8_t* data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0x0F]);
        out.push_back(kHex[data[i] & 0x0F]);
    }
    return out;
}

inline bool hex_to_bytes(std::string_view hex, std::vector<uint8_t>& out) {
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = nib(hex[i]);
        int lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

// Self-contained FIPS 180-4 SHA-256 (works in both 0-dependency and TLS=1 builds)
class Sha256 {
public:
    static std::array<uint8_t, 32> digest(std::string_view input) {
        static constexpr uint32_t k[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
        };
        auto rotr = [](uint32_t x, uint32_t n) -> uint32_t { return (x >> n) | (x << (32u - n)); };

        uint32_t h[8] = {
            0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
            0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
        };

        std::vector<uint8_t> msg(input.begin(), input.end());
        uint64_t bit_len = static_cast<uint64_t>(msg.size()) * 8ULL;
        msg.push_back(0x80);
        while ((msg.size() % 64) != 56) msg.push_back(0x00);
        for (int i = 7; i >= 0; --i) {
            msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFFu));
        }

        for (size_t off = 0; off < msg.size(); off += 64) {
            uint32_t w[64];
            for (int i = 0; i < 16; ++i) {
                w[i] = (static_cast<uint32_t>(msg[off + i * 4]) << 24) |
                       (static_cast<uint32_t>(msg[off + i * 4 + 1]) << 16) |
                       (static_cast<uint32_t>(msg[off + i * 4 + 2]) << 8) |
                       static_cast<uint32_t>(msg[off + i * 4 + 3]);
            }
            for (int i = 16; i < 64; ++i) {
                uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
                uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }

            uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
            uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
            for (int i = 0; i < 64; ++i) {
                uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                uint32_t ch = (e & f) ^ ((~e) & g);
                uint32_t t1 = hh + S1 + ch + k[i] + w[i];
                uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                uint32_t t2 = S0 + maj;

                hh = g; g = f; f = e; e = d + t1;
                d = c; c = b; b = a; a = t1 + t2;
            }
            h[0] += a; h[1] += b; h[2] += c; h[3] += d;
            h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        }

        std::array<uint8_t, 32> out{};
        for (int i = 0; i < 8; ++i) {
            out[static_cast<size_t>(i * 4)]     = static_cast<uint8_t>((h[i] >> 24) & 0xFFu);
            out[static_cast<size_t>(i * 4 + 1)] = static_cast<uint8_t>((h[i] >> 16) & 0xFFu);
            out[static_cast<size_t>(i * 4 + 2)] = static_cast<uint8_t>((h[i] >> 8) & 0xFFu);
            out[static_cast<size_t>(i * 4 + 3)] = static_cast<uint8_t>(h[i] & 0xFFu);
        }
        return out;
    }

    static std::string hex(std::string_view input) {
        auto d = digest(input);
        return bytes_to_hex(d.data(), d.size());
    }
};

// AES-256-GCM AEAD Encryption-at-Rest (OpenSSL 3 EVP when OXNB_ENABLE_TLS is defined)
class AeadCipher {
public:
    AeadCipher() = default;
    ~AeadCipher() { clear_key(); }

    AeadCipher(const AeadCipher&) = delete;
    AeadCipher& operator=(const AeadCipher&) = delete;

    bool set_key_hex(std::string_view key_hex, std::string& err) {
        std::vector<uint8_t> raw;
        if (!hex_to_bytes(key_hex, raw) || raw.size() != 32) {
            err = "Encryption key must be exactly 64 hex characters (256-bit AES key)";
            return false;
        }
#ifndef OXNB_ENABLE_TLS
        explicit_zeroize(raw.data(), raw.size());
        err = "AEAD encryption-at-rest requires building with TLS=1 (OpenSSL 3 EVP)";
        return false;
#else
        std::memcpy(key_.data(), raw.data(), 32);
        explicit_zeroize(raw.data(), raw.size());
        enabled_ = true;
        return true;
#endif
    }

    void clear_key() noexcept {
        explicit_zeroize(key_.data(), key_.size());
        enabled_ = false;
    }

    bool enabled() const noexcept { return enabled_; }

    // Encrypts plaintext into "ENC1:<24-hex-nonce>:<32-hex-tag>:<hex-ciphertext>" with AAD binding
    bool encrypt_record(std::string_view plaintext, std::string_view aad, std::string& out_encoded) const {
        if (!enabled_) {
            out_encoded.assign(plaintext);
            return true;
        }
#ifndef OXNB_ENABLE_TLS
        (void)aad;
        return false;
#else
        uint8_t nonce[12];
        if (RAND_bytes(nonce, sizeof(nonce)) != 1) return false;

        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx) return false;

        std::vector<uint8_t> ct(plaintext.size() + 16);
        uint8_t tag[16];
        int len = 0, ct_len = 0;
        bool ok = false;

        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, sizeof(nonce), nullptr) == 1 &&
            EVP_EncryptInit_ex(ctx, nullptr, nullptr, key_.data(), nonce) == 1) {
            ok = true;
            if (!aad.empty()) {
                int aad_len = 0;
                if (EVP_EncryptUpdate(ctx, nullptr, &aad_len,
                                      reinterpret_cast<const uint8_t*>(aad.data()),
                                      static_cast<int>(aad.size())) != 1) {
                    ok = false;
                }
            }
            if (ok && !plaintext.empty()) {
                if (EVP_EncryptUpdate(ctx, ct.data(), &len,
                                      reinterpret_cast<const uint8_t*>(plaintext.data()),
                                      static_cast<int>(plaintext.size())) != 1) {
                    ok = false;
                }
                ct_len = len;
            }
            if (ok) {
                if (EVP_EncryptFinal_ex(ctx, ct.data() + ct_len, &len) != 1) {
                    ok = false;
                } else {
                    ct_len += len;
                    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, sizeof(tag), tag) != 1) {
                        ok = false;
                    }
                }
            }
        }
        EVP_CIPHER_CTX_free(ctx);
        if (!ok) return false;

        out_encoded.clear();
        out_encoded.reserve(5 + 24 + 1 + 32 + 1 + static_cast<size_t>(ct_len) * 2);
        out_encoded += "ENC1:";
        out_encoded += bytes_to_hex(nonce, sizeof(nonce));
        out_encoded.push_back(':');
        out_encoded += bytes_to_hex(tag, sizeof(tag));
        out_encoded.push_back(':');
        out_encoded += bytes_to_hex(ct.data(), static_cast<size_t>(ct_len));
        return true;
#endif
    }

    // Decrypts "ENC1:<nonce>:<tag>:<ct>" and verifies 128-bit GCM auth tag + AAD
    bool decrypt_record(std::string_view encoded, std::string_view aad, std::string& out_plain) const {
        if (encoded.size() < 5 || encoded.substr(0, 5) != "ENC1:") {
            if (enabled_) return false;  // Refuse plaintext records when encryption-at-rest is enforced!
            out_plain.assign(encoded);
            return true;
        }
        if (!enabled_) return false;  // Encrypted record but no key loaded!
#ifndef OXNB_ENABLE_TLS
        (void)aad;
        return false;
#else
        size_t c1 = encoded.find(':', 5);
        if (c1 == std::string_view::npos) return false;
        size_t c2 = encoded.find(':', c1 + 1);
        if (c2 == std::string_view::npos) return false;

        std::vector<uint8_t> nonce, tag, ct;
        if (!hex_to_bytes(encoded.substr(5, c1 - 5), nonce) || nonce.size() != 12) return false;
        if (!hex_to_bytes(encoded.substr(c1 + 1, c2 - c1 - 1), tag) || tag.size() != 16) return false;
        if (!hex_to_bytes(encoded.substr(c2 + 1), ct)) return false;

        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx) return false;

        std::vector<uint8_t> pt(ct.size() + 16);
        int len = 0, pt_len = 0;
        bool ok = false;

        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) == 1 &&
            EVP_DecryptInit_ex(ctx, nullptr, nullptr, key_.data(), nonce.data()) == 1) {
            ok = true;
            if (!aad.empty()) {
                int aad_len = 0;
                if (EVP_DecryptUpdate(ctx, nullptr, &aad_len,
                                      reinterpret_cast<const uint8_t*>(aad.data()),
                                      static_cast<int>(aad.size())) != 1) {
                    ok = false;
                }
            }
            if (ok && !ct.empty()) {
                if (EVP_DecryptUpdate(ctx, pt.data(), &len, ct.data(), static_cast<int>(ct.size())) != 1) {
                    ok = false;
                }
                pt_len = len;
            }
            if (ok) {
                if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag.size()), tag.data()) != 1 ||
                    EVP_DecryptFinal_ex(ctx, pt.data() + pt_len, &len) != 1) {
                    ok = false;
                } else {
                    pt_len += len;
                }
            }
        }
        EVP_CIPHER_CTX_free(ctx);
        if (!ok) {
            explicit_zeroize(pt.data(), pt.size());
            return false;
        }
        out_plain.assign(reinterpret_cast<const char*>(pt.data()), static_cast<size_t>(pt_len));
        explicit_zeroize(pt.data(), pt.size());
        return true;
#endif
    }

private:
    bool enabled_ = false;
    std::array<uint8_t, 32> key_{};
};

}  // namespace oxnb::search
