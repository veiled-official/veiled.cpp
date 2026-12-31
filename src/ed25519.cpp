#include "veiled/ed25519.hpp"

#include <openssl/evp.h>

#include <memory>
#include <string>
#include <vector>

namespace veiled {
namespace {

int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};

struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); }
};

}

bool hex_decode(std::string_view hex, std::vector<uint8_t>& out) noexcept {
    if (hex.size() % 2 != 0) {
        return false;
    }
    try {
        out.clear();
        out.reserve(hex.size() / 2);
        for (std::size_t i = 0; i < hex.size(); i += 2) {
            int hi = hex_nibble(hex[i]);
            int lo = hex_nibble(hex[i + 1]);
            if (hi < 0 || lo < 0) {
                out.clear();
                return false;
            }
            out.push_back(static_cast<uint8_t>((hi << 4) | lo));
        }
        return true;
    } catch (...) {
        return false;
    }
}

std::string hex_encode(std::span<const uint8_t> data) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (uint8_t b : data) {
        out.push_back(kHex[(b >> 4) & 0x0F]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

bool verify_interaction_signature(
    std::string_view public_key_hex,
    std::string_view signature_hex,
    std::string_view timestamp,
    std::string_view raw_body) noexcept {
    std::vector<uint8_t> pubkey;
    std::vector<uint8_t> sig;
    if (!hex_decode(public_key_hex, pubkey) || pubkey.size() != 32) {
        return false;
    }
    if (!hex_decode(signature_hex, sig) || sig.size() != 64) {
        return false;
    }

    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(
        EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pubkey.data(), pubkey.size()));
    if (!pkey) {
        return false;
    }

    std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> ctx(EVP_MD_CTX_new());
    if (!ctx) {
        return false;
    }

    if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
        return false;
    }

    std::string message;
    try {
        message.reserve(timestamp.size() + raw_body.size());
        message.append(timestamp);
        message.append(raw_body);
    } catch (...) {
        return false;
    }

    const int rc = EVP_DigestVerify(
        ctx.get(),
        sig.data(),
        sig.size(),
        reinterpret_cast<const unsigned char*>(message.data()),
        message.size());
    return rc == 1;
}

}
