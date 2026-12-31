#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace veiled {

bool hex_decode(std::string_view hex, std::vector<uint8_t>& out) noexcept;

std::string hex_encode(std::span<const uint8_t> data);

bool verify_interaction_signature(
    std::string_view public_key_hex,
    std::string_view signature_hex,
    std::string_view timestamp,
    std::string_view raw_body) noexcept;

}
