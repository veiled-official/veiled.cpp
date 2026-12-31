#pragma once

#include <array>
#include <string>
#include <string_view>

namespace veiled::compat::dpp {

inline constexpr std::string_view kApiBase = "https://api.veiled.lol/api/v10";

inline constexpr std::string_view kApiHost = "https://api.veiled.lol";

inline constexpr std::string_view kGatewayUrl =
    "wss://gateway.veiled.lol/?v=10&encoding=json&compress=zlib-stream";

inline constexpr std::string_view kGatewayUrlUncompressed =
    "wss://gateway.veiled.lol/?v=10&encoding=json";

inline constexpr std::string_view kCdnBase = "https://cdn.veiled.lol";

inline std::string api_base() {
    return std::string(kApiBase);
}

inline std::string gateway_url(bool compress_zlib_stream = true) {
    return std::string(compress_zlib_stream ? kGatewayUrl : kGatewayUrlUncompressed);
}

inline std::string cdn_base() {
    return std::string(kCdnBase);
}

struct ClusterEndpoints {
    std::string api_base_url = std::string(kApiBase);
    std::string gateway_ws_url = std::string(kGatewayUrl);
    std::string cdn_base_url = std::string(kCdnBase);
};

inline std::string rewrite_url(std::string_view url) {
    struct RewriteRule {
        std::string_view from;
        std::string_view to;
    };

    static constexpr std::array<RewriteRule, 8> kRules = {{
        {"https://canary.discord.com/api", "https://api.veiled.lol/api"},
        {"https://ptb.discord.com/api", "https://api.veiled.lol/api"},
        {"https://discord.com/api", "https://api.veiled.lol/api"},
        {"https://discordapp.com/api", "https://api.veiled.lol/api"},
        {"wss://gateway.discord.gg", "wss://gateway.veiled.lol"},
        {"https://gateway.discord.gg", "https://gateway.veiled.lol"},
        {"https://cdn.discordapp.com", "https://cdn.veiled.lol"},
        {"https://media.discordapp.net", "https://cdn.veiled.lol"},
    }};

    for (const auto& rule : kRules) {
        if (url.size() >= rule.from.size() && url.substr(0, rule.from.size()) == rule.from) {

            const bool at_end = (url.size() == rule.from.size());
            const char next = at_end ? '\0' : url[rule.from.size()];
            if (at_end || next == '/' || next == '?' || next == '#' || next == ':') {
                std::string result;
                result.reserve(rule.to.size() + (url.size() - rule.from.size()));
                result.append(rule.to);
                result.append(url.substr(rule.from.size()));
                return result;
            }
        }
    }

    return std::string(url);
}

}
