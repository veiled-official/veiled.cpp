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

inline std::string strip_trailing_slash(std::string_view s) {
    while (!s.empty() && s.back() == '/') {
        s.remove_suffix(1);
    }
    return std::string(s);
}

inline std::string strip_query(std::string_view s) {
    const auto q = s.find('?');
    if (q != std::string_view::npos) {
        s = s.substr(0, q);
    }
    return strip_trailing_slash(s);
}

inline std::string rewrite_url(std::string_view url, const ClusterEndpoints& endpoints) {
    static constexpr std::array<std::string_view, 4> kApiPrefixes = {{
        "https://canary.discord.com/api",
        "https://ptb.discord.com/api",
        "https://discord.com/api",
        "https://discordapp.com/api",
    }};

    const std::string target_api = strip_trailing_slash(endpoints.api_base_url);
    for (const auto prefix : kApiPrefixes) {
        if (url.size() >= prefix.size() && url.substr(0, prefix.size()) == prefix) {
            const bool at_end = (url.size() == prefix.size());
            const char next = at_end ? '\0' : url[prefix.size()];
            if (at_end || next == '/' || next == '?' || next == '#') {
                std::string_view tail = url.substr(prefix.size());
                if (tail.size() >= 2 && tail[0] == '/' && tail[1] == 'v') {
                    std::size_t idx = 2;
                    while (idx < tail.size() && tail[idx] >= '0' && tail[idx] <= '9') {
                        ++idx;
                    }
                    if (idx > 2 && (idx == tail.size() || tail[idx] == '/' || tail[idx] == '?' || tail[idx] == '#')) {
                        tail = tail.substr(idx);
                    }
                }
                return target_api + std::string(tail);
            }
        }
    }

    static constexpr std::array<std::string_view, 2> kGatewayPrefixes = {{
        "wss://gateway.discord.gg",
        "https://gateway.discord.gg",
    }};

    const std::string target_gw = strip_query(endpoints.gateway_ws_url);
    for (const auto prefix : kGatewayPrefixes) {
        if (url.size() >= prefix.size() && url.substr(0, prefix.size()) == prefix) {
            const bool at_end = (url.size() == prefix.size());
            const char next = at_end ? '\0' : url[prefix.size()];
            if (at_end || next == '/' || next == '?' || next == '#' || next == ':') {
                return target_gw + std::string(url.substr(prefix.size()));
            }
        }
    }

    static constexpr std::array<std::string_view, 2> kCdnPrefixes = {{
        "https://cdn.discordapp.com",
        "https://media.discordapp.net",
    }};

    const std::string target_cdn = strip_trailing_slash(endpoints.cdn_base_url);
    for (const auto prefix : kCdnPrefixes) {
        if (url.size() >= prefix.size() && url.substr(0, prefix.size()) == prefix) {
            const bool at_end = (url.size() == prefix.size());
            const char next = at_end ? '\0' : url[prefix.size()];
            if (at_end || next == '/' || next == '?' || next == '#' || next == ':') {
                return target_cdn + std::string(url.substr(prefix.size()));
            }
        }
    }

    return std::string(url);
}

inline std::string rewrite_url(std::string_view url) {
    return rewrite_url(url, ClusterEndpoints{});
}

}
