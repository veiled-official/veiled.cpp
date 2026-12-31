#include "veiled/gateway.hpp"
#include "veiled/rest.hpp"

#include <cctype>
#include <cstdlib>
#include <stdexcept>

namespace veiled {
namespace {

constexpr uint8_t kZlibSuffix[4] = {0x00, 0x00, 0xFF, 0xFF};

bool has_zlib_suffix(const std::vector<uint8_t>& buf) noexcept {
    if (buf.size() < 4) return false;
    const std::size_t n = buf.size();
    return buf[n - 4] == kZlibSuffix[0] && buf[n - 3] == kZlibSuffix[1] &&
        buf[n - 2] == kZlibSuffix[2] && buf[n - 1] == kZlibSuffix[3];
}

std::optional<int64_t> extract_json_int(std::string_view json, std::string_view key) {
    std::string needle;
    needle.reserve(key.size() + 2);
    needle.push_back('"');
    needle.append(key);
    needle.push_back('"');
    std::size_t pos = 0;
    while ((pos = json.find(needle, pos)) != std::string_view::npos) {
        std::size_t colon = json.find(':', pos + needle.size());
        if (colon == std::string_view::npos) return std::nullopt;
        ++colon;
        while (colon < json.size() && std::isspace(static_cast<unsigned char>(json[colon]))) {
            ++colon;
        }
        if (colon < json.size() &&
            (std::isdigit(static_cast<unsigned char>(json[colon])) || json[colon] == '-')) {
            std::string tail(json.substr(colon, 24));
            char* end = nullptr;
            const long long val = std::strtoll(tail.c_str(), &end, 10);
            if (end != tail.c_str()) {
                return static_cast<int64_t>(val);
            }
        }
        pos += needle.size();
    }
    return std::nullopt;
}

std::optional<std::string> extract_json_string(std::string_view json, std::string_view key) {
    std::string needle;
    needle.reserve(key.size() + 2);
    needle.push_back('"');
    needle.append(key);
    needle.push_back('"');
    std::size_t pos = 0;
    while ((pos = json.find(needle, pos)) != std::string_view::npos) {
        std::size_t colon = json.find(':', pos + needle.size());
        if (colon == std::string_view::npos) return std::nullopt;
        ++colon;
        while (colon < json.size() && std::isspace(static_cast<unsigned char>(json[colon]))) {
            ++colon;
        }
        if (colon < json.size() && json[colon] == '"') {
            ++colon;
            std::string out;
            while (colon < json.size() && json[colon] != '"') {
                if (json[colon] == '\\' && colon + 1 < json.size()) {
                    ++colon;
                    switch (json[colon]) {
                        case '"': out.push_back('"'); break;
                        case '\\': out.push_back('\\'); break;
                        case '/': out.push_back('/'); break;
                        case 'n': out.push_back('\n'); break;
                        case 'r': out.push_back('\r'); break;
                        case 't': out.push_back('\t'); break;
                        default: out.push_back(json[colon]); break;
                    }
                } else {
                    out.push_back(json[colon]);
                }
                ++colon;
            }
            if (colon < json.size() && json[colon] == '"') {
                return out;
            }
        }
        pos += needle.size();
    }
    return std::nullopt;
}

}

ZlibStreamInflater::ZlibStreamInflater() {
    if (inflateInit(&stream_) != Z_OK) {
        throw std::runtime_error("Failed to initialize zlib inflater");
    }
    initialized_ = true;
}

ZlibStreamInflater::~ZlibStreamInflater() {
    if (initialized_) {
        inflateEnd(&stream_);
    }
}

void ZlibStreamInflater::reset() {
    pending_.clear();
    if (initialized_) {
        inflateEnd(&stream_);
        initialized_ = false;
    }
    stream_ = z_stream{};
    if (inflateInit(&stream_) != Z_OK) {
        throw std::runtime_error("Failed to re-initialize zlib inflater");
    }
    initialized_ = true;
}

std::optional<std::string> ZlibStreamInflater::push(const uint8_t* data, std::size_t len) {
    return push(std::span<const uint8_t>(data, len));
}

std::optional<std::string> ZlibStreamInflater::push(std::span<const uint8_t> chunk) {
    pending_.insert(pending_.end(), chunk.begin(), chunk.end());
    if (!has_zlib_suffix(pending_)) {
        return std::nullopt;
    }

    stream_.next_in = pending_.data();
    stream_.avail_in = static_cast<uInt>(pending_.size());

    std::string output;
    char out_buf[16384];

    int rc = Z_OK;
    do {
        stream_.next_out = reinterpret_cast<Bytef*>(out_buf);
        stream_.avail_out = static_cast<uInt>(sizeof(out_buf));
        rc = inflate(&stream_, Z_SYNC_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) {
            pending_.clear();
            throw std::runtime_error("zlib inflate failed with code " + std::to_string(rc));
        }
        const std::size_t produced = sizeof(out_buf) - stream_.avail_out;
        if (produced > 0) {
            output.append(out_buf, produced);
        }
    } while (stream_.avail_out == 0);

    pending_.clear();
    return output;
}

GatewayClient::GatewayClient(std::string token, uint64_t intents, std::string base_url)
    : token_(std::move(token)), intents_(intents), base_url_(std::move(base_url)) {}

std::string GatewayClient::build_gateway_url(
    std::string_view base_url,
    int version,
    std::string_view encoding,
    bool compress_zlib_stream) {
    std::string out(base_url);
    while (!out.empty() && out.back() == '/') {
        out.pop_back();
    }
    out += "/?v=" + std::to_string(version) + "&encoding=" + std::string(encoding);
    if (compress_zlib_stream) {
        out += "&compress=zlib-stream";
    }
    return out;
}

std::string GatewayClient::url(bool compress_zlib_stream) const {
    return build_gateway_url(base_url_, 10, "json", compress_zlib_stream);
}

std::string GatewayClient::build_identify(
    std::string_view token,
    uint64_t intents,
    std::string_view os,
    std::string_view browser,
    std::string_view device,
    int shard_id,
    int shard_count) {
    std::string payload = "{\"op\":2,\"d\":{\"token\":\"";
    payload += json_escape(token);
    payload += "\",\"intents\":";
    payload += std::to_string(intents);
    payload += ",\"properties\":{\"os\":\"";
    payload += json_escape(os);
    payload += "\",\"browser\":\"";
    payload += json_escape(browser);
    payload += "\",\"device\":\"";
    payload += json_escape(device);
    payload += "\"}";
    if (shard_id >= 0 && shard_count > 0) {
        payload += ",\"shard\":[" + std::to_string(shard_id) + "," + std::to_string(shard_count) +
            "]";
    }
    payload += "}}";
    return payload;
}

std::string GatewayClient::build_heartbeat(std::optional<int64_t> sequence) {
    if (sequence.has_value()) {
        return "{\"op\":1,\"d\":" + std::to_string(*sequence) + "}";
    }
    return "{\"op\":1,\"d\":null}";
}

std::string GatewayClient::build_resume(
    std::string_view token, std::string_view session_id, int64_t sequence) {
    return "{\"op\":6,\"d\":{\"token\":\"" + json_escape(token) + "\",\"session_id\":\"" +
        json_escape(session_id) + "\",\"seq\":" + std::to_string(sequence) + "}}";
}

std::string GatewayClient::build_voice_state_update(
    std::string_view guild_id,
    std::optional<std::string_view> channel_id,
    bool self_mute,
    bool self_deaf) {
    std::string payload = "{\"op\":4,\"d\":{\"guild_id\":\"" + json_escape(guild_id) +
        "\",\"channel_id\":";
    if (channel_id.has_value() && !channel_id->empty()) {
        payload.push_back('"');
        payload.append(json_escape(*channel_id));
        payload.push_back('"');
    } else {
        payload += "null";
    }
    payload += ",\"self_mute\":";
    payload += (self_mute ? "true" : "false");
    payload += ",\"self_deaf\":";
    payload += (self_deaf ? "true" : "false");
    payload += "}}";
    return payload;
}

std::string GatewayClient::build_request_guild_members(
    std::string_view guild_id, std::string_view query, int limit) {
    return "{\"op\":8,\"d\":{\"guild_id\":\"" + json_escape(guild_id) + "\",\"query\":\"" +
        json_escape(query) + "\",\"limit\":" + std::to_string(limit) + "}}";
}

std::string GatewayClient::identify_payload(int shard_id, int shard_count) const {
    return build_identify(token_, intents_, "linux", "veiled.cpp", "veiled.cpp", shard_id, shard_count);
}

std::string GatewayClient::heartbeat_payload() const {
    return build_heartbeat(last_sequence_);
}

std::string GatewayClient::resume_payload() const {
    return build_resume(token_, session_id_, last_sequence_.value_or(0));
}

GatewayFrame GatewayClient::process_text_frame(std::string_view json) {
    GatewayFrame frame;
    frame.raw_json = std::string(json);

    if (const auto op = extract_json_int(json, "op"); op.has_value()) {
        frame.op = static_cast<int>(*op);
    }
    frame.s = extract_json_int(json, "s");
    frame.t = extract_json_string(json, "t");

    if (frame.s.has_value()) {
        last_sequence_ = frame.s;
    }

    if (frame.op == opcode::HELLO) {
        frame.heartbeat_interval_ms = extract_json_int(json, "heartbeat_interval");
        if (frame.heartbeat_interval_ms.has_value()) {
            heartbeat_interval_ms_ = frame.heartbeat_interval_ms;
        }
    } else if (frame.op == opcode::HEARTBEAT_ACK) {
        heartbeat_acked_ = true;
    } else if (frame.op == opcode::DISPATCH && frame.t.has_value() && *frame.t == "READY") {
        if (const auto sid = extract_json_string(json, "session_id"); sid.has_value()) {
            session_id_ = *sid;
        }
        if (const auto rurl = extract_json_string(json, "resume_gateway_url"); rurl.has_value()) {
            resume_gateway_url_ = *rurl;
        }
    }

    return frame;
}

std::optional<GatewayFrame> GatewayClient::process_binary_frame(std::span<const uint8_t> chunk) {
    auto inflated = inflater_.push(chunk);
    if (!inflated.has_value()) {
        return std::nullopt;
    }
    return process_text_frame(*inflated);
}

void GatewayClient::reset_inflater() {
    inflater_.reset();
}

void GatewayClient::set_session(std::string session_id, int64_t sequence) {
    session_id_ = std::move(session_id);
    last_sequence_ = sequence;
}

}
