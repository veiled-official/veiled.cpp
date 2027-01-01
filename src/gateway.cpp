#include "veiled/gateway.hpp"
#include "veiled/rest.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <stdexcept>

namespace veiled {
namespace {

constexpr uint8_t kZlibSuffix[4] = {0x00, 0x00, 0xFF, 0xFF};
constexpr std::string_view kWsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

struct ParsedWsUrl {
    bool use_tls = false;
    std::string host;
    std::string port;
    std::string host_header;
    std::string target;
};

std::optional<ParsedWsUrl> parse_ws_url(std::string_view raw) {
    ParsedWsUrl out;
    std::size_t pos = 0;
    if (raw.starts_with("wss://")) {
        out.use_tls = true;
        pos = 6;
    } else if (raw.starts_with("ws://")) {
        out.use_tls = false;
        pos = 5;
    } else {
        return std::nullopt;
    }

    const std::size_t slash = raw.find('/', pos);
    const std::size_t query = raw.find('?', pos);
    const std::size_t auth_end = std::min(slash, query);
    const std::string_view authority =
        (auth_end == std::string_view::npos) ? raw.substr(pos) : raw.substr(pos, auth_end - pos);
    if (authority.empty()) {
        return std::nullopt;
    }

    out.host_header = std::string(authority);
    if (authority.front() == '[') {
        const std::size_t close_br = authority.find(']');
        if (close_br == std::string_view::npos) {
            return std::nullopt;
        }
        out.host = std::string(authority.substr(1, close_br - 1));
        if (close_br + 1 < authority.size() && authority[close_br + 1] == ':') {
            out.port = std::string(authority.substr(close_br + 2));
        }
    } else {
        const std::size_t colon = authority.rfind(':');
        if (colon != std::string_view::npos) {
            out.host = std::string(authority.substr(0, colon));
            out.port = std::string(authority.substr(colon + 1));
        } else {
            out.host = std::string(authority);
        }
    }
    if (out.port.empty()) {
        out.port = out.use_tls ? "443" : "80";
    }

    if (auth_end == std::string_view::npos) {
        out.target = "/";
    } else if (raw[auth_end] == '?') {
        out.target = "/" + std::string(raw.substr(auth_end));
    } else {
        out.target = std::string(raw.substr(auth_end));
    }
    return out;
}

std::string base64_encode_bytes(const uint8_t* data, std::size_t len) {
    if (len == 0) return {};
    std::string out(((len + 2) / 3) * 4 + 1, '\0');
    const int n = EVP_EncodeBlock(
        reinterpret_cast<unsigned char*>(out.data()),
        reinterpret_cast<const unsigned char*>(data),
        static_cast<int>(len));
    if (n < 0) return {};
    out.resize(static_cast<std::size_t>(n));
    return out;
}

std::string compute_ws_accept(std::string_view sec_key) {
    std::string combined;
    combined.reserve(sec_key.size() + kWsGuid.size());
    combined.append(sec_key);
    combined.append(kWsGuid);

    uint8_t digest[20]{};
    unsigned int digest_len = 0;
    if (EVP_Digest(
            combined.data(),
            combined.size(),
            digest,
            &digest_len,
            EVP_sha1(),
            nullptr) != 1 ||
        digest_len != 20) {
        return {};
    }
    return base64_encode_bytes(digest, digest_len);
}

std::string ascii_lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

std::string trim_ws(std::string_view s) {
    std::size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    std::size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return std::string(s.substr(b, e - b));
}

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

GatewayClient::~GatewayClient() {
    close();
}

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

bool GatewayClient::ws_write_all(const uint8_t* data, std::size_t len) {
    std::size_t sent = 0;
    while (sent < len) {
        if (ssl_ != nullptr) {
            const int chunk = static_cast<int>(std::min<std::size_t>(len - sent, 16384));
            const int n = SSL_write(ssl_, data + sent, chunk);
            if (n <= 0) return false;
            sent += static_cast<std::size_t>(n);
        } else if (sock_fd_ >= 0) {
            const ssize_t n = ::send(sock_fd_, data + sent, len - sent, MSG_NOSIGNAL);
            if (n <= 0) return false;
            sent += static_cast<std::size_t>(n);
        } else {
            return false;
        }
    }
    return true;
}

bool GatewayClient::ws_read_exact(uint8_t* dst, std::size_t len) {
    std::size_t got = 0;
    while (got < len) {
        if (read_pos_ < read_buf_.size()) {
            const std::size_t avail = read_buf_.size() - read_pos_;
            const std::size_t take = std::min(avail, len - got);
            std::memcpy(dst + got, read_buf_.data() + read_pos_, take);
            read_pos_ += take;
            got += take;
            if (read_pos_ == read_buf_.size()) {
                read_buf_.clear();
                read_pos_ = 0;
            }
            continue;
        }

        uint8_t tmp[4096];
        ssize_t n = 0;
        if (ssl_ != nullptr) {
            n = SSL_read(ssl_, tmp, static_cast<int>(sizeof(tmp)));
        } else if (sock_fd_ >= 0) {
            n = ::recv(sock_fd_, tmp, sizeof(tmp), 0);
        } else {
            return false;
        }
        if (n <= 0) return false;
        read_buf_.assign(tmp, tmp + n);
        read_pos_ = 0;
    }
    return true;
}

bool GatewayClient::send_ws_frame(uint8_t opcode, const uint8_t* data, std::size_t len) {
    std::lock_guard<std::mutex> lock(write_mu_);
    if (sock_fd_ < 0) return false;

    uint8_t mask[4]{};
    if (RAND_bytes(mask, static_cast<int>(sizeof(mask))) != 1) {
        return false;
    }

    if ((len != 0 && data == nullptr) || len > 64ULL * 1024ULL * 1024ULL) return false;
    const std::size_t header = len <= 125 ? 2 : len <= 65535 ? 4 : 10;
    std::vector<uint8_t> frame(header + sizeof(mask) + len);
    frame[0] = static_cast<uint8_t>(0x80u | (opcode & 0x0Fu));
    if (header == 2) {
        frame[1] = static_cast<uint8_t>(0x80u | len);
    } else if (header == 4) {
        frame[1] = 0xFE;
        frame[2] = static_cast<uint8_t>((len >> 8) & 0xFFu);
        frame[3] = static_cast<uint8_t>(len & 0xFFu);
    } else {
        frame[1] = 0xFF;
        const uint64_t ulen = static_cast<uint64_t>(len);
        for (std::size_t i = 0; i < 8; ++i) {
            frame[2 + i] = static_cast<uint8_t>((ulen >> (56 - 8 * i)) & 0xFFu);
        }
    }
    for (std::size_t i = 0; i < sizeof(mask); ++i) frame[header + i] = mask[i];
    for (std::size_t i = 0; i < len; ++i) {
        frame[header + sizeof(mask) + i] = static_cast<uint8_t>(data[i] ^ mask[i % 4]);
    }
    return ws_write_all(frame.data(), frame.size());
}

bool GatewayClient::read_ws_message(uint8_t& out_opcode, std::vector<uint8_t>& out_payload) {
    out_opcode = 0;
    out_payload.clear();

    while (true) {
        uint8_t hdr[2]{};
        if (!ws_read_exact(hdr, 2)) {
            return false;
        }

        const bool fin = (hdr[0] & 0x80u) != 0;
        const uint8_t op = static_cast<uint8_t>(hdr[0] & 0x0Fu);
        const bool masked = (hdr[1] & 0x80u) != 0;
        uint64_t payload_len = static_cast<uint64_t>(hdr[1] & 0x7Fu);

        if (payload_len == 126) {
            uint8_t ext[2]{};
            if (!ws_read_exact(ext, 2)) return false;
            payload_len = (static_cast<uint64_t>(ext[0]) << 8) | static_cast<uint64_t>(ext[1]);
        } else if (payload_len == 127) {
            uint8_t ext[8]{};
            if (!ws_read_exact(ext, 8)) return false;
            payload_len = 0;
            for (int i = 0; i < 8; ++i) {
                payload_len = (payload_len << 8) | static_cast<uint64_t>(ext[i]);
            }
        }

        if (payload_len > 64ULL * 1024ULL * 1024ULL) {
            return false;
        }

        uint8_t mask[4]{};
        if (masked && !ws_read_exact(mask, 4)) {
            return false;
        }

        std::vector<uint8_t> chunk(static_cast<std::size_t>(payload_len));
        if (payload_len > 0 && !ws_read_exact(chunk.data(), chunk.size())) {
            return false;
        }
        if (masked) {
            for (std::size_t i = 0; i < chunk.size(); ++i) {
                chunk[i] ^= mask[i % 4];
            }
        }

        if (op == 0x9u) {
            (void)send_ws_frame(0xAu, chunk.data(), chunk.size());
            continue;
        }
        if (op == 0xAu) {
            continue;
        }
        if (op == 0x8u) {
            uint8_t close_body[2] = {0x03, 0xE8};
            if (chunk.size() >= 2) {
                close_body[0] = chunk[0];
                close_body[1] = chunk[1];
            }
            (void)send_ws_frame(0x8u, close_body, sizeof(close_body));
            return false;
        }

        if (op == 0x1u || op == 0x2u) {
            out_opcode = op;
            out_payload.insert(out_payload.end(), chunk.begin(), chunk.end());
        } else if (op == 0x0u) {
            out_payload.insert(out_payload.end(), chunk.begin(), chunk.end());
        } else {
            return false;
        }

        if (fin) {
            return true;
        }
    }
}

bool GatewayClient::connect(bool compress_zlib_stream, std::string_view override_url) {
    close();
    reset_inflater();

    std::string full_url;
    if (!override_url.empty()) {
        full_url = std::string(override_url);
        if (full_url.find('?') == std::string::npos) {
            full_url = build_gateway_url(full_url, 10, "json", compress_zlib_stream);
        }
    } else if (!session_id_.empty() && last_sequence_.has_value() && !resume_gateway_url_.empty()) {
        full_url = build_gateway_url(resume_gateway_url_, 10, "json", compress_zlib_stream);
    } else {
        full_url = url(compress_zlib_stream);
    }

    const auto parsed = parse_ws_url(full_url);
    if (!parsed.has_value()) {
        return false;
    }

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* res = nullptr;
    if (::getaddrinfo(parsed->host.c_str(), parsed->port.c_str(), &hints, &res) != 0 || !res) {
        return false;
    }

    int fd = -1;
    for (addrinfo* rp = res; rp != nullptr; rp = rp->ai_next) {
        fd = ::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;
        if (::connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) {
            break;
        }
        ::close(fd);
        fd = -1;
    }
    ::freeaddrinfo(res);

    if (fd < 0) {
        return false;
    }

    sock_fd_ = fd;

    if (parsed->use_tls) {
        ssl_ctx_ = SSL_CTX_new(TLS_client_method());
        if (!ssl_ctx_) {
            close();
            return false;
        }
        SSL_CTX_set_default_verify_paths(ssl_ctx_);
        ssl_ = SSL_new(ssl_ctx_);
        if (!ssl_) {
            close();
            return false;
        }
        SSL_set_tlsext_host_name(ssl_, parsed->host.c_str());
        SSL_set_fd(ssl_, sock_fd_);
        if (SSL_connect(ssl_) != 1) {
            close();
            return false;
        }
    }

    uint8_t key_raw[16]{};
    if (RAND_bytes(key_raw, static_cast<int>(sizeof(key_raw))) != 1) {
        close();
        return false;
    }
    const std::string sec_key = base64_encode_bytes(key_raw, sizeof(key_raw));

    std::string req;
    req.reserve(256);
    req += "GET " + parsed->target + " HTTP/1.1\r\n";
    req += "Host: " + parsed->host_header + "\r\n";
    req += "Upgrade: websocket\r\n";
    req += "Connection: Upgrade\r\n";
    req += "Sec-WebSocket-Key: " + sec_key + "\r\n";
    req += "Sec-WebSocket-Version: 13\r\n";
    req += "User-Agent: VeiledBot (https://github.com/veiled-official/veiled.cpp, 0.1.0)\r\n\r\n";

    if (!ws_write_all(reinterpret_cast<const uint8_t*>(req.data()), req.size())) {
        close();
        return false;
    }

    std::string resp_raw;
    std::size_t hdr_end = std::string::npos;
    uint8_t tmp[4096];
    while (hdr_end == std::string::npos) {
        ssize_t n = 0;
        if (ssl_ != nullptr) {
            n = SSL_read(ssl_, tmp, static_cast<int>(sizeof(tmp)));
        } else {
            n = ::recv(sock_fd_, tmp, sizeof(tmp), 0);
        }
        if (n <= 0) {
            close();
            return false;
        }
        resp_raw.append(reinterpret_cast<const char*>(tmp), static_cast<std::size_t>(n));
        hdr_end = resp_raw.find("\r\n\r\n");
        if (resp_raw.size() > 65536 && hdr_end == std::string::npos) {
            close();
            return false;
        }
    }

    const std::string hdr_block = resp_raw.substr(0, hdr_end);
    if (resp_raw.size() > hdr_end + 4) {
        const std::size_t tail_off = hdr_end + 4;
        read_buf_.assign(
            reinterpret_cast<const uint8_t*>(resp_raw.data() + tail_off),
            reinterpret_cast<const uint8_t*>(resp_raw.data() + resp_raw.size()));
        read_pos_ = 0;
    }

    const std::size_t first_crlf = hdr_block.find("\r\n");
    const std::string_view status_line =
        (first_crlf == std::string::npos) ? std::string_view(hdr_block)
                                          : std::string_view(hdr_block).substr(0, first_crlf);
    if (status_line.find(" 101") == std::string_view::npos) {
        close();
        return false;
    }

    const std::string expected_accept = compute_ws_accept(sec_key);
    bool accept_ok = false;
    std::size_t line_start = (first_crlf == std::string::npos) ? hdr_block.size() : first_crlf + 2;
    while (line_start < hdr_block.size()) {
        std::size_t line_end = hdr_block.find("\r\n", line_start);
        if (line_end == std::string::npos) line_end = hdr_block.size();
        const std::string_view line(hdr_block.data() + line_start, line_end - line_start);
        const std::size_t colon = line.find(':');
        if (colon != std::string_view::npos) {
            if (ascii_lower(trim_ws(line.substr(0, colon))) == "sec-websocket-accept") {
                if (trim_ws(line.substr(colon + 1)) == expected_accept) {
                    accept_ok = true;
                }
            }
        }
        line_start = (line_end == hdr_block.size()) ? hdr_block.size() : line_end + 2;
    }

    if (!accept_ok) {
        close();
        return false;
    }

    heartbeat_acked_ = true;
    return true;
}

bool GatewayClient::send_text(std::string_view text) {
    return send_ws_frame(0x1u, reinterpret_cast<const uint8_t*>(text.data()), text.size());
}

bool GatewayClient::send_heartbeat() {
    heartbeat_acked_ = false;
    return send_text(heartbeat_payload());
}

std::optional<GatewayFrame> GatewayClient::read_frame() {
    while (true) {
        uint8_t opcode = 0;
        std::vector<uint8_t> payload;
        if (!read_ws_message(opcode, payload)) {
            return std::nullopt;
        }
        if (opcode == 0x1u) {
            return process_text_frame(
                std::string_view(reinterpret_cast<const char*>(payload.data()), payload.size()));
        }
        if (opcode == 0x2u) {
            auto frame = process_binary_frame(payload);
            if (frame.has_value()) {
                return frame;
            }
        }
    }
}

bool GatewayClient::connect_and_run(
    const std::function<bool(const GatewayFrame&)>& on_frame, bool compress_zlib_stream) {
    if (!connect(compress_zlib_stream)) {
        return false;
    }

    while (auto frame = read_frame()) {
        if (frame->op == opcode::HELLO) {
            bool ok = false;
            if (!session_id_.empty() && last_sequence_.has_value()) {
                ok = send_text(resume_payload());
            } else {
                ok = send_text(identify_payload());
            }
            if (!ok) {
                close();
                return false;
            }
        } else if (frame->op == opcode::HEARTBEAT) {
            if (!send_heartbeat()) {
                close();
                return false;
            }
        }

        if (on_frame && !on_frame(*frame)) {
            break;
        }
    }

    close();
    return true;
}

void GatewayClient::close() {
    if (sock_fd_ >= 0) {
        const uint8_t close_body[2] = {0x03, 0xE8};
        (void)send_ws_frame(0x8u, close_body, sizeof(close_body));
    }
    if (ssl_ != nullptr) {
        SSL_shutdown(ssl_);
        SSL_free(ssl_);
        ssl_ = nullptr;
    }
    if (ssl_ctx_ != nullptr) {
        SSL_CTX_free(ssl_ctx_);
        ssl_ctx_ = nullptr;
    }
    if (sock_fd_ >= 0) {
        ::shutdown(sock_fd_, SHUT_RDWR);
        ::close(sock_fd_);
        sock_fd_ = -1;
    }
    read_buf_.clear();
    read_pos_ = 0;
}

}
