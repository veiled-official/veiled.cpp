#pragma once

#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <zlib.h>

typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_st SSL;

namespace veiled {

inline constexpr std::string_view kDefaultGatewayBase = "wss://gateway.veiled.lol";

namespace opcode {
inline constexpr int DISPATCH = 0;
inline constexpr int HEARTBEAT = 1;
inline constexpr int IDENTIFY = 2;
inline constexpr int PRESENCE_UPDATE = 3;
inline constexpr int VOICE_STATE_UPDATE = 4;
inline constexpr int RESUME = 6;
inline constexpr int RECONNECT = 7;
inline constexpr int REQUEST_GUILD_MEMBERS = 8;
inline constexpr int INVALID_SESSION = 9;
inline constexpr int HELLO = 10;
inline constexpr int HEARTBEAT_ACK = 11;
}

class ZlibStreamInflater {
public:
    ZlibStreamInflater();
    ~ZlibStreamInflater();

    ZlibStreamInflater(const ZlibStreamInflater&) = delete;
    ZlibStreamInflater& operator=(const ZlibStreamInflater&) = delete;

    std::optional<std::string> push(std::span<const uint8_t> chunk);
    std::optional<std::string> push(const uint8_t* data, std::size_t len);

    void reset();

private:
    z_stream stream_{};
    bool initialized_ = false;
    std::vector<uint8_t> pending_;
};

struct GatewayFrame {
    int op = -1;
    std::optional<int64_t> s;
    std::optional<std::string> t;
    std::optional<int64_t> heartbeat_interval_ms;
    std::string raw_json;
};

class GatewayClient {
public:
    GatewayClient(
        std::string token,
        uint64_t intents = 513,
        std::string base_url = std::string(kDefaultGatewayBase));
    ~GatewayClient();

    GatewayClient(const GatewayClient&) = delete;
    GatewayClient& operator=(const GatewayClient&) = delete;

    static std::string build_gateway_url(
        std::string_view base_url = kDefaultGatewayBase,
        int version = 10,
        std::string_view encoding = "json",
        bool compress_zlib_stream = true);

    std::string url(bool compress_zlib_stream = true) const;

    static std::string build_identify(
        std::string_view token,
        uint64_t intents,
        std::string_view os = "linux",
        std::string_view browser = "veiled.cpp",
        std::string_view device = "veiled.cpp",
        int shard_id = -1,
        int shard_count = 0);

    static std::string build_heartbeat(std::optional<int64_t> sequence);

    static std::string build_resume(
        std::string_view token,
        std::string_view session_id,
        int64_t sequence);

    static std::string build_voice_state_update(
        std::string_view guild_id,
        std::optional<std::string_view> channel_id,
        bool self_mute = false,
        bool self_deaf = false);

    static std::string build_request_guild_members(
        std::string_view guild_id,
        std::string_view query = {},
        int limit = 0);

    std::string identify_payload(int shard_id = -1, int shard_count = 0) const;
    std::string heartbeat_payload() const;
    std::string resume_payload() const;

    GatewayFrame process_text_frame(std::string_view json);
    std::optional<GatewayFrame> process_binary_frame(std::span<const uint8_t> chunk);

    void reset_inflater();
    void set_session(std::string session_id, int64_t sequence);

    bool connect(bool compress_zlib_stream = true, std::string_view override_url = {});
    bool send_text(std::string_view text);
    bool send_heartbeat();
    std::optional<GatewayFrame> read_frame();
    bool connect_and_run(
        const std::function<bool(const GatewayFrame&)>& on_frame,
        bool compress_zlib_stream = true);
    void close();
    bool is_connected() const noexcept { return sock_fd_ >= 0; }

    const std::string& session_id() const noexcept { return session_id_; }
    const std::string& resume_gateway_url() const noexcept { return resume_gateway_url_; }
    std::optional<int64_t> last_sequence() const noexcept { return last_sequence_; }
    std::optional<int64_t> heartbeat_interval_ms() const noexcept {
        return heartbeat_interval_ms_;
    }
    bool heartbeat_acked() const noexcept { return heartbeat_acked_; }

private:
    bool ws_write_all(const uint8_t* data, std::size_t len);
    bool ws_read_exact(uint8_t* dst, std::size_t len);
    bool send_ws_frame(uint8_t opcode, const uint8_t* data, std::size_t len);
    bool read_ws_message(uint8_t& out_opcode, std::vector<uint8_t>& out_payload);

    std::string token_;
    uint64_t intents_;
    std::string base_url_;
    ZlibStreamInflater inflater_;
    std::string session_id_;
    std::string resume_gateway_url_;
    std::optional<int64_t> last_sequence_;
    std::optional<int64_t> heartbeat_interval_ms_;
    bool heartbeat_acked_ = true;

    int sock_fd_ = -1;
    SSL_CTX* ssl_ctx_ = nullptr;
    SSL* ssl_ = nullptr;
    std::vector<uint8_t> read_buf_;
    std::size_t read_pos_ = 0;
    std::mutex write_mu_;
};

}
