#include "veiled/veiled.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <zlib.h>

#include <atomic>
#include <cassert>
#include <cctype>
#include <cstring>
#include <iostream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_failures = 0;

void check(bool cond, const char* expr, int line) {
    if (!cond) {
        std::cerr << "FAIL at line " << line << ": " << expr << "\n";
        ++g_failures;
    }
}

#define CHECK(expr) check((expr), #expr, __LINE__)

void test_ed25519() {
    std::cout << "[test] Ed25519 sign & verify...\n";

    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
    CHECK(kctx != nullptr);
    CHECK(EVP_PKEY_keygen_init(kctx) == 1);
    CHECK(EVP_PKEY_keygen(kctx, &pkey) == 1);
    EVP_PKEY_CTX_free(kctx);
    CHECK(pkey != nullptr);

    uint8_t raw_pub[32]{};
    size_t pub_len = sizeof(raw_pub);
    CHECK(EVP_PKEY_get_raw_public_key(pkey, raw_pub, &pub_len) == 1);
    CHECK(pub_len == 32);

    const std::string timestamp = "1735689600";
    const std::string body = R"({"type":1,"id":"999"})";
    const std::string message = timestamp + body;

    EVP_MD_CTX* mctx = EVP_MD_CTX_new();
    CHECK(mctx != nullptr);
    CHECK(EVP_DigestSignInit(mctx, nullptr, nullptr, nullptr, pkey) == 1);
    uint8_t sig[64]{};
    size_t sig_len = sizeof(sig);
    CHECK(
        EVP_DigestSign(
            mctx,
            sig,
            &sig_len,
            reinterpret_cast<const unsigned char*>(message.data()),
            message.size()) == 1);
    CHECK(sig_len == 64);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);

    const std::string pub_hex = veiled::hex_encode(raw_pub);
    const std::string sig_hex = veiled::hex_encode(sig);

    CHECK(veiled::verify_interaction_signature(pub_hex, sig_hex, timestamp, body));
    CHECK(!veiled::verify_interaction_signature(pub_hex, sig_hex, timestamp, R"({"type":2})"));
    CHECK(!veiled::verify_interaction_signature(pub_hex, sig_hex, "1735689601", body));
    CHECK(!veiled::verify_interaction_signature("deadbeef", sig_hex, timestamp, body));
    CHECK(!veiled::verify_interaction_signature(pub_hex, "zzzz", timestamp, body));
}

std::vector<uint8_t> zlib_sync_compress(z_stream& zs, std::string_view input) {
    std::vector<uint8_t> out(input.size() + 64);
    zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(input.data()));
    zs.avail_in = static_cast<uInt>(input.size());
    zs.next_out = out.data();
    zs.avail_out = static_cast<uInt>(out.size());
    const int rc = deflate(&zs, Z_SYNC_FLUSH);
    CHECK(rc == Z_OK);
    out.resize(out.size() - zs.avail_out);
    return out;
}

void test_gateway_and_zlib() {
    std::cout << "[test] GatewayClient & ZlibStreamInflater...\n";

    CHECK(
        veiled::GatewayClient::build_gateway_url() ==
        "wss://gateway.veiled.lol/?v=10&encoding=json&compress=zlib-stream");
    CHECK(
        veiled::GatewayClient::build_gateway_url("wss://gateway.veiled.lol/", 10, "json", false) ==
        "wss://gateway.veiled.lol/?v=10&encoding=json");

    z_stream def{};
    CHECK(deflateInit(&def, Z_DEFAULT_COMPRESSION) == Z_OK);

    const std::string hello_json = R"({"op":10,"d":{"heartbeat_interval":41250}})";
    const std::string ready_json =
        R"({"op":0,"s":1,"t":"READY","d":{"session_id":"sess-abc","resume_gateway_url":"wss://resume.veiled.lol"}})";
    const std::string ack_json = R"({"op":11})";

    const auto c1 = zlib_sync_compress(def, hello_json);
    const auto c2 = zlib_sync_compress(def, ready_json);
    const auto c3 = zlib_sync_compress(def, ack_json);
    deflateEnd(&def);

    veiled::GatewayClient gw("bot.secret.token", 513);
    CHECK(c1.size() > 6);
    const std::size_t split = c1.size() - 4;
    auto partial = gw.process_binary_frame(std::span<const uint8_t>(c1.data(), split));
    CHECK(!partial.has_value());

    auto f1 = gw.process_binary_frame(std::span<const uint8_t>(c1.data() + split, c1.size() - split));
    CHECK(f1.has_value());
    CHECK(f1->op == veiled::opcode::HELLO);
    CHECK(f1->heartbeat_interval_ms == 41250);
    CHECK(gw.heartbeat_interval_ms() == 41250);

    auto f2 = gw.process_binary_frame(c2);
    CHECK(f2.has_value());
    CHECK(f2->op == veiled::opcode::DISPATCH);
    CHECK(f2->t.has_value() && *f2->t == "READY");
    CHECK(f2->s == 1);
    CHECK(gw.session_id() == "sess-abc");
    CHECK(gw.resume_gateway_url() == "wss://resume.veiled.lol");

    auto f3 = gw.process_binary_frame(c3);
    CHECK(f3.has_value());
    CHECK(f3->op == veiled::opcode::HEARTBEAT_ACK);
    CHECK(gw.heartbeat_acked());

    const std::string id_payload = gw.identify_payload(0, 2);
    CHECK(id_payload.find("\"op\":2") != std::string::npos);
    CHECK(id_payload.find("\"intents\":513") != std::string::npos);
    CHECK(id_payload.find("\"shard\":[0,2]") != std::string::npos);

    const std::string hb_payload = gw.heartbeat_payload();
    CHECK(hb_payload == R"({"op":1,"d":1})");

    const std::string resume_payload = gw.resume_payload();
    CHECK(resume_payload.find("\"op\":6") != std::string::npos);
    CHECK(resume_payload.find("\"session_id\":\"sess-abc\"") != std::string::npos);
    CHECK(resume_payload.find("\"seq\":1") != std::string::npos);

    const std::string vsu =
        veiled::GatewayClient::build_voice_state_update("100", "200", true, false);
    CHECK(vsu == R"({"op":4,"d":{"guild_id":"100","channel_id":"200","self_mute":true,"self_deaf":false}})");

    const std::string vsu_leave =
        veiled::GatewayClient::build_voice_state_update("100", std::nullopt, false, false);
    CHECK(vsu_leave == R"({"op":4,"d":{"guild_id":"100","channel_id":null,"self_mute":false,"self_deaf":false}})");
}

void test_dpp_compat() {
    std::cout << "[test] D++ compatibility URL rewriting...\n";

    namespace dpp = veiled::compat::dpp;
    CHECK(dpp::api_base() == "https://api.veiled.lol/api/v10");
    CHECK(dpp::gateway_url() == "wss://gateway.veiled.lol/?v=10&encoding=json&compress=zlib-stream");
    CHECK(dpp::cdn_base() == "https://cdn.veiled.lol");

    CHECK(
        dpp::rewrite_url("https://discord.com/api/v10/users/@me") ==
        "https://api.veiled.lol/api/v10/users/@me");
    CHECK(
        dpp::rewrite_url("https://discordapp.com/api/v10/guilds/42/channels") ==
        "https://api.veiled.lol/api/v10/guilds/42/channels");
    CHECK(
        dpp::rewrite_url("https://canary.discord.com/api/v10/gateway/bot") ==
        "https://api.veiled.lol/api/v10/gateway/bot");
    CHECK(
        dpp::rewrite_url("https://ptb.discord.com/api/v10/users/@me") ==
        "https://api.veiled.lol/api/v10/users/@me");
    CHECK(
        dpp::rewrite_url("wss://gateway.discord.gg/?v=10&encoding=json") ==
        "wss://gateway.veiled.lol/?v=10&encoding=json");
    CHECK(
        dpp::rewrite_url("https://cdn.discordapp.com/avatars/1/hash.png") ==
        "https://cdn.veiled.lol/avatars/1/hash.png");
    CHECK(
        dpp::rewrite_url("https://media.discordapp.net/attachments/1/2/a.png") ==
        "https://cdn.veiled.lol/attachments/1/2/a.png");
    CHECK(
        dpp::rewrite_url("https://discord.com.evil.example/api/v10/users/@me") ==
        "https://discord.com.evil.example/api/v10/users/@me");

    dpp::ClusterEndpoints local{
        "http://127.0.0.1:4915/api/v10",
        "ws://127.0.0.1:4915/?v=10&encoding=json",
        "http://127.0.0.1:4915/cdn"
    };
    CHECK(
        dpp::rewrite_url("https://discord.com/api/v9/users/@me", local) ==
        "http://127.0.0.1:4915/api/v10/users/@me");
    CHECK(
        dpp::rewrite_url("wss://gateway.discord.gg/?v=10&encoding=json", local) ==
        "ws://127.0.0.1:4915/?v=10&encoding=json");
    CHECK(
        dpp::rewrite_url("https://cdn.discordapp.com/avatars/1/hash.png", local) ==
        "http://127.0.0.1:4915/cdn/avatars/1/hash.png");
}

struct RecordedRequest {
    std::string method;
    std::string path;
    std::map<std::string, std::string> headers;
    std::string body;
};

class LoopbackServer {
public:
    LoopbackServer() {
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        CHECK(listen_fd_ >= 0);

        int opt = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;

        CHECK(::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        CHECK(::listen(listen_fd_, 32) == 0);

        socklen_t len = sizeof(addr);
        CHECK(::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
        port_ = ntohs(addr.sin_port);

        thread_ = std::thread([this]() { serve_loop(); });
    }

    ~LoopbackServer() {
        running_.store(false);
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        if (thread_.joinable()) {
            thread_.join();
        }
    }

    std::string api_base() const {
        return "http://127.0.0.1:" + std::to_string(port_) + "/api/v10";
    }

    std::vector<RecordedRequest> snapshot_requests() {
        std::lock_guard<std::mutex> lock(mu_);
        return requests_;
    }

private:
    static std::string to_lower(std::string s) {
        for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return s;
    }

    static std::string trim(std::string s) {
        while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
        while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
        return s;
    }

    void serve_loop() {
        while (running_.load()) {
            sockaddr_in client_addr{};
            socklen_t client_len = sizeof(client_addr);
            const int fd =
                ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&client_addr), &client_len);
            if (fd < 0) {
                break;
            }
            handle_client(fd);
            ::close(fd);
        }
    }

    void handle_client(int fd) {
        std::string raw;
        char buf[4096];
        std::size_t header_end = std::string::npos;
        std::size_t content_length = 0;

        while (true) {
            const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            raw.append(buf, static_cast<std::size_t>(n));
            if (header_end == std::string::npos) {
                header_end = raw.find("\r\n\r\n");
                if (header_end != std::string::npos) {
                    const std::string hdr_block = raw.substr(0, header_end);
                    std::istringstream iss(hdr_block);
                    std::string line;
                    std::getline(iss, line);
                    while (std::getline(iss, line)) {
                        const auto colon = line.find(':');
                        if (colon != std::string::npos) {
                            const std::string k = to_lower(trim(line.substr(0, colon)));
                            const std::string v = trim(line.substr(colon + 1));
                            if (k == "content-length") {
                                content_length = static_cast<std::size_t>(std::strtoul(v.c_str(), nullptr, 10));
                            }
                        }
                    }
                }
            }
            if (header_end != std::string::npos && raw.size() >= header_end + 4 + content_length) {
                break;
            }
        }

        if (header_end == std::string::npos) {
            return;
        }

        RecordedRequest req;
        std::istringstream iss(raw.substr(0, header_end));
        std::string req_line;
        std::getline(iss, req_line);
        {
            std::istringstream rl(req_line);
            std::string version;
            rl >> req.method >> req.path >> version;
        }
        std::string line;
        while (std::getline(iss, line)) {
            const auto colon = line.find(':');
            if (colon != std::string::npos) {
                req.headers[to_lower(trim(line.substr(0, colon)))] = trim(line.substr(colon + 1));
            }
        }
        req.body = raw.substr(header_end + 4, content_length);

        {
            std::lock_guard<std::mutex> lock(mu_);
            requests_.push_back(req);
        }

        std::string status_line = "HTTP/1.1 200 OK";
        std::string extra_hdrs;
        std::string resp_body = R"({"ok":true})";

        if (req.path == "/api/v10/users/@me") {
            resp_body = R"({"id":"10001","username":"veiled-cpp-bot","bot":true})";
        } else if (req.path == "/api/v10/channels/400/messages" && req.method == "POST") {
            const int hit = rate_limit_header_hits_.fetch_add(1);
            if (hit == 0) {
                status_line = "HTTP/1.1 429 Too Many Requests";
                extra_hdrs = "Retry-After: 0.03\r\n";
                resp_body = R"({"message":"You are being rate limited.","retry_after":0.03})";
            } else {
                resp_body = R"({"id":"500","content":"hello"})";
            }
        } else if (req.path == "/api/v10/guilds/10/prune?days=7" && req.method == "GET") {
            const int hit = rate_limit_json_hits_.fetch_add(1);
            if (hit == 0) {
                status_line = "HTTP/1.1 429 Too Many Requests";
                resp_body = R"({"message":"rate limited","retry_after":0.02})";
            } else {
                resp_body = R"({"pruned":3})";
            }
        } else if (req.path == "/api/v10/channels/bad-id" && req.method == "GET") {
            status_line = "HTTP/1.1 400 Bad Request";
            resp_body = R"({"code":50035,"message":"Invalid Form Body"})";
        } else if (req.path == "/api/v10/guilds/boom" && req.method == "GET") {
            status_line = "HTTP/1.1 500 Internal Server Error";
            resp_body = R"({"message":"Internal Server Error"})";
        } else if (req.method == "DELETE") {
            status_line = "HTTP/1.1 204 No Content";
            resp_body.clear();
        }

        std::ostringstream out;
        out << status_line << "\r\n"
            << "Content-Type: application/json\r\n"
            << "Content-Length: " << resp_body.size() << "\r\n"
            << extra_hdrs
            << "Connection: close\r\n\r\n"
            << resp_body;
        const std::string payload = out.str();
        const ssize_t sent = ::send(fd, payload.data(), payload.size(), 0);
        (void)sent;
    }

    int listen_fd_ = -1;
    uint16_t port_ = 0;
    std::atomic<bool> running_{true};
    std::atomic<int> rate_limit_header_hits_{0};
    std::atomic<int> rate_limit_json_hits_{0};
    std::thread thread_;
    std::mutex mu_;
    std::vector<RecordedRequest> requests_;
};

void test_rest_loopback() {
    std::cout << "[test] Live loopback REST v10, 429 Retry-After, & X-Audit-Log-Reason...\n";

    LoopbackServer server;
    veiled::RestClient rest("test.bot.token", server.api_base());

    const auto me = rest.get_current_user();
    CHECK(me.ok());
    CHECK(me.status == 200);
    CHECK(me.body.find("veiled-cpp-bot") != std::string::npos);

    const auto msg = rest.create_message("400", R"({"content":"hello"})");
    CHECK(msg.status == 200);
    CHECK(msg.body.find("\"id\":\"500\"") != std::string::npos);

    const auto prune = rest.get_guild_prune_count("10", 7);
    CHECK(prune.status == 200);
    CHECK(prune.body.find("\"pruned\":3") != std::string::npos);

    const auto del = rest.delete_message("400", "500", "spam & cleanup / 100%");
    CHECK(del.status == 204);

    const auto sb = rest.create_guild_soundboard_sound(
        "10", "airhorn", "data:audio/ogg;base64,T2dnUw==", 0.75, "", "📣", "added sound");
    CHECK(sb.status == 200);
    const auto sb_send = rest.send_soundboard_sound("400", "900", "10");
    CHECK(sb_send.status == 200);

    CHECK(rest.add_guild_member("10", "20", R"({"access_token":"oauth2_tok"})").ok());
    CHECK(rest.modify_guild_member("10", "20", R"({"flags":4})", "update flags").ok());
    CHECK(rest.bulk_guild_ban("10", R"({"user_ids":["21","22"]})", "raid").ok());
    CHECK(rest.create_auto_moderation_rule("10", R"({"name":"NoSpam"})", "automod").ok());
    CHECK(rest.get_guild_audit_log("10", 25).ok());
    CHECK(rest.end_poll("400", "500").ok());
    CHECK(rest.edit_command_permissions("99", "10", "77", R"({"permissions":[]})", "bearer_xyz").ok());
    CHECK(rest.create_stage_instance(R"({"channel_id":"401","topic":"Town Hall"})", "stage").ok());
    CHECK(rest.execute_webhook("800", "wh_tok", R"({"content":"hook"})", true).ok());
    CHECK(rest.update_role_connection_metadata("99", R"([])").ok());
    CHECK(rest.create_test_entitlement("99", R"({"sku_id":"1","owner_id":"20","owner_type":2})").ok());

    const auto reqs = server.snapshot_requests();
    bool saw_auth = false;
    bool saw_encoded_reason = false;
    bool saw_soundboard_float = false;
    bool saw_bearer_override = false;
    int create_msg_attempts = 0;

    for (const auto& r : reqs) {
        if (r.path == "/api/v10/users/@me") {
            auto it = r.headers.find("authorization");
            saw_auth = (it != r.headers.end() && it->second == "Bot test.bot.token");
        }
        if (r.path == "/api/v10/channels/400/messages" && r.method == "POST") {
            ++create_msg_attempts;
        }
        if (r.path == "/api/v10/channels/400/messages/500" && r.method == "DELETE") {
            auto it = r.headers.find("x-audit-log-reason");
            saw_encoded_reason =
                (it != r.headers.end() && it->second == "spam%20%26%20cleanup%20%2F%20100%25");
        }
        if (r.path == "/api/v10/guilds/10/soundboard-sounds" && r.method == "POST") {
            saw_soundboard_float = (r.body.find("\"volume\":0.75") != std::string::npos);
        }
        if (r.path == "/api/v10/applications/99/guilds/10/commands/77/permissions" &&
            r.method == "PUT") {
            auto it = r.headers.find("authorization");
            saw_bearer_override = (it != r.headers.end() && it->second == "Bearer bearer_xyz");
        }
    }

    CHECK(saw_auth);
    CHECK(create_msg_attempts == 2);
    CHECK(saw_encoded_reason);
    CHECK(saw_soundboard_float);
    CHECK(saw_bearer_override);

    const auto bad = rest.get_channel("bad-id");
    CHECK(!bad.ok());
    CHECK(bad.status == 400);
    CHECK(bad.body.find("50035") != std::string::npos);

    const auto err500 = rest.get_guild("boom");
    CHECK(!err500.ok());
    CHECK(err500.status == 500);
    CHECK(err500.body.find("Internal Server Error") != std::string::npos);
}

bool ws_test_send_frame(int fd, uint8_t opcode, const uint8_t* data, std::size_t len) {
    std::vector<uint8_t> frame;
    frame.reserve(10 + len);
    frame.push_back(static_cast<uint8_t>(0x80u | (opcode & 0x0Fu)));
    if (len <= 125) {
        frame.push_back(static_cast<uint8_t>(len));
    } else if (len <= 65535) {
        frame.push_back(126u);
        frame.push_back(static_cast<uint8_t>((len >> 8) & 0xFFu));
        frame.push_back(static_cast<uint8_t>(len & 0xFFu));
    } else {
        frame.push_back(127u);
        const uint64_t ulen = static_cast<uint64_t>(len);
        for (int s = 56; s >= 0; s -= 8) {
            frame.push_back(static_cast<uint8_t>((ulen >> s) & 0xFFu));
        }
    }
    frame.insert(frame.end(), data, data + len);
    std::size_t sent = 0;
    while (sent < frame.size()) {
        const ssize_t n = ::send(fd, frame.data() + sent, frame.size() - sent, MSG_NOSIGNAL);
        if (n <= 0) return false;
        sent += static_cast<std::size_t>(n);
    }
    return true;
}

bool ws_test_recv_exact(int fd, uint8_t* dst, std::size_t len) {
    std::size_t got = 0;
    while (got < len) {
        const ssize_t n = ::recv(fd, dst + got, len - got, 0);
        if (n <= 0) return false;
        got += static_cast<std::size_t>(n);
    }
    return true;
}

bool ws_test_recv_client_frame(int fd, uint8_t& opcode, std::string& payload) {
    uint8_t hdr[2]{};
    if (!ws_test_recv_exact(fd, hdr, 2)) return false;
    opcode = static_cast<uint8_t>(hdr[0] & 0x0Fu);
    const bool masked = (hdr[1] & 0x80u) != 0;
    uint64_t len = static_cast<uint64_t>(hdr[1] & 0x7Fu);
    if (len == 126) {
        uint8_t ext[2]{};
        if (!ws_test_recv_exact(fd, ext, 2)) return false;
        len = (static_cast<uint64_t>(ext[0]) << 8) | static_cast<uint64_t>(ext[1]);
    } else if (len == 127) {
        uint8_t ext[8]{};
        if (!ws_test_recv_exact(fd, ext, 8)) return false;
        len = 0;
        for (int i = 0; i < 8; ++i) len = (len << 8) | static_cast<uint64_t>(ext[i]);
    }
    uint8_t mask[4]{};
    if (masked && !ws_test_recv_exact(fd, mask, 4)) return false;
    payload.assign(static_cast<std::size_t>(len), '\0');
    if (len > 0 && !ws_test_recv_exact(fd, reinterpret_cast<uint8_t*>(payload.data()), payload.size())) {
        return false;
    }
    if (masked) {
        for (std::size_t i = 0; i < payload.size(); ++i) {
            payload[i] = static_cast<char>(static_cast<uint8_t>(payload[i]) ^ mask[i % 4]);
        }
    }
    return true;
}

void test_gateway_live_ws_loopback() {
    std::cout << "[test] Live RFC 6455 WebSocket loopback (HELLO -> IDENTIFY -> READY -> HEARTBEAT/ACK + zlib-stream)...\n";

    const int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(lfd >= 0);
    int opt = 1;
    ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(::bind(lfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    CHECK(::listen(lfd, 4) == 0);

    socklen_t alen = sizeof(addr);
    CHECK(::getsockname(lfd, reinterpret_cast<sockaddr*>(&addr), &alen) == 0);
    const uint16_t port = ntohs(addr.sin_port);

    std::atomic<bool> saw_identify{false};
    std::atomic<bool> saw_heartbeat{false};
    std::atomic<bool> saw_close{false};

    std::thread server_thread([&]() {
        const int cfd = ::accept(lfd, nullptr, nullptr);
        if (cfd < 0) return;

        std::string req;
        char buf[2048];
        while (req.find("\r\n\r\n") == std::string::npos) {
            const ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
            if (n <= 0) {
                ::close(cfd);
                return;
            }
            req.append(buf, static_cast<std::size_t>(n));
        }

        std::string sec_key;
        {
            std::istringstream iss(req);
            std::string line;
            while (std::getline(iss, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                const auto colon = line.find(':');
                if (colon != std::string::npos) {
                    std::string k = line.substr(0, colon);
                    for (char& c : k) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                    if (k == "sec-websocket-key") {
                        sec_key = line.substr(colon + 1);
                        while (!sec_key.empty() && sec_key.front() == ' ') sec_key.erase(sec_key.begin());
                    }
                }
            }
        }

        const std::string combined = sec_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        uint8_t digest[20]{};
        unsigned int dlen = 0;
        EVP_Digest(combined.data(), combined.size(), digest, &dlen, EVP_sha1(), nullptr);
        char accept_b64[64]{};
        const int b64_len = EVP_EncodeBlock(
            reinterpret_cast<unsigned char*>(accept_b64), digest, static_cast<int>(dlen));
        const std::string accept_str(accept_b64, static_cast<std::size_t>(b64_len));

        const std::string resp =
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: " + accept_str + "\r\n\r\n";
        (void)::send(cfd, resp.data(), resp.size(), MSG_NOSIGNAL);

        z_stream def{};
        deflateInit(&def, Z_DEFAULT_COMPRESSION);

        auto send_zlib = [&](std::string_view json) {
            const auto compressed = zlib_sync_compress(def, json);
            return ws_test_send_frame(cfd, 0x2u, compressed.data(), compressed.size());
        };

        send_zlib(R"({"op":10,"d":{"heartbeat_interval":50}})");

        while (true) {
            uint8_t op = 0;
            std::string body;
            if (!ws_test_recv_client_frame(cfd, op, body)) break;
            if (op == 0x8u) {
                saw_close.store(true);
                break;
            }
            if (op == 0x1u) {
                if (body.find("\"op\":2") != std::string::npos) {
                    saw_identify.store(true);
                    send_zlib(
                        R"({"op":0,"s":1,"t":"READY","d":{"session_id":"sess-live-cpp","resume_gateway_url":"ws://127.0.0.1/resume"}})");
                } else if (body.find("\"op\":1") != std::string::npos) {
                    saw_heartbeat.store(true);
                    send_zlib(R"({"op":11})");
                }
            }
        }

        deflateEnd(&def);
        ::close(cfd);
    });

    veiled::GatewayClient gw(
        "live.test.token", 513, "ws://127.0.0.1:" + std::to_string(port));

    bool saw_hello = false;
    bool saw_ready = false;
    bool saw_ack = false;

    const bool ran = gw.connect_and_run([&](const veiled::GatewayFrame& frame) -> bool {
        if (frame.op == veiled::opcode::HELLO) {
            saw_hello = true;
            return true;
        }
        if (frame.op == veiled::opcode::DISPATCH && frame.t.has_value() && *frame.t == "READY") {
            saw_ready = true;
            CHECK(gw.send_heartbeat());
            return true;
        }
        if (frame.op == veiled::opcode::HEARTBEAT_ACK) {
            saw_ack = true;
            return false;
        }
        return true;
    }, true);

    server_thread.join();
    ::close(lfd);

    CHECK(ran);
    CHECK(saw_hello);
    CHECK(saw_ready);
    CHECK(saw_ack);
    CHECK(saw_identify.load());
    CHECK(saw_heartbeat.load());
    CHECK(saw_close.load());
    CHECK(gw.session_id() == "sess-live-cpp");
    CHECK(gw.heartbeat_acked());
    CHECK(!gw.is_connected());
}

}

int main() {
    test_ed25519();
    test_gateway_and_zlib();
    test_dpp_compat();
    test_rest_loopback();
    test_gateway_live_ws_loopback();

    if (g_failures > 0) {
        std::cerr << "\nFAILED with " << g_failures << " assertion failure(s).\n";
        return 1;
    }
    std::cout << "\nALL TESTS PASSED (0 failures).\n";
    return 0;
}
