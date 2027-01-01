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
}

}

int main() {
    test_ed25519();
    test_gateway_and_zlib();
    test_dpp_compat();
    test_rest_loopback();

    if (g_failures > 0) {
        std::cerr << "\nFAILED with " << g_failures << " assertion failure(s).\n";
        return 1;
    }
    std::cout << "\nALL TESTS PASSED (0 failures).\n";
    return 0;
}
