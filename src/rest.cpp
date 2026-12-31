#include "veiled/rest.hpp"

#include <curl/curl.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <iomanip>
#include <locale>
#include <memory>
#include <mutex>
#include <sstream>
#include <thread>

namespace veiled {
namespace {

std::once_flag g_curl_init_flag;

void ensure_curl_init() {
    std::call_once(g_curl_init_flag, []() { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

struct CurlDeleter {
    void operator()(CURL* h) const noexcept {
        if (h) curl_easy_cleanup(h);
    }
};

struct SlistDeleter {
    void operator()(curl_slist* list) const noexcept {
        if (list) curl_slist_free_all(list);
    }
};

std::string to_lower(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

std::string trim(std::string_view s) {
    std::size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    std::size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return std::string(s.substr(start, end - start));
}

size_t write_body_cb(char* ptr, size_t size, size_t nmemb, void* userdata) {
    const size_t total = size * nmemb;
    auto* body = static_cast<std::string*>(userdata);
    body->append(ptr, total);
    return total;
}

size_t write_header_cb(char* buffer, size_t size, size_t nitems, void* userdata) {
    const size_t total = size * nitems;
    auto* headers = static_cast<std::map<std::string, std::string>*>(userdata);
    std::string_view line(buffer, total);
    const auto colon = line.find(':');
    if (colon != std::string_view::npos) {
        std::string key = to_lower(trim(line.substr(0, colon)));
        std::string value = trim(line.substr(colon + 1));
        if (!key.empty()) {
            (*headers)[std::move(key)] = std::move(value);
        }
    }
    return total;
}

std::optional<double> parse_retry_after_seconds(const RestResponse& resp) {
    auto it = resp.headers.find("retry-after");
    if (it != resp.headers.end() && !it->second.empty()) {
        char* end = nullptr;
        const double val = std::strtod(it->second.c_str(), &end);
        if (end != it->second.c_str() && std::isfinite(val) && val >= 0.0) {
            return val;
        }
    }

    const std::string_view body = resp.body;
    const std::string_view needle = "\"retry_after\"";
    const auto pos = body.find(needle);
    if (pos != std::string_view::npos) {
        auto colon = body.find(':', pos + needle.size());
        if (colon != std::string_view::npos) {
            ++colon;
            while (colon < body.size() && std::isspace(static_cast<unsigned char>(body[colon]))) {
                ++colon;
            }
            if (colon < body.size()) {
                std::string tail(body.substr(colon, 32));
                char* end = nullptr;
                const double val = std::strtod(tail.c_str(), &end);
                if (end != tail.c_str() && std::isfinite(val) && val >= 0.0) {
                    return val;
                }
            }
        }
    }
    return std::nullopt;
}

std::string build_url(std::string_view base, std::string_view path) {
    std::string out(base);
    while (!out.empty() && out.back() == '/') {
        out.pop_back();
    }
    if (!path.empty() && path.front() != '/') {
        out.push_back('/');
    }
    out.append(path);
    return out;
}

}

std::string url_encode(std::string_view input) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(input.size() * 3);
    for (unsigned char c : input) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0x0F]);
            out.push_back(kHex[c & 0x0F]);
        }
    }
    return out;
}

std::string json_escape(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char c : input) {
        switch (c) {
            case '"': out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\b': out.append("\\b"); break;
            case '\f': out.append("\\f"); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                    out.append(buf);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

RestClient::RestClient(RestConfig config) : config_(std::move(config)) {
    ensure_curl_init();
}

RestClient::RestClient(std::string token, std::string api_base)
    : RestClient(RestConfig{std::move(token), std::move(api_base)}) {}

RestResponse RestClient::request(
    std::string_view method,
    std::string_view path,
    std::string_view json_body,
    std::string_view audit_log_reason,
    const std::map<std::string, std::string>& extra_headers) const {
    const std::string url = build_url(config_.api_base, path);
    const std::string method_str(method);
    const int attempts = std::max(1, config_.max_retries + 1);

    for (int attempt = 0; attempt < attempts; ++attempt) {
        std::unique_ptr<CURL, CurlDeleter> curl(curl_easy_init());
        if (!curl) {
            throw RestException("Failed to initialize libcurl handle");
        }

        RestResponse response;
        curl_slist* raw_headers = nullptr;

        bool has_auth_override = false;
        for (const auto& [k, v] : extra_headers) {
            if (to_lower(k) == "authorization") {
                has_auth_override = true;
            }
            raw_headers = curl_slist_append(raw_headers, (k + ": " + v).c_str());
        }

        if (!has_auth_override && !config_.token.empty()) {
            std::string auth = "Authorization: ";
            if (!config_.auth_scheme.empty()) {
                auth.append(config_.auth_scheme);
                auth.push_back(' ');
            }
            auth.append(config_.token);
            raw_headers = curl_slist_append(raw_headers, auth.c_str());
        }

        if (!config_.user_agent.empty()) {
            raw_headers =
                curl_slist_append(raw_headers, ("User-Agent: " + config_.user_agent).c_str());
        }

        if (!audit_log_reason.empty()) {
            const std::string encoded_reason = url_encode(audit_log_reason);
            raw_headers = curl_slist_append(
                raw_headers, ("X-Audit-Log-Reason: " + encoded_reason).c_str());
        }

        if (!json_body.empty()) {
            raw_headers = curl_slist_append(raw_headers, "Content-Type: application/json");
        }

        std::unique_ptr<curl_slist, SlistDeleter> headers_guard(raw_headers);

        curl_easy_setopt(curl.get(), CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl.get(), CURLOPT_CUSTOMREQUEST, method_str.c_str());
        curl_easy_setopt(curl.get(), CURLOPT_HTTPHEADER, headers_guard.get());
        curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, write_body_cb);
        curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response.body);
        curl_easy_setopt(curl.get(), CURLOPT_HEADERFUNCTION, write_header_cb);
        curl_easy_setopt(curl.get(), CURLOPT_HEADERDATA, &response.headers);
        curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT_MS, config_.timeout_ms);
        curl_easy_setopt(curl.get(), CURLOPT_NOSIGNAL, 1L);

        if (!json_body.empty()) {
            curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, json_body.data());
            curl_easy_setopt(
                curl.get(), CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(json_body.size()));
        } else if (method_str == "POST" || method_str == "PUT" || method_str == "PATCH") {
            curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, "");
            curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(0));
        }

        const CURLcode rc = curl_easy_perform(curl.get());
        if (rc != CURLE_OK) {
            throw RestException(
                std::string("libcurl request failed: ") + curl_easy_strerror(rc));
        }

        curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &response.status);

        if (response.status == 429 && attempt + 1 < attempts) {
            const double retry_sec = parse_retry_after_seconds(response).value_or(0.25);
            const auto sleep_ms = std::chrono::milliseconds(
                std::max<int64_t>(1, static_cast<int64_t>(std::ceil(retry_sec * 1000.0))));
            std::this_thread::sleep_for(sleep_ms);
            continue;
        }

        return response;
    }

    throw RestException("Exceeded maximum retry attempts", 429);
}

RestResponse RestClient::get_gateway_bot() const {
    return request("GET", "/gateway/bot");
}

RestResponse RestClient::get_current_user() const {
    return request("GET", "/users/@me");
}

RestResponse RestClient::modify_current_user(std::string_view json_body) const {
    return request("PATCH", "/users/@me", json_body);
}

RestResponse RestClient::get_user(std::string_view user_id) const {
    return request("GET", "/users/" + std::string(user_id));
}

RestResponse RestClient::get_current_user_guilds() const {
    return request("GET", "/users/@me/guilds");
}

RestResponse RestClient::get_guild(std::string_view guild_id) const {
    return request("GET", "/guilds/" + std::string(guild_id));
}

RestResponse RestClient::modify_guild(
    std::string_view guild_id, std::string_view json_body, std::string_view reason) const {
    return request("PATCH", "/guilds/" + std::string(guild_id), json_body, reason);
}

RestResponse RestClient::get_guild_channels(std::string_view guild_id) const {
    return request("GET", "/guilds/" + std::string(guild_id) + "/channels");
}

RestResponse RestClient::create_guild_channel(
    std::string_view guild_id, std::string_view json_body, std::string_view reason) const {
    return request("POST", "/guilds/" + std::string(guild_id) + "/channels", json_body, reason);
}

RestResponse RestClient::get_guild_roles(std::string_view guild_id) const {
    return request("GET", "/guilds/" + std::string(guild_id) + "/roles");
}

RestResponse RestClient::create_guild_role(
    std::string_view guild_id, std::string_view json_body, std::string_view reason) const {
    return request("POST", "/guilds/" + std::string(guild_id) + "/roles", json_body, reason);
}

RestResponse RestClient::get_channel(std::string_view channel_id) const {
    return request("GET", "/channels/" + std::string(channel_id));
}

RestResponse RestClient::modify_channel(
    std::string_view channel_id, std::string_view json_body, std::string_view reason) const {
    return request("PATCH", "/channels/" + std::string(channel_id), json_body, reason);
}

RestResponse RestClient::delete_channel(
    std::string_view channel_id, std::string_view reason) const {
    return request("DELETE", "/channels/" + std::string(channel_id), {}, reason);
}

RestResponse RestClient::get_channel_messages(std::string_view channel_id, int limit) const {
    return request(
        "GET", "/channels/" + std::string(channel_id) + "/messages?limit=" + std::to_string(limit));
}

RestResponse RestClient::get_channel_message(
    std::string_view channel_id, std::string_view message_id) const {
    return request(
        "GET", "/channels/" + std::string(channel_id) + "/messages/" + std::string(message_id));
}

RestResponse RestClient::create_message(
    std::string_view channel_id, std::string_view json_body) const {
    return request("POST", "/channels/" + std::string(channel_id) + "/messages", json_body);
}

RestResponse RestClient::edit_message(
    std::string_view channel_id, std::string_view message_id, std::string_view json_body) const {
    return request(
        "PATCH",
        "/channels/" + std::string(channel_id) + "/messages/" + std::string(message_id),
        json_body);
}

RestResponse RestClient::delete_message(
    std::string_view channel_id, std::string_view message_id, std::string_view reason) const {
    return request(
        "DELETE",
        "/channels/" + std::string(channel_id) + "/messages/" + std::string(message_id),
        {},
        reason);
}

RestResponse RestClient::bulk_delete_messages(
    std::string_view channel_id, std::string_view json_body, std::string_view reason) const {
    return request(
        "POST",
        "/channels/" + std::string(channel_id) + "/messages/bulk-delete",
        json_body,
        reason);
}

RestResponse RestClient::get_poll_answer_voters(
    std::string_view channel_id, std::string_view message_id, int answer_id) const {
    return request(
        "GET",
        "/channels/" + std::string(channel_id) + "/polls/" + std::string(message_id) +
            "/answers/" + std::to_string(answer_id));
}

RestResponse RestClient::end_poll(
    std::string_view channel_id, std::string_view message_id) const {
    return request(
        "POST",
        "/channels/" + std::string(channel_id) + "/polls/" + std::string(message_id) + "/expire");
}

RestResponse RestClient::get_global_commands(std::string_view application_id) const {
    return request("GET", "/applications/" + std::string(application_id) + "/commands");
}

RestResponse RestClient::create_global_command(
    std::string_view application_id, std::string_view json_body) const {
    return request(
        "POST", "/applications/" + std::string(application_id) + "/commands", json_body);
}

RestResponse RestClient::bulk_overwrite_global_commands(
    std::string_view application_id, std::string_view json_body) const {
    return request("PUT", "/applications/" + std::string(application_id) + "/commands", json_body);
}

RestResponse RestClient::delete_global_command(
    std::string_view application_id, std::string_view command_id) const {
    return request(
        "DELETE",
        "/applications/" + std::string(application_id) + "/commands/" + std::string(command_id));
}

RestResponse RestClient::get_guild_commands(
    std::string_view application_id, std::string_view guild_id) const {
    return request(
        "GET",
        "/applications/" + std::string(application_id) + "/guilds/" + std::string(guild_id) +
            "/commands");
}

RestResponse RestClient::create_guild_command(
    std::string_view application_id, std::string_view guild_id, std::string_view json_body) const {
    return request(
        "POST",
        "/applications/" + std::string(application_id) + "/guilds/" + std::string(guild_id) +
            "/commands",
        json_body);
}

RestResponse RestClient::get_guild_command_permissions(
    std::string_view application_id, std::string_view guild_id) const {
    return request(
        "GET",
        "/applications/" + std::string(application_id) + "/guilds/" + std::string(guild_id) +
            "/commands/permissions");
}

RestResponse RestClient::get_command_permissions(
    std::string_view application_id,
    std::string_view guild_id,
    std::string_view command_id) const {
    return request(
        "GET",
        "/applications/" + std::string(application_id) + "/guilds/" + std::string(guild_id) +
            "/commands/" + std::string(command_id) + "/permissions");
}

RestResponse RestClient::edit_command_permissions(
    std::string_view application_id,
    std::string_view guild_id,
    std::string_view command_id,
    std::string_view json_body,
    std::string_view bearer_token) const {
    std::map<std::string, std::string> headers;
    if (!bearer_token.empty()) {
        headers["Authorization"] = "Bearer " + std::string(bearer_token);
    }
    return request(
        "PUT",
        "/applications/" + std::string(application_id) + "/guilds/" + std::string(guild_id) +
            "/commands/" + std::string(command_id) + "/permissions",
        json_body,
        {},
        headers);
}

RestResponse RestClient::get_guild_member(
    std::string_view guild_id, std::string_view user_id) const {
    return request(
        "GET", "/guilds/" + std::string(guild_id) + "/members/" + std::string(user_id));
}

RestResponse RestClient::list_guild_members(std::string_view guild_id, int limit) const {
    return request(
        "GET", "/guilds/" + std::string(guild_id) + "/members?limit=" + std::to_string(limit));
}

RestResponse RestClient::add_guild_member(
    std::string_view guild_id, std::string_view user_id, std::string_view json_body) const {
    return request(
        "PUT",
        "/guilds/" + std::string(guild_id) + "/members/" + std::string(user_id),
        json_body);
}

RestResponse RestClient::modify_guild_member(
    std::string_view guild_id,
    std::string_view user_id,
    std::string_view json_body,
    std::string_view reason) const {
    return request(
        "PATCH",
        "/guilds/" + std::string(guild_id) + "/members/" + std::string(user_id),
        json_body,
        reason);
}

RestResponse RestClient::remove_guild_member(
    std::string_view guild_id, std::string_view user_id, std::string_view reason) const {
    return request(
        "DELETE",
        "/guilds/" + std::string(guild_id) + "/members/" + std::string(user_id),
        {},
        reason);
}

RestResponse RestClient::bulk_guild_ban(
    std::string_view guild_id, std::string_view json_body, std::string_view reason) const {
    return request("POST", "/guilds/" + std::string(guild_id) + "/bulk-ban", json_body, reason);
}

RestResponse RestClient::get_guild_prune_count(std::string_view guild_id, int days) const {
    return request(
        "GET", "/guilds/" + std::string(guild_id) + "/prune?days=" + std::to_string(days));
}

RestResponse RestClient::begin_guild_prune(
    std::string_view guild_id, std::string_view json_body, std::string_view reason) const {
    return request("POST", "/guilds/" + std::string(guild_id) + "/prune", json_body, reason);
}

RestResponse RestClient::list_default_soundboard_sounds() const {
    return request("GET", "/soundboard-default-sounds");
}

RestResponse RestClient::list_guild_soundboard_sounds(std::string_view guild_id) const {
    return request("GET", "/guilds/" + std::string(guild_id) + "/soundboard-sounds");
}

RestResponse RestClient::get_guild_soundboard_sound(
    std::string_view guild_id, std::string_view sound_id) const {
    return request(
        "GET",
        "/guilds/" + std::string(guild_id) + "/soundboard-sounds/" + std::string(sound_id));
}

RestResponse RestClient::create_guild_soundboard_sound(
    std::string_view guild_id, std::string_view json_body, std::string_view reason) const {
    return request(
        "POST", "/guilds/" + std::string(guild_id) + "/soundboard-sounds", json_body, reason);
}

RestResponse RestClient::create_guild_soundboard_sound(
    std::string_view guild_id,
    std::string_view name,
    std::string_view sound_data_uri,
    double volume,
    std::string_view emoji_id,
    std::string_view emoji_name,
    std::string_view reason) const {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "{\"name\":\"" << json_escape(name) << "\",\"sound\":\"" << json_escape(sound_data_uri)
        << "\",\"volume\":" << std::setprecision(6) << volume;
    if (!emoji_id.empty()) {
        oss << ",\"emoji_id\":\"" << json_escape(emoji_id) << "\"";
    }
    if (!emoji_name.empty()) {
        oss << ",\"emoji_name\":\"" << json_escape(emoji_name) << "\"";
    }
    oss << "}";
    return create_guild_soundboard_sound(guild_id, oss.str(), reason);
}

RestResponse RestClient::modify_guild_soundboard_sound(
    std::string_view guild_id,
    std::string_view sound_id,
    std::string_view json_body,
    std::string_view reason) const {
    return request(
        "PATCH",
        "/guilds/" + std::string(guild_id) + "/soundboard-sounds/" + std::string(sound_id),
        json_body,
        reason);
}

RestResponse RestClient::delete_guild_soundboard_sound(
    std::string_view guild_id, std::string_view sound_id, std::string_view reason) const {
    return request(
        "DELETE",
        "/guilds/" + std::string(guild_id) + "/soundboard-sounds/" + std::string(sound_id),
        {},
        reason);
}

RestResponse RestClient::send_soundboard_sound(
    std::string_view channel_id,
    std::string_view sound_id,
    std::string_view source_guild_id) const {
    std::string body = "{\"sound_id\":\"" + json_escape(sound_id) + "\"";
    if (!source_guild_id.empty()) {
        body += ",\"source_guild_id\":\"" + json_escape(source_guild_id) + "\"";
    }
    body += "}";
    return request("POST", "/channels/" + std::string(channel_id) + "/send-soundboard-sound", body);
}

RestResponse RestClient::list_auto_moderation_rules(std::string_view guild_id) const {
    return request("GET", "/guilds/" + std::string(guild_id) + "/auto-moderation/rules");
}

RestResponse RestClient::get_auto_moderation_rule(
    std::string_view guild_id, std::string_view rule_id) const {
    return request(
        "GET",
        "/guilds/" + std::string(guild_id) + "/auto-moderation/rules/" + std::string(rule_id));
}

RestResponse RestClient::create_auto_moderation_rule(
    std::string_view guild_id, std::string_view json_body, std::string_view reason) const {
    return request(
        "POST", "/guilds/" + std::string(guild_id) + "/auto-moderation/rules", json_body, reason);
}

RestResponse RestClient::modify_auto_moderation_rule(
    std::string_view guild_id,
    std::string_view rule_id,
    std::string_view json_body,
    std::string_view reason) const {
    return request(
        "PATCH",
        "/guilds/" + std::string(guild_id) + "/auto-moderation/rules/" + std::string(rule_id),
        json_body,
        reason);
}

RestResponse RestClient::delete_auto_moderation_rule(
    std::string_view guild_id, std::string_view rule_id, std::string_view reason) const {
    return request(
        "DELETE",
        "/guilds/" + std::string(guild_id) + "/auto-moderation/rules/" + std::string(rule_id),
        {},
        reason);
}

RestResponse RestClient::get_guild_audit_log(std::string_view guild_id, int limit) const {
    return request(
        "GET", "/guilds/" + std::string(guild_id) + "/audit-logs?limit=" + std::to_string(limit));
}

RestResponse RestClient::create_stage_instance(
    std::string_view json_body, std::string_view reason) const {
    return request("POST", "/stage-instances", json_body, reason);
}

RestResponse RestClient::get_stage_instance(std::string_view channel_id) const {
    return request("GET", "/stage-instances/" + std::string(channel_id));
}

RestResponse RestClient::modify_stage_instance(
    std::string_view channel_id, std::string_view json_body, std::string_view reason) const {
    return request("PATCH", "/stage-instances/" + std::string(channel_id), json_body, reason);
}

RestResponse RestClient::delete_stage_instance(
    std::string_view channel_id, std::string_view reason) const {
    return request("DELETE", "/stage-instances/" + std::string(channel_id), {}, reason);
}

RestResponse RestClient::create_webhook(
    std::string_view channel_id, std::string_view json_body, std::string_view reason) const {
    return request("POST", "/channels/" + std::string(channel_id) + "/webhooks", json_body, reason);
}

RestResponse RestClient::get_channel_webhooks(std::string_view channel_id) const {
    return request("GET", "/channels/" + std::string(channel_id) + "/webhooks");
}

RestResponse RestClient::get_guild_webhooks(std::string_view guild_id) const {
    return request("GET", "/guilds/" + std::string(guild_id) + "/webhooks");
}

RestResponse RestClient::get_webhook(std::string_view webhook_id) const {
    return request("GET", "/webhooks/" + std::string(webhook_id));
}

RestResponse RestClient::modify_webhook(
    std::string_view webhook_id, std::string_view json_body, std::string_view reason) const {
    return request("PATCH", "/webhooks/" + std::string(webhook_id), json_body, reason);
}

RestResponse RestClient::delete_webhook(
    std::string_view webhook_id, std::string_view reason) const {
    return request("DELETE", "/webhooks/" + std::string(webhook_id), {}, reason);
}

RestResponse RestClient::execute_webhook(
    std::string_view webhook_id,
    std::string_view webhook_token,
    std::string_view json_body,
    bool wait) const {
    const std::string path = "/webhooks/" + std::string(webhook_id) + "/" +
        std::string(webhook_token) + (wait ? "?wait=true" : "?wait=false");
    return request("POST", path, json_body);
}

RestResponse RestClient::get_role_connection_metadata(std::string_view application_id) const {
    return request(
        "GET", "/applications/" + std::string(application_id) + "/role-connections/metadata");
}

RestResponse RestClient::update_role_connection_metadata(
    std::string_view application_id, std::string_view json_body) const {
    return request(
        "PUT",
        "/applications/" + std::string(application_id) + "/role-connections/metadata",
        json_body);
}

RestResponse RestClient::list_entitlements(std::string_view application_id) const {
    return request("GET", "/applications/" + std::string(application_id) + "/entitlements");
}

RestResponse RestClient::create_test_entitlement(
    std::string_view application_id, std::string_view json_body) const {
    return request(
        "POST", "/applications/" + std::string(application_id) + "/entitlements", json_body);
}

RestResponse RestClient::delete_test_entitlement(
    std::string_view application_id, std::string_view entitlement_id) const {
    return request(
        "DELETE",
        "/applications/" + std::string(application_id) + "/entitlements/" +
            std::string(entitlement_id));
}

}
