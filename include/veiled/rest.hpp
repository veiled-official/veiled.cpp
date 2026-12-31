#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace veiled {

inline constexpr std::string_view kDefaultApiBase = "https://api.veiled.lol/api/v10";
inline constexpr std::string_view kDefaultUserAgent = "VeiledBot (https://veiled.lol, 0.1.0)";

struct RestConfig {
    std::string token;
    std::string api_base = std::string(kDefaultApiBase);
    std::string auth_scheme = "Bot";
    std::string user_agent = std::string(kDefaultUserAgent);
    int max_retries = 5;
    long timeout_ms = 15000;
};

struct RestResponse {
    long status = 0;
    std::string body;
    std::map<std::string, std::string> headers;

    bool ok() const noexcept { return status >= 200 && status < 300; }
};

class RestException : public std::runtime_error {
public:
    RestException(std::string message, long status = 0, std::string body = "")
        : std::runtime_error(std::move(message)), status_(status), body_(std::move(body)) {}

    long status() const noexcept { return status_; }
    const std::string& body() const noexcept { return body_; }

private:
    long status_;
    std::string body_;
};

std::string url_encode(std::string_view input);

std::string json_escape(std::string_view input);

class RestClient {
public:
    explicit RestClient(RestConfig config);
    explicit RestClient(std::string token, std::string api_base = std::string(kDefaultApiBase));

    const RestConfig& config() const noexcept { return config_; }

    RestResponse request(
        std::string_view method,
        std::string_view path,
        std::string_view json_body = {},
        std::string_view audit_log_reason = {},
        const std::map<std::string, std::string>& extra_headers = {}) const;

    RestResponse get_gateway_bot() const;

    RestResponse get_current_user() const;
    RestResponse modify_current_user(std::string_view json_body) const;
    RestResponse get_user(std::string_view user_id) const;
    RestResponse get_current_user_guilds() const;

    RestResponse get_guild(std::string_view guild_id) const;
    RestResponse modify_guild(
        std::string_view guild_id,
        std::string_view json_body,
        std::string_view reason = {}) const;
    RestResponse get_guild_channels(std::string_view guild_id) const;
    RestResponse create_guild_channel(
        std::string_view guild_id,
        std::string_view json_body,
        std::string_view reason = {}) const;
    RestResponse get_guild_roles(std::string_view guild_id) const;
    RestResponse create_guild_role(
        std::string_view guild_id,
        std::string_view json_body,
        std::string_view reason = {}) const;

    RestResponse get_channel(std::string_view channel_id) const;
    RestResponse modify_channel(
        std::string_view channel_id,
        std::string_view json_body,
        std::string_view reason = {}) const;
    RestResponse delete_channel(
        std::string_view channel_id,
        std::string_view reason = {}) const;

    RestResponse get_channel_messages(std::string_view channel_id, int limit = 50) const;
    RestResponse get_channel_message(
        std::string_view channel_id,
        std::string_view message_id) const;
    RestResponse create_message(
        std::string_view channel_id,
        std::string_view json_body) const;
    RestResponse edit_message(
        std::string_view channel_id,
        std::string_view message_id,
        std::string_view json_body) const;
    RestResponse delete_message(
        std::string_view channel_id,
        std::string_view message_id,
        std::string_view reason = {}) const;
    RestResponse bulk_delete_messages(
        std::string_view channel_id,
        std::string_view json_body,
        std::string_view reason = {}) const;

    RestResponse get_poll_answer_voters(
        std::string_view channel_id,
        std::string_view message_id,
        int answer_id) const;
    RestResponse end_poll(
        std::string_view channel_id,
        std::string_view message_id) const;

    RestResponse get_global_commands(std::string_view application_id) const;
    RestResponse create_global_command(
        std::string_view application_id,
        std::string_view json_body) const;
    RestResponse bulk_overwrite_global_commands(
        std::string_view application_id,
        std::string_view json_body) const;
    RestResponse delete_global_command(
        std::string_view application_id,
        std::string_view command_id) const;
    RestResponse get_guild_commands(
        std::string_view application_id,
        std::string_view guild_id) const;
    RestResponse create_guild_command(
        std::string_view application_id,
        std::string_view guild_id,
        std::string_view json_body) const;
    RestResponse get_guild_command_permissions(
        std::string_view application_id,
        std::string_view guild_id) const;
    RestResponse get_command_permissions(
        std::string_view application_id,
        std::string_view guild_id,
        std::string_view command_id) const;
    RestResponse edit_command_permissions(
        std::string_view application_id,
        std::string_view guild_id,
        std::string_view command_id,
        std::string_view json_body,
        std::string_view bearer_token = {}) const;

    RestResponse get_guild_member(
        std::string_view guild_id,
        std::string_view user_id) const;
    RestResponse list_guild_members(std::string_view guild_id, int limit = 100) const;
    RestResponse add_guild_member(
        std::string_view guild_id,
        std::string_view user_id,
        std::string_view json_body) const;
    RestResponse modify_guild_member(
        std::string_view guild_id,
        std::string_view user_id,
        std::string_view json_body,
        std::string_view reason = {}) const;
    RestResponse remove_guild_member(
        std::string_view guild_id,
        std::string_view user_id,
        std::string_view reason = {}) const;
    RestResponse bulk_guild_ban(
        std::string_view guild_id,
        std::string_view json_body,
        std::string_view reason = {}) const;
    RestResponse get_guild_prune_count(std::string_view guild_id, int days = 7) const;
    RestResponse begin_guild_prune(
        std::string_view guild_id,
        std::string_view json_body,
        std::string_view reason = {}) const;

    RestResponse list_default_soundboard_sounds() const;
    RestResponse list_guild_soundboard_sounds(std::string_view guild_id) const;
    RestResponse get_guild_soundboard_sound(
        std::string_view guild_id,
        std::string_view sound_id) const;
    RestResponse create_guild_soundboard_sound(
        std::string_view guild_id,
        std::string_view json_body,
        std::string_view reason = {}) const;
    RestResponse create_guild_soundboard_sound(
        std::string_view guild_id,
        std::string_view name,
        std::string_view sound_data_uri,
        double volume,
        std::string_view emoji_id = {},
        std::string_view emoji_name = {},
        std::string_view reason = {}) const;
    RestResponse modify_guild_soundboard_sound(
        std::string_view guild_id,
        std::string_view sound_id,
        std::string_view json_body,
        std::string_view reason = {}) const;
    RestResponse delete_guild_soundboard_sound(
        std::string_view guild_id,
        std::string_view sound_id,
        std::string_view reason = {}) const;
    RestResponse send_soundboard_sound(
        std::string_view channel_id,
        std::string_view sound_id,
        std::string_view source_guild_id = {}) const;

    RestResponse list_auto_moderation_rules(std::string_view guild_id) const;
    RestResponse get_auto_moderation_rule(
        std::string_view guild_id,
        std::string_view rule_id) const;
    RestResponse create_auto_moderation_rule(
        std::string_view guild_id,
        std::string_view json_body,
        std::string_view reason = {}) const;
    RestResponse modify_auto_moderation_rule(
        std::string_view guild_id,
        std::string_view rule_id,
        std::string_view json_body,
        std::string_view reason = {}) const;
    RestResponse delete_auto_moderation_rule(
        std::string_view guild_id,
        std::string_view rule_id,
        std::string_view reason = {}) const;

    RestResponse get_guild_audit_log(std::string_view guild_id, int limit = 50) const;

    RestResponse create_stage_instance(
        std::string_view json_body,
        std::string_view reason = {}) const;
    RestResponse get_stage_instance(std::string_view channel_id) const;
    RestResponse modify_stage_instance(
        std::string_view channel_id,
        std::string_view json_body,
        std::string_view reason = {}) const;
    RestResponse delete_stage_instance(
        std::string_view channel_id,
        std::string_view reason = {}) const;

    RestResponse create_webhook(
        std::string_view channel_id,
        std::string_view json_body,
        std::string_view reason = {}) const;
    RestResponse get_channel_webhooks(std::string_view channel_id) const;
    RestResponse get_guild_webhooks(std::string_view guild_id) const;
    RestResponse get_webhook(std::string_view webhook_id) const;
    RestResponse modify_webhook(
        std::string_view webhook_id,
        std::string_view json_body,
        std::string_view reason = {}) const;
    RestResponse delete_webhook(
        std::string_view webhook_id,
        std::string_view reason = {}) const;
    RestResponse execute_webhook(
        std::string_view webhook_id,
        std::string_view webhook_token,
        std::string_view json_body,
        bool wait = true) const;

    RestResponse get_role_connection_metadata(std::string_view application_id) const;
    RestResponse update_role_connection_metadata(
        std::string_view application_id,
        std::string_view json_body) const;

    RestResponse list_entitlements(std::string_view application_id) const;
    RestResponse create_test_entitlement(
        std::string_view application_id,
        std::string_view json_body) const;
    RestResponse delete_test_entitlement(
        std::string_view application_id,
        std::string_view entitlement_id) const;

private:
    RestConfig config_;
};

}
