#include "veiled/veiled.hpp"

#include <cstdlib>
#include <iostream>
#include <string>

int main() {
    const char* token_env = std::getenv("VEILED_TOKEN");
    const std::string token = token_env ? std::string(token_env) : "";

    const char* api_base_env = std::getenv("VEILED_API_BASE");
    const std::string api_base =
        api_base_env ? std::string(api_base_env) : veiled::compat::dpp::api_base();

    std::cout << "[veiled.cpp] Reference Bot\n";
    std::cout << "  API Base:     " << api_base << "\n";
    std::cout << "  Gateway URL:  " << veiled::GatewayClient::build_gateway_url() << "\n";
    std::cout << "  CDN Base:     " << veiled::compat::dpp::cdn_base() << "\n";
    std::cout << "  D++ Rewrite:  "
              << veiled::compat::dpp::rewrite_url("https://discord.com/api/v10/users/@me") << "\n";

    veiled::GatewayClient gw(token.empty() ? "DEMO_TOKEN" : token, 513);
    std::cout << "  IDENTIFY:     " << gw.identify_payload() << "\n";
    std::cout << "  VOICE_STATE:  "
              << veiled::GatewayClient::build_voice_state_update("100001", "200001", false, true)
              << "\n";

    if (token.empty()) {
        std::cout << "\nSet VEILED_TOKEN to run live REST v10 calls against " << api_base << ".\n";
        return 0;
    }

    try {
        veiled::RestClient rest(token, api_base);

        const auto me = rest.get_current_user();
        std::cout << "\nGET /users/@me -> HTTP " << me.status << "\n" << me.body << "\n";

        const auto gw_bot = rest.get_gateway_bot();
        std::cout << "\nGET /gateway/bot -> HTTP " << gw_bot.status << "\n" << gw_bot.body << "\n";

        if (const char* channel_id = std::getenv("VEILED_CHANNEL_ID")) {
            const auto msg = rest.create_message(
                channel_id, R"({"content":"Hello from veiled.cpp reference bot!"})");
            std::cout << "\nPOST /channels/" << channel_id << "/messages -> HTTP " << msg.status
                      << "\n"
                      << msg.body << "\n";
        }
    } catch (const veiled::RestException& ex) {
        std::cerr << "REST error (HTTP " << ex.status() << "): " << ex.what() << "\n";
        return 1;
    }

    return 0;
}
