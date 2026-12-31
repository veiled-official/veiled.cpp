# veiled.cpp

Official modern C++20 Bot API v10 client, Gateway v10 (`zlib-stream`) framing & inflater, OpenSSL 3 Ed25519 interaction signature verifier, and zero-code-change **D++ (`DPP`)** migration header for **[Veiled](https://veiled.lol)**.

## Features

- **Full REST v10 (`veiled::RestClient`)** — `libcurl`-backed client covering users (`@me`), guilds, channels, messages CRUD, polls, application commands & permissions v2, members (`guilds.join`, `flags`, bulk-ban, prune), soundboard CRUD + float volume + send, AutoMod CRUD, audit logs, stage instances, webhooks CRUD + execute, role-connections metadata, and test entitlements.
- **Automatic `429 Retry-After` Backoff & Audit Reasons** — honors `Retry-After` headers and JSON `retry_after` fallbacks automatically, and RFC 3986 URL-encodes `X-Audit-Log-Reason` headers.
- **Gateway v10 (`veiled::GatewayClient` + `ZlibStreamInflater`)** — persistent `zlib` `zlib-stream` decompression (`0x00 0x00 0xFF 0xFF` flush boundary) with `HELLO`, `IDENTIFY`, `HEARTBEAT`/`ACK`, `RESUME`, `REQUEST_GUILD_MEMBERS`, and `VOICE_STATE_UPDATE` framing & URL builder.
- **Ed25519 Interaction Verification** — `veiled::verify_interaction_signature(...)` powered by OpenSSL 3 native `EVP_PKEY_ED25519`.
- **Zero-Code-Change D++ (`DPP`) Compatibility** — header-only `veiled/compat/dpp_compat.hpp` providing `api_base()`, `gateway_url()`, `cdn_base()`, and `rewrite_url(...)`.
- **Standard System Dependencies Only** — C++20 + CMake + `libcurl` + `zlib` + `openssl`.

## Dependencies

On Debian / Ubuntu:

```bash
sudo apt-get update
sudo apt-get install -y g++ cmake libcurl4-openssl-dev zlib1g-dev libssl-dev
```

## Build & Test

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

## Quickstart

```cpp
#include "veiled/veiled.hpp"
#include <cstdlib>
#include <iostream>

int main() {
    const std::string token = std::getenv("VEILED_TOKEN");
    veiled::RestClient rest(token);

    const auto me = rest.get_current_user();
    std::cout << "HTTP " << me.status << ": " << me.body << "\n";

    const auto msg = rest.create_message("400001", R"({"content":"Hello Veiled!"})");
    std::cout << "Sent: " << msg.body << "\n";

    // Gateway v10 URL & IDENTIFY frame
    veiled::GatewayClient gw(token, 513);
    std::cout << "Gateway: " << gw.url() << "\n";
    std::cout << "Identify: " << gw.identify_payload() << "\n";
}
```

## Zero-Code-Change D++ (`DPP`) Migration

```cpp
#include "veiled/compat/dpp_compat.hpp"

namespace vdpp = veiled::compat::dpp;

auto api     = vdpp::api_base();    // "https://api.veiled.lol/api/v10"
auto gateway = vdpp::gateway_url(); // "wss://gateway.veiled.lol/?v=10&encoding=json&compress=zlib-stream"
auto cdn     = vdpp::cdn_base();    // "https://cdn.veiled.lol"
auto fixed   = vdpp::rewrite_url("https://discord.com/api/v10/users/@me");
// -> "https://api.veiled.lol/api/v10/users/@me"
```

## Reference Bot

See [examples/reference-bot/main.cpp](examples/reference-bot/main.cpp):

```bash
VEILED_TOKEN="123456789.secret" ./build/veiled_reference_bot
```

## License

MIT — see [LICENSE](LICENSE).
