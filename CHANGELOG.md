# Changelog

All notable changes to `veiled.cpp` will be documented in this file.

## [0.1.1]

- Build Linux release libraries on Debian Bookworm and verify that an external CMake project can link the reference bot against the installed SDK.

## [0.1.0] - 2026-12-31

### Added
- Modern C++20 Bot API v10 REST client (`veiled::RestClient`) backed by `libcurl`.
- Automatic HTTP `429 Too Many Requests` `Retry-After` (header + JSON fallback) backoff and RFC 3986 URL-encoded `X-Audit-Log-Reason` header support.
- Full REST v10 endpoint coverage: users (`@me`), guilds, channels, messages CRUD, polls, application commands & permissions v2, members (`guilds.join`, `flags`, bulk-ban, prune), soundboard CRUD + float volume + send, AutoMod CRUD, audit logs, stage instances, webhooks CRUD + execute, role-connections metadata, and test entitlements.
- Gateway v10 framing, URL builder, session state tracker (`veiled::GatewayClient`), and persistent `zlib-stream` inflater (`veiled::ZlibStreamInflater`).
- OpenSSL 3 native `EVP_PKEY_ED25519` interaction signature verification (`veiled::verify_interaction_signature`).
- Zero-code-change D++ (`DPP`) compatibility header (`include/veiled/compat/dpp_compat.hpp`).
- Open-source reference bot (`examples/reference-bot/main.cpp`) and CTest unit + embedded POSIX loopback test suite (`tests/veiled_tests.cpp`).
