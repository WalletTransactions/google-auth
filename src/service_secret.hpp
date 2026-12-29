// Секрет сервиса в настройках google-auth (TELEGRAM_SERVICE_SECRET,
// TOKEN_EXCHANGE_SECRETS): "sha256:<64 hex>" или сам секрет. С хешем утечка
// настроек google-auth не позволяет назваться сервисом: в X-Service-Secret он
// предъявляет исходное значение. Быстрый SHA-256 годится, потому что секрет
// случайный (openssl rand), а не придуманный человеком.
#pragma once

#include <cstddef>
#include <stdexcept>
#include <string>
#include <vector>

#include "util/crypto.hpp"

namespace service_secret {

inline constexpr const char* kHashPrefix = "sha256:";

// SHA-256 секрета, 32 байта. Бросает std::invalid_argument, если после
// "sha256:" не ровно 64 hex-символа; текст исключения значения не содержит.
inline std::vector<unsigned char> digest(const std::string& configured) {
    static const std::string prefix = kHashPrefix;
    if (configured.compare(0, prefix.size(), prefix) != 0) return crypto::sha256(configured);

    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::vector<unsigned char> out;
    bool ok = configured.size() == prefix.size() + 64;
    for (std::size_t i = prefix.size(); ok && i < configured.size(); i += 2) {
        int hi = nibble(configured[i]);
        int lo = nibble(configured[i + 1]);
        ok = hi >= 0 && lo >= 0;
        if (ok) out.push_back(static_cast<unsigned char>(hi * 16 + lo));
    }
    if (!ok) throw std::invalid_argument("после sha256: нужно ровно 64 hex-символа");
    return out;
}

} // namespace service_secret
