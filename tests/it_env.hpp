// Окружение интеграционных тестов: живые Postgres и Redis из TEST_DATABASE_URL
// и TEST_REDIS_HOST (host[:port]). Без них REQUIRE_ENV пропускает тест.
#pragma once

#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>

#include "app_state.hpp"
#include "rsa_test_key.hpp"
#include "test_framework.hpp"

struct ItEnv {
    TempRsaKeyFile key;
    AppState state;
};

// nullptr — окружения для интеграционных тестов нет.
inline ItEnv* it_env() {
    static std::unique_ptr<ItEnv> env;
    static bool tried = false;
    if (!tried) {
        tried = true;
        const char* url = std::getenv("TEST_DATABASE_URL");
        const char* redis_addr = std::getenv("TEST_REDIS_HOST");
        if (url != nullptr && *url != '\0' && redis_addr != nullptr && *redis_addr != '\0') {
            env = std::make_unique<ItEnv>();
            env->state.jwt_signing_key = std::make_unique<crypto::RsaSigningKey>(env->key.path());
            env->state.db_pool = std::make_unique<db::Pool>(url, 2);
            std::string host = redis_addr;
            int port = 6379;
            auto colon = host.find(':');
            if (colon != std::string::npos) {
                port = std::stoi(host.substr(colon + 1));
                host = host.substr(0, colon);
            }
            env->state.redis = std::make_unique<redis::Client>(host, port, "");
        }
    }
    return env.get();
}

#define REQUIRE_ENV(var)                                                                        \
    ItEnv* var = it_env();                                                                      \
    if (var == nullptr) {                                                                       \
        std::cerr << "  [SKIP] " << ::testing::current_test_name() << ": нет TEST_DATABASE_URL/TEST_REDIS_HOST\n"; \
        return;                                                                                 \
    }
