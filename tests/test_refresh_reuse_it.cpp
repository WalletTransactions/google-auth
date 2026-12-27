// Повтор потраченного refresh-токена (google-auth#38) на живых Postgres и Redis.
#include "auth.hpp"
#include "it_env.hpp"
#include "passwords.hpp"
#include "repo.hpp"
#include "util/uuid.hpp"

namespace {

// Пользователь на один тест; grace возвращается к исходному.
struct Case {
    explicit Case(AppState& s) : state(s), grace(s.refresh_reuse_grace_secs) {
        user = *repo::create_password_user(*state.db_pool->acquire(),
                                           "reuse-" + uuidgen::v4() + "@example.com", "Повтор",
                                           passwords::make_record("some password", 1000));
    }
    ~Case() {
        repo::revoke_all_user_tokens(*state.redis, user.id);
        repo::delete_user(*state.db_pool->acquire(), user.id);
        state.refresh_reuse_grace_secs = grace;
    }
    // Один и тот же телефон: device_id общий для всех входов.
    auth::TokenPair login(const std::string& device_id = uuidgen::v4()) {
        DeviceInfo d;
        d.device_id = device_id;
        d.platform = "android";
        return auth::issue_tokens(state, user, d);
    }
    std::size_t sessions() { return repo::list_user_sessions(*state.redis, user.id).size(); }

    AppState& state;
    uint64_t grace;
    UserRecord user;
};

} // namespace

TEST(it_refresh_reuse_revokes_only_that_login) {
    REQUIRE_ENV(env);
    Case c(env->state);
    c.state.refresh_reuse_grace_secs = 0;
    auth::TokenPair other = c.login();
    auth::TokenPair first = c.login();
    auto second = auth::rotate_refresh_token(c.state, first.refresh_token);
    REQUIRE(second.has_value());
    auto third = auth::rotate_refresh_token(c.state, second->refresh_token); // цепочка переживает ротации
    REQUIRE(third.has_value());

    CHECK(!auth::rotate_refresh_token(c.state, first.refresh_token).has_value());
    CHECK(!auth::rotate_refresh_token(c.state, third->refresh_token).has_value());
    CHECK(auth::rotate_refresh_token(c.state, other.refresh_token).has_value());
}

TEST(it_refresh_reuse_within_grace_keeps_session) {
    REQUIRE_ENV(env);
    Case c(env->state);
    auth::TokenPair first = c.login();
    auto second = auth::rotate_refresh_token(c.state, first.refresh_token);
    REQUIRE(second.has_value());
    CHECK(!auth::rotate_refresh_token(c.state, first.refresh_token).has_value()); // вторая вкладка
    CHECK(auth::rotate_refresh_token(c.state, second->refresh_token).has_value());
}

TEST(it_refresh_reuse_of_previous_login_keeps_new_one) {
    REQUIRE_ENV(env);
    Case c(env->state);
    c.state.refresh_reuse_grace_secs = 0;
    std::string phone = uuidgen::v4();
    auth::TokenPair old_login = c.login(phone);
    REQUIRE(auth::rotate_refresh_token(c.state, old_login.refresh_token).has_value());
    auth::TokenPair new_login = c.login(phone);
    CHECK(!auth::rotate_refresh_token(c.state, old_login.refresh_token).has_value());
    CHECK(auth::rotate_refresh_token(c.state, new_login.refresh_token).has_value());
}

TEST(it_logout_with_spent_token_closes_live_session) {
    REQUIRE_ENV(env);
    Case c(env->state);
    auth::TokenPair first = c.login();
    REQUIRE(auth::rotate_refresh_token(c.state, first.refresh_token).has_value()); // обменял вор
    CHECK_EQ(c.sessions(), std::size_t{1});
    auth::revoke_refresh_token(c.state, first.refresh_token);
    CHECK_EQ(c.sessions(), std::size_t{0});
}

// Запись, выпущенная до появления family_id: обмен работает, цепочка начинается с него.
TEST(it_refresh_record_without_family_starts_one) {
    REQUIRE_ENV(env);
    Case c(env->state);
    std::string hash = "legacy-" + uuidgen::v4();
    c.state.redis->set_ex("refresh_token:" + hash, "{\"user_id\":\"" + c.user.id + "\"}", 60);
    auto owner = repo::take_refresh_token(*c.state.redis, *c.state.db_pool->acquire(), hash, 60);
    REQUIRE(owner.has_value());
    CHECK(!owner->family_id.empty());
    auto spent = repo::find_spent_refresh_token(*c.state.redis, hash);
    REQUIRE(spent.has_value());
    CHECK_EQ(spent->family_id, owner->family_id);
}
