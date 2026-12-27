// auth::claim_password_account (change add-password-auth, 3.2): «Google
// забирает неподтверждённый парольный аккаунт» на живых Postgres и Redis.
// Без TEST_DATABASE_URL и TEST_REDIS_HOST тесты пропускаются.
#include <cstdlib>

#include "auth.hpp"
#include "it_env.hpp"
#include "passwords.hpp"
#include "repo.hpp"
#include "test_framework.hpp"
#include "nlohmann/json.hpp"
#include "util/base64.hpp"
#include "util/uuid.hpp"

namespace {

constexpr int kIter = 1000;

std::string unique_email(const char* tag) {
    return std::string(tag) + "-" + uuidgen::v4().substr(0, 8) + "@claim.example.com";
}

int64_t token_claimed_at(const std::string& jwt) {
    auto begin = jwt.find('.') + 1;
    auto raw = b64::decode(jwt.substr(begin, jwt.find('.', begin) - begin));
    return nlohmann::json::parse(std::string(raw.begin(), raw.end())).value("claimed_at", int64_t{0});
}

std::string new_sub() { return "claim-sub-" + uuidgen::v4(); }

DeviceInfo web_device() {
    DeviceInfo d;
    d.platform = "web";
    d.device_name = "test";
    auth::ensure_browser_device_id(d);
    return d;
}

} // namespace

TEST(it_claim_takes_squatted_account_and_revokes_sessions) {
    REQUIRE_ENV(env);
    AppState& state = env->state;
    std::string email = unique_email("victim");
    state.admin_emails = {email}; // владелец адреса в ADMIN_EMAILS — роль при привязке всё равно не меняется

    auto squatter = repo::create_password_user(*state.db_pool->acquire(), email, "Атакующий",
                                               passwords::make_record("attacker password", kIter));
    REQUIRE(squatter.has_value());
    CHECK(squatter->role == Role::User); // email не подтверждён — админом не стать
    // Сессия захватчика живёт.
    auth::TokenPair stolen = auth::issue_tokens(state, *squatter, web_device());
    // И Telegram-чат захватчика привязан к записи (связка — в Postgres).
    repo::TelegramLink tg;
    tg.tg_user_id = std::to_string(100000000 + std::rand() % 900000000);
    tg.user_id = squatter->id;
    tg.device_id = uuidgen::v4();
    tg.tg_username = "squatter";
    repo::upsert_telegram_link(*state.db_pool->acquire(), tg);

    std::string sub = new_sub();
    auto claimed = auth::claim_password_account(state, sub, email, true, "Владелец", "https://pic/o");
    REQUIRE(claimed.has_value());
    CHECK_EQ(claimed->id, squatter->id); // та же идентичность — данные кошелька остаются на месте
    CHECK_EQ(claimed->google_sub, sub);
    CHECK(claimed->email_verified);
    CHECK_EQ(claimed->name, std::string("Владелец"));
    // Спека: привязка Google к парольной записи роль не меняет и автоматически не повышает.
    CHECK(claimed->role == Role::User);

    // Момент захвата — в токене, и переживает ротацию и повторный вход (#37).
    CHECK(claimed->claimed_at > 0);
    CHECK_EQ(token_claimed_at(auth::issue_tokens(state, *squatter, web_device()).access_token), int64_t{0});
    auth::TokenPair owner = auth::issue_tokens(state, *claimed, web_device());
    CHECK_EQ(token_claimed_at(owner.access_token), claimed->claimed_at);
    auto rotated = auth::rotate_refresh_token(state, owner.refresh_token);
    REQUIRE(rotated.has_value());
    CHECK_EQ(token_claimed_at(rotated->access_token), claimed->claimed_at);
    CHECK_EQ(auth::get_or_create_user(state, sub, email, true, "Владелец", "").claimed_at, claimed->claimed_at);

    // Пароль захватчика удалён, его сессия отозвана.
    CHECK(!repo::find_password(*state.db_pool->acquire(), squatter->id).has_value());
    CHECK(!auth::rotate_refresh_token(state, stolen.refresh_token).has_value());
    // Связка Telegram захватчика удалена — бот больше не получит токены владельца.
    CHECK(repo::list_telegram_links(*state.db_pool->acquire(), squatter->id).empty());
    CHECK(!repo::find_telegram_link(*state.db_pool->acquire(), tg.tg_user_id).has_value());

    // После привязки вход идёт обычным путём по google_sub; второй раз забирать нечего.
    CHECK(repo::find_user_by_google_sub(*state.db_pool->acquire(), sub).has_value());
    CHECK(!auth::claim_password_account(state, new_sub(), email, true, "Другой", "").has_value());

    repo::delete_user(*state.db_pool->acquire(), squatter->id);
    state.admin_emails.clear();
}

TEST(it_claim_requires_google_to_confirm_email) {
    REQUIRE_ENV(env);
    AppState& state = env->state;
    std::string email = unique_email("unverified");
    auto squatter = repo::create_password_user(*state.db_pool->acquire(), email, "Аккаунт",
                                               passwords::make_record("attacker password", kIter));
    REQUIRE(squatter.has_value());
    auth::TokenPair session = auth::issue_tokens(state, *squatter, web_device());

    // id_token с email_verified=false привязки не даёт: аккаунт остаётся как был.
    CHECK(!auth::claim_password_account(state, new_sub(), email, false, "Кто-то", "").has_value());
    CHECK(repo::find_password(*state.db_pool->acquire(), squatter->id).has_value());
    CHECK(repo::find_user_by_id(*state.db_pool->acquire(), squatter->id)->google_sub.empty());
    CHECK(auth::rotate_refresh_token(state, session.refresh_token).has_value()); // сессия жива

    repo::delete_user(*state.db_pool->acquire(), squatter->id);
}

TEST(it_claim_skips_when_sub_already_belongs_to_another_user) {
    REQUIRE_ENV(env);
    AppState& state = env->state;
    std::string email = unique_email("occupied");
    std::string sub = new_sub();
    // Этот Google-аккаунт уже заведён под другим email.
    auto owner = repo::upsert_user(*state.db_pool->acquire(), sub, unique_email("other"), true, "Владелец sub", "",
                                   Role::User);
    auto squatter = repo::create_password_user(*state.db_pool->acquire(), email, "Аккаунт",
                                               passwords::make_record("attacker password", kIter));
    REQUIRE(squatter.has_value());

    CHECK(!auth::claim_password_account(state, sub, email, true, "Владелец sub", "").has_value());
    CHECK(repo::find_password(*state.db_pool->acquire(), squatter->id).has_value()); // не тронут
    CHECK_EQ(repo::find_user_by_google_sub(*state.db_pool->acquire(), sub)->id, owner.id);

    repo::delete_user(*state.db_pool->acquire(), squatter->id);
    repo::delete_user(*state.db_pool->acquire(), owner.id);
}

TEST(it_claim_nothing_to_take_for_unknown_or_google_only_email) {
    REQUIRE_ENV(env);
    AppState& state = env->state;
    // Адреса нет вовсе.
    CHECK(!auth::claim_password_account(state, new_sub(), unique_email("nobody"), true, "Никто", "").has_value());

    // Адрес принадлежит Google-пользователю (подтверждённому) — автоматической привязки нет.
    std::string email = unique_email("googleuser");
    auto g = repo::upsert_user(*state.db_pool->acquire(), new_sub(), email, true, "Google", "", Role::User);
    CHECK(!auth::claim_password_account(state, new_sub(), email, true, "Второй Google", "").has_value());
    CHECK(repo::find_user_by_id(*state.db_pool->acquire(), g.id).has_value());
    repo::delete_user(*state.db_pool->acquire(), g.id);
}
