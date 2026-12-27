// Типизированный слой поверх db::Database (users) и redis::Client
// (access/refresh-токены) — auth.cpp/admin.cpp работают с UserRecord, а не с
// сырыми Row/SQL/RESP. Отдельный файл специально: если бэкенд любого из них
// снова сменится, меняются только реализации нужных функций здесь —
// auth.cpp это не заметит.
#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "db.hpp"
#include "passwords.hpp"
#include "redis_client.hpp"
#include "types.hpp"

namespace repo {

// Заводит пользователя, если его ещё нет (по google_sub), либо обновляет
// изменившиеся поля у существующего — атомарно, одним UPSERT. `id`
// назначается один раз при первом появлении и дальше никогда не меняется
// (ON CONFLICT не трогает существующий id).
UserRecord upsert_user(db::Database& db, const std::string& google_sub, const std::string& email,
                        bool email_verified, const std::string& name, const std::string& picture,
                        Role role);

std::optional<UserRecord> find_user_by_id(db::Database& db, const std::string& id);
std::optional<UserRecord> find_user_by_google_sub(db::Database& db, const std::string& google_sub);

// ---- Вход по паролю (change add-password-auth, таблица user_passwords) ----
// Email сюда приходит уже нормализованным (passwords::normalize_email), но
// поиск всё равно идёт по lower(email): у пользователей, заведённых через
// Google, email хранится как прислал Google.

// Пользователь по email. Если у адреса несколько записей (исторически
// допустимо для Google-пользователей с разными sub), берётся та, у которой
// есть пароль, затем самая старая — вход и регистрация видят один и тот же
// аккаунт. nullopt — адрес свободен.
std::optional<UserRecord> find_user_by_email(db::Database& db, const std::string& email);

// Пароль пользователя. nullopt — у него пароля нет (только Google).
std::optional<passwords::Record> find_password(db::Database& db, const std::string& user_id);

// Заводит пользователя только с паролем: email_verified=false, роль user,
// без google_sub, last_login_at пуст (входа ещё не было). Атомарно: если email
// уже занят — любым пользователем, в том числе Google, — ничего не создаёт и
// возвращает nullopt (одинаковое поведение для register, спека password-auth).
std::optional<UserRecord> create_password_user(db::Database& db, const std::string& email,
                                               const std::string& name,
                                               const passwords::Record& record);

// Устанавливает или заменяет пароль (UPSERT по user_id), updated_at = now().
void set_password(db::Database& db, const std::string& user_id, const passwords::Record& record);

// Удаляет пароль. Не ошибка, если его не было.
void delete_password(db::Database& db, const std::string& user_id);

// Неподтверждённая парольная учётная запись с этим email (email_verified=false
// и нет google_sub) — кандидат на «Google забирает аккаунт». nullopt — такой нет.
std::optional<UserRecord> find_unverified_password_user(db::Database& db, const std::string& email);

// Привязывает Google к парольной учётной записи одним запросом: google_sub,
// email_verified=true, имя/аватар из Google, last_login_at = now(), пароль
// удаляется. Условие (нет google_sub, email_verified=false) проверяется в
// самом UPDATE, поэтому параллельный вход не привяжет аккаунт дважды.
// nullopt — учётная запись уже не подходит (привязана или подтверждена).
// Роль не меняется (спека password-auth): неподтверждённая парольная запись
// всегда «user», и повышать её по ADMIN_EMAILS при привязке нельзя.
std::optional<UserRecord> link_google_sub(db::Database& db, const std::string& user_id,
                                          const std::string& google_sub, const std::string& name,
                                          const std::string& picture);

// Фиксирует успешный вход по паролю: users.last_login_at = now().
void touch_last_login(db::Database& db, const std::string& user_id);

// Жёсткое удаление — самообслуживание (см. DELETE /auth/me, auth.cpp) и,
// возможно позже, админ-инструмент. На users ссылается только
// telegram_links.user_id (ON DELETE CASCADE, миграция auth/000004) — связки
// Telegram пользователя удаляются вместе с ним.
// Токены пользователя (Redis) сюда не входят — их отзывает
// repo::revoke_all_user_tokens ДО этого вызова (см. auth.cpp): иначе между
// удалением строки и отзывом токенов остаётся окно, где ещё не истёкший
// access-токен продолжает проходить authenticate() для уже не существующего
// пользователя. Не бросает, если id уже не существует (DELETE ... WHERE
// не находит строк — это не ошибка, а idempotent-повтор).
void delete_user(db::Database& db, const std::string& id);

// Все пользователи — для админ-страницы (см. admin.cpp/pages::admin_users).
// Сортировка по email тут чисто для детерминированности ответа; итоговую
// сортировку по любому столбцу делает браузер кликом по заголовку.
std::vector<UserRecord> list_users(db::Database& db);

// Связки Telegram ↔ пользователь (таблица telegram_links, миграция
// auth/000004; org/docs/TODO_telegram_tokens.md, шаг 4). tg_user_id — строка
// из цифр (см. telegram::detail::normalize_tg_user_id).
struct TelegramLink {
    std::string tg_user_id;
    std::string user_id;
    std::string device_id;
    std::string tg_username;
    std::string created_at;
};

// Вставка или замена: повторное связывание того же Telegram-аккаунта (в т.ч.
// с другим пользователем) перезаписывает строку.
void upsert_telegram_link(db::Database& db, const TelegramLink& link);
std::optional<TelegramLink> find_telegram_link(db::Database& db, const std::string& tg_user_id);
std::vector<TelegramLink> list_telegram_links(db::Database& db, const std::string& user_id);
// Удаляет, только если связка принадлежит user_id: чужой tg_user_id — false.
bool delete_telegram_link(db::Database& db, const std::string& user_id, const std::string& tg_user_id);
// Удаляет по одному tg_user_id (/unlink из самого Telegram — там владелец
// связки и есть этот Telegram-аккаунт). Возвращает удалённую строку.
std::optional<TelegramLink> delete_telegram_link_by_tg(db::Database& db, const std::string& tg_user_id);
// Удаляет все связки пользователя (смена владельца записи — claim Google'ом,
// админский сброс пароля): связка — та же сессия, только в Postgres, и
// revoke_all_user_tokens её не трогает. Возвращает число удалённых строк.
size_t delete_all_telegram_links(db::Database& db, const std::string& user_id);

// Refresh-токены — в Redis, не в Postgres (переехали вместе с
// access-токенами — см. README google-auth, "Персистентность"): та же пара
// причин, что и у access-токенов, только острее — здесь TTL не 15 минут, а
// REFRESH_TOKEN_TTL_SECS (30 дней по умолчанию), и Redis-EXPIRE избавляет от
// накопления просроченного мусора, которым раньше (в Postgres) обрастала
// таблица refresh_tokens между использованиями токена. Персистентность
// Redis обязательна именно для этих ключей (AOF + volume, см.
// compose.yaml) — в отличие от access-токенов, потеря refresh-токенов при
// пересоздании контейнера разлогинила бы ВСЕХ пользователей на 30 дней
// вперёд, а не даёт самоисправиться за 15 минут.
// device — см. DeviceInfo (types.hpp): значение в Redis теперь не голый
// user_id, а JSON {"user_id","device_id","device_name","platform",
// "access_token_hash"} — так take_refresh_token ниже может вернуть
// устройство обратно и передать его в новую пару при ротации (см.
// auth::rotate_refresh_token), иначе "какое это устройство" терялось бы уже
// на первом /auth/refresh. access_token_hash — хэш access-токена, выпущенного
// В ЭТОЙ ЖЕ паре (см. auth::issue_tokens) — единственная надёжная связка
// "эта refresh-сессия ↔ её access-токен": device_id её не заменяет (у
// браузерных сессий, выпущенных до выдачи им device_id, он пуст до первого
// рефреша, и без этой связки нечем отличить ОДИН конкретный браузерный
// access-токен от access-токенов других сессий того же пользователя).
// Только благодаря этому полю revoke_user_sessions_if
// ниже может погасить не только refresh-, но и парный access-токен именно
// ЭТОЙ сессии, а не только "по совпадению device_id".
void store_refresh_token(redis::Client& redis, const std::string& token_hash,
                          const std::string& user_id, const DeviceInfo& device,
                          const std::string& access_token_hash, const std::string& family_id,
                          uint64_t ttl_secs);

// GETDEL — атомарно читает И удаляет запись ОДНОЙ командой (взамен
// "DELETE ... RETURNING" в прежней Postgres-реализации): токен одноразовый,
// повторное предъявление уже не найдёт ничего. nullopt от Redis (ключа
// нет — не существовал или истёк по TTL) -> сразу nullopt, до Postgres не
// доходим. Если токен был — value это user_id, но САМ UserRecord (email,
// role и т.п.) по-прежнему живёт в Postgres (см. find_user_by_id выше),
// поэтому нужен ещё один поход туда — этим отличается от access-токенов,
// которым отдельный UserRecord не требуется (там валидность и так уже
// подтверждена подписью JWT).
// Пара "пользователь + устройство, которому был выпущен этот refresh-токен"
// — см. DeviceInfo (types.hpp) и комментарий у store_refresh_token выше.
struct RefreshTokenOwner {
    UserRecord user;
    DeviceInfo device;
    std::string family_id;
};

// Цепочка (family_id) — все refresh-токены одного входа: ротация переносит её
// на новую пару. Не device_id: у телефона он один на все входы, и повтор
// токена из старого входа гасил бы новую сессию. Записи без family_id
// (выпущены до google-auth#38) получают её при первой ротации.
//
// Потраченный токен оставляет метку refresh_token:spent:<hash> на
// spent_ttl_secs — по ней find_spent_refresh_token узнаёт повтор. Префикс
// refresh_token: — чтобы метка попадала под ACL Redis; с ключом токена она не
// совпадёт, в base64url-хэше нет двоеточия.
std::optional<RefreshTokenOwner> take_refresh_token(redis::Client& redis, db::Database& db,
                                                     const std::string& token_hash,
                                                     uint64_t spent_ttl_secs);

struct SpentRefreshToken {
    std::string user_id;
    std::string family_id;
    uint64_t spent_at = 0; // unix-секунды
};
std::optional<SpentRefreshToken> find_spent_refresh_token(redis::Client& redis, const std::string& token_hash);

void revoke_refresh_token(redis::Client& redis, const std::string& token_hash);

// Активные access-токены — тоже в Redis (см. AppState::redis, README
// "Персистентность"): естественный TTL (Redis EXPIRE сам удаляет запись) и
// самый высокий churn — новая запись на каждый логин/рефреш. Ключом и здесь
// служит хэш токена (не сам JWT), тем же приёмом, что и у refresh-токенов
// выше (см. hash_token() в auth.cpp); значение — user_id, оно не участвует в
// проверке (проверяется только сам факт наличия ключа), но пригодится на
// будущее (например, "показать активные сессии пользователя"). В отличие от
// refresh-токенов, потеря этих записей не критична (см. комментарий выше) —
// поэтому им хватает и обычного TTL без пристального внимания к
// персистентности самого Redis.
//
// TTL передаётся явно (а не берётся из payload access-токена) — это разные
// вещи: TTL самого JWT (claim "exp") наружу этот код не смотрит вообще,
// вызывающая сторона (auth::issue_tokens) передаёт то же значение
// (state.access_token_ttl_secs), которым подписан токен, но могла бы в
// принципе передать и другое.
void store_access_token(redis::Client& redis, const std::string& token_hash,
                         const std::string& user_id, uint64_t ttl_secs);

// true — токен выпущен и ещё не отозван logout'ом и не истёк по TTL в Redis.
// Используется в auth::authenticate() ДОПОЛНИТЕЛЬНО к проверке подписи/exp
// самого JWT — это и даёт мгновенный отзыв, а не только естественное
// истечение (см. revoke_access_token ниже).
bool is_access_token_active(redis::Client& redis, const std::string& token_hash);

// Отзывает access-токен раньше его естественного истечения (logout).
// Мгновенно — но ТОЛЬКО для этого сервиса: auth::authenticate() здесь, в
// google-auth, проверяет Redis (см. выше), а wallet-api/wallet-gateway
// проверяют токен по JWKS локально (см. их util/jwks.hpp) и про это
// отозвание не узнают — их access-токен продолжит "работать" до истечения
// exp. См. README, "Мгновенный logout — только в auth-сервисе".
void revoke_access_token(redis::Client& redis, const std::string& token_hash);

// Отзывает ВСЕ активные access- и refresh-токены пользователя разом —
// принудительный logout ("выкинуть" конкретного user_id, а не себя самого
// через /auth/logout). Используется только из /admin/users, только
// Role::Admin (см. admin.cpp) — та же оговорка про "только для этого
// сервиса", что и у revoke_access_token выше, действует и здесь.
//
// По самому token_hash узнать user_id можно (это и есть значение ключа), а
// вот обратное — "все token_hash этого user_id" — Redis не умеет "найти все
// ключи по значению", поэтому store_access_token/store_refresh_token
// ДОПОЛНИТЕЛЬНО кладут хэш в множество-индекс (см. repo.cpp) на каждый
// выпуск; здесь оно вычитывается и оба множества-индекса тоже удаляются.
// Не абсолютно точно: если токен уже истёк сам (TTL) или был отозван
// поштучно (обычный /auth/logout), его хэш может остаться в индексе как
// "висячая" ссылка — DEL на уже отсутствующий ключ у Redis не ошибка, просто
// no-op, так что это не баг, а осознанный компромисс ради простоты (индекс
// не обязан быть идеально синхронизирован, только не терять реальные
// активные токены). MCP-токены (user_mcp_tokens:<id>) удаляются тем же
// проходом — их гасят и DELETE /auth/me, и админский выход.
void revoke_all_user_tokens(redis::Client& redis, const std::string& user_id);

// Одна активная (непросроченная) сессия пользователя = один непотраченный
// refresh-токен + устройство, которому он выдан (см. DeviceInfo, types.hpp).
// Экран "Устройства" (org/docs/TODO_mobile_sync.md, "Открытые вопросы", "Показ/
// отзыв одного конкретного устройства") строится из списка таких сессий, не
// из access-токенов — у access-токена нет собственного индекса "по
// устройству" (см. store_access_token выше), и он и так короткоживущий.
// Вид сессии: refresh-токен (браузер, телефон) или персональный MCP-токен
// (change add-mcp-personal-tokens, D5) — у них разные ключи в Redis, и отзыв
// удаляет ключ по виду.
enum class SessionKind { Refresh, Mcp };

struct SessionSummary {
    std::string token_hash;
    DeviceInfo device;
    // Хэш access-токена, выпущенного в паре с этим refresh-токеном (см.
    // store_refresh_token выше) — пусто только для сессий, переживших
    // формат до появления этого поля (тот же принцип терпимости к старому
    // формату, что и у device). Наружу (devices.cpp/JSON-ответ) не
    // отдаётся — чисто внутренняя связка для revoke_user_sessions_if.
    // У MCP-сессии всегда пусто: парного access-токена у неё нет.
    std::string access_token_hash;
    // Цепочка refresh-токенов (см. take_refresh_token). Пусто у MCP и у
    // записей до google-auth#38.
    std::string family_id;
    SessionKind kind = SessionKind::Refresh;
    // Unix-секунды. Refresh: момент выпуска текущего refresh-токена (поле
    // issued_at значения; у записей до его появления — nullopt). MCP: момент
    // последнего успешного обмена (до первого — nullopt).
    std::optional<uint64_t> last_used_at;
    // Момент истечения ключа в Redis (EXPIRETIME) — единственный источник
    // правды о сроке для обоих видов, работает и для старых refresh-записей.
    std::optional<uint64_t> expires_at;
};

// Все активные сессии пользователя — GET (не GETDEL, см. redis::Client::get):
// список не должен тратить чужой refresh-токен самим фактом показа. Заодно
// подчищает user_refresh_tokens:<user_id> (SREM) от хэшей, чьи ключи уже
// истекли по TTL — та же "не абсолютно точный, но самоисправляющийся индекс"
// логика, что у revoke_all_user_tokens (см. её комментарий), просто чистка
// происходит здесь, на чтении, а не только там, на удалении.
// Читает оба индекса: сначала refresh-сессии, затем MCP-сессии
// (kind = Mcp, platform "mcp", device_name — имя токена). MCP-токены при
// этом не продлеваются.
std::vector<SessionSummary> list_user_sessions(redis::Client& redis, const std::string& user_id);

// Отзывает refresh-токены сессий пользователя, для которых predicate(session)
// вернул true — общий примитив для трёх сценариев экрана "Устройства":
// "отозвать вот эту сессию" (predicate по token_hash), "закрыть все, кроме
// текущей" (predicate — НЕ текущая) и авто-схлопывание при новом мобильном
// входе (predicate — тот же device_id, см. auth::issue_tokens). Возвращает
// число реально отозванных refresh-сессий.
//
// Заодно гасит и ПАРНЫЙ access-токен каждой отозванной сессии
// (session.access_token_hash, см. SessionSummary) — благодаря этой связке
// (а не совпадению device_id, которое у старых браузерных сессий ещё пустое
// и потому неразличимо) отзыв бьёт точно по одной сессии, не по всем
// access-токенам пользователя разом, как это делает revoke_all_user_tokens.
// Действует та же оговорка, что и у него: мгновенно — но ТОЛЬКО для проверок
// внутри ЭТОГО сервиса (`auth::authenticate()` здесь смотрит в Redis, см.
// repo::is_access_token_active) — wallet-api/wallet-gateway проверяют
// access-токен по JWKS локально, в Redis не заглядывают вообще и про этот
// отзыв никогда не узнают: тот же самый access-токен у них "работает" до
// истечения `exp` (обычно 15 минут), сколько бы записей о нём ни удалили
// здесь. См. README, "Мгновенный logout — только в auth-сервисе".
int revoke_user_sessions_if(redis::Client& redis, const std::string& user_id,
                             const std::function<bool(const SessionSummary&)>& predicate);

// Персональные MCP-токены (change add-mcp-personal-tokens, D1/D2). Ключ
// mcp_token:<hash> — отдельный префикс, чтобы MCP-токен нельзя было
// предъявить как refresh (POST /auth/refresh ищет только refresh_token:<hash>),
// а refresh — на обмен MCP. Индекс user_mcp_tokens:<user_id> — SET хэшей, как
// user_refresh_tokens. Скользящий срок и потолок выражены сроком ключа (EXAT),
// фоновой чистки нет.
struct McpTokenRecord {
    std::string user_id;
    std::string device_id;
    std::string name;
    uint64_t created_at = 0;   // unix-секунды
    uint64_t cap_at = 0;       // created_at + 90 дней — дальше не продлевается
    uint64_t last_used_at = 0; // 0 — ещё ни разу не обменивался
};

namespace detail {

inline constexpr uint64_t kMcpIdleTtlSecs = 60ULL * 60 * 24 * 30; // 30 дней без обмена
inline constexpr uint64_t kMcpCapSecs = 60ULL * 60 * 24 * 90;     // 90 дней от выпуска

// Новый срок MCP-токена: min(now + 30 дней, cap_at). nullopt — потолок уже
// достигнут (now >= cap_at): продлевать нечего, токен недействителен.
// Защитная проверка на случай сдвига часов — сам ключ к этому моменту
// обычно уже истёк в Redis.
std::optional<uint64_t> next_mcp_expiry(uint64_t now, uint64_t cap_at);

std::string mcp_record_to_json(const McpTokenRecord& record);
// nullopt — не JSON или нет user_id: такую запись не принимаем.
std::optional<McpTokenRecord> mcp_record_from_json(const std::string& raw);

} // namespace detail

// SET mcp_token:<hash> EXAT next_mcp_expiry(created_at, cap_at), SADD в
// индекс и EXPIRE индекса на 90 дней. Возвращает момент истечения.
uint64_t store_mcp_token(redis::Client& redis, const std::string& token_hash, const McpTokenRecord& record);

// GET без продления. nullopt — ключа нет (не было, отозван, истёк).
std::optional<McpTokenRecord> find_mcp_token(redis::Client& redis, const std::string& token_hash);

// Успешный обмен: last_used_at = now, срок — next_mcp_expiry(now, cap_at),
// SET ... XX EXAT (не воскрешает отозванный между GET и SET ключ). nullopt —
// потолок достигнут или ключа уже нет; иначе новый момент истечения.
std::optional<uint64_t> touch_mcp_token(redis::Client& redis, const std::string& token_hash,
                                        McpTokenRecord record, uint64_t now);

// Удаляет ключ и хэш из индекса пользователя.
void revoke_mcp_token(redis::Client& redis, const std::string& user_id, const std::string& token_hash);

} // namespace repo
