## MODIFIED Requirements

### Requirement: Аутентификация бота
Ручки `/internal/telegram/*` SHALL требовать заголовок `X-Service-Secret`,
равный `TELEGRAM_SERVICE_SECRET` (сравнение за постоянное время). Без
настроенного секрета они SHALL отвечать `503` `{"error":"Telegram-бот
выключен (TELEGRAM_SERVICE_SECRET)"}`, при неверном секрете — `401`
`{"error":"неверный X-Service-Secret"}`. wallet-gateway `/internal/*` не
проксирует.
Секрет в настройках SHALL приниматься открытым или как `sha256:<64 hex>`;
хеш в неверном формате SHALL останавливать старт.

#### Scenario: Пустой заголовок при пустом секрете
- **WHEN** секрет не задан и запрос пришёл без `X-Service-Secret`
- **THEN** ответ `503`, а не успех

#### Scenario: В настройках хеш
- **WHEN** секрет задан как `sha256:<hex>` и сервис предъявляет исходное значение
- **THEN** он опознан

#### Scenario: Предъявлен сам хеш
- **WHEN** в `X-Service-Secret` приходит значение `sha256:<hex>` из настроек
- **THEN** ответ `401`
