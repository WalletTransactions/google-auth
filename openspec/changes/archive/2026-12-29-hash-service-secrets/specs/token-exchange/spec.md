## MODIFIED Requirements

### Requirement: Аутентификация вызывающего сервиса
Вызывающий сервис SHALL предъявлять `X-Service-Secret`, совпадающий с секретом
одного из сервисов в `TOKEN_EXCHANGE_SECRETS`. Совпавший сервис становится
actor'ом обмена. Неверный или пустой секрет — `401` `{"error":"invalid_client"}`.
Пустая `TOKEN_EXCHANGE_SECRETS` — `503` `{"error":"unavailable"}` на любой запрос.
Секрет в настройках SHALL приниматься открытым или как `sha256:<64 hex>`;
хеш в неверном формате SHALL останавливать старт.

#### Scenario: Неверный секрет
- **WHEN** запрос несёт `X-Service-Secret`, которого нет в `TOKEN_EXCHANGE_SECRETS`
- **THEN** ответ `401` `{"error":"invalid_client"}`, subject-токен не проверяется

#### Scenario: Обмен выключен
- **WHEN** `TOKEN_EXCHANGE_SECRETS` пуста
- **THEN** любой запрос получает `503` `{"error":"unavailable"}`

#### Scenario: В настройках хеш
- **WHEN** секрет задан как `sha256:<hex>` и сервис предъявляет исходное значение
- **THEN** он опознан

#### Scenario: Предъявлен сам хеш
- **WHEN** в `X-Service-Secret` приходит значение `sha256:<hex>` из настроек
- **THEN** ответ `401`
