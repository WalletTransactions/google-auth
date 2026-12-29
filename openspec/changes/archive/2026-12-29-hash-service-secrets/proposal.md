## Why
google-auth хранит секреты сервисов открыто: утечка его настроек позволяет назваться
wallet-telegram, wallet-ai или wallet-mcp (WalletTransactions/.github-private#22).

## What Changes
- `TELEGRAM_SERVICE_SECRET` и секреты в `TOKEN_EXCHANGE_SECRETS` можно задать как
  `sha256:<64 hex>`. Открытые значения работают по-прежнему.
- Битый хеш — ошибка старта.

## Capabilities
### Modified Capabilities
- `token-exchange`: секрет или его хеш.
- `telegram-linking`: секрет или его хеш.

## Impact
Сервисы не меняются: в `X-Service-Secret` идёт исходный секрет. JWT клиента (RFC 7523)
не вводится: токены пользователей google-auth подписывает своим ключом, и взлом самого
сервиса он не закрыл бы.
