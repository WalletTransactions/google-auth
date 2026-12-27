# Повтор refresh-токена и пределы незавершённых входов

Задача: [google-auth#38](https://github.com/WalletTransactions/google-auth/issues/38) (medium).

## Why

Украденный и уже обменянный refresh-токен давал владельцу `401`, а вору —
живую сессию на 30 дней. `POST /auth/nonce` и `GET /auth/google` без
аутентификации копили записи в памяти без срока и потолка.

## What Changes

- Повтор потраченного refresh-токена гасит всю цепочку этого входа.
- Незавершённые входы, заявки и nonce живут 15 минут, не больше 10000 каждого вида.

## Capabilities

### Modified Capabilities

- `session-tokens` — повтор потраченного refresh-токена.
- `browser-sign-in`, `mobile-sign-in` — срок и предел записей.

## Impact

- `src/auth.cpp`, `src/repo.{hpp,cpp}`, `src/google.cpp`, `src/ttl_store.hpp` (новый), VERSION 1.0.3.
- Клиенты и ACL Redis не меняются. Живые сессии переживают выкат.
