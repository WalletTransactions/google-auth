# Метка захвата аккаунта в токене

Задача: [google-auth#37](https://github.com/WalletTransactions/google-auth/issues/37) (medium, pre-hijacking).

## Why

При захвате парольного аккаунта через Google сбрасывались пароль, сессии и
Telegram, но не доступ к леджеру в wallet-api.

## What Changes

- Момент захвата хранится в `users.claimed_at` и уходит в токены.
- Доступ снимает wallet-api (change `claim-access-reset`).

## Capabilities

### Modified Capabilities

- `password-auth` — метка захвата в токене.

## Impact

- Миграция 000006, `src/repo.cpp`, `src/auth.cpp`, `src/telegram.cpp`, VERSION 1.0.4.
- Нужен wallet-api 1.2.10; порядок выката любой.
