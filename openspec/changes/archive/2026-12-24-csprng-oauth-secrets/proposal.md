# CSPRNG для секретов входа и регистрации

## Why

`random_string()` в `src/google.cpp` брал байты из `std::mt19937`, засеянного
32-битным `random_device` (не CSPRNG, всего 2^32 состояний потока). Из него —
OAuth `state` (CSRF), PKCE `code_verifier`, `confirm_token` подтверждения
регистрации и мобильный `nonce`. `POST /auth/nonce` отдаёт выход генератора без
аутентификации, давая атакующему материал для восстановления состояния потока и
предсказания следующих секретов (CWE-338, issue #36; регистрация сейчас open).

## What Changes

- `random_string()` берёт байты из `crypto::random_bytes()` (CSPRNG) и кодирует
  их base64url — тот же приём, что для refresh- и MCP-токенов.
- Убран `#include <random>` и `std::mt19937` из `google.cpp`.

## Impact

- Specs: `browser-sign-in` (требование о CSPRNG-источнике секретов).
- Code: `src/google.cpp`.
- Алфавит секретов меняется с `[A-Za-z0-9]` на base64url `[A-Za-z0-9_-]`
  (URL-безопасно, валидно для PKCE `code_verifier`), длины сохранены.
- `uuid::v4()` (wallet-common) пока не трогаем: UUID не используется как секрет
  (сверяется с `user_id`) — отдельная задача при необходимости.
