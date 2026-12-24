# Tasks

## 1. CSPRNG
- [x] 1.1 `random_string()` в `src/google.cpp`: источник — `crypto::random_bytes()` + base64url вместо `std::mt19937`; убрать `#include <random>`

## 2. Выкат и проверка
- [x] 2.1 Сборка google-auth и `ctest` зелёные (CI, PR #39)
- [x] 2.2 rc-тег на конец линии, строка `ok` в history test — `v1.0.2-rc.1`, history `ok` 2026-12-24T06:59
- [x] 2.3 На test: `POST /auth/nonce` → nonce 32 симв. base64url, два вызова различаются (есть `_`/`-` — новый генератор); редирект `GET /auth/google` содержит `state` (base64url) и `code_challenge` (S256); `/healthz` 200

## 3. Архив
- [x] 3.1 `openspec validate csprng-oauth-secrets --strict`
- [x] 3.2 Архивировать change после проверки на test
