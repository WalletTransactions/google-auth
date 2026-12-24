# Tasks

## 1. CSPRNG
- [ ] 1.1 `random_string()` в `src/google.cpp`: источник — `crypto::random_bytes()` + base64url вместо `std::mt19937`; убрать `#include <random>`

## 2. Выкат и проверка
- [ ] 2.1 Сборка google-auth и `ctest` зелёные (CI)
- [ ] 2.2 rc-тег на конец линии, строка `ok` в history test
- [ ] 2.3 На test: `POST /auth/nonce` → nonce в base64url нужной длины, два вызова различаются; редирект OAuth-старта содержит `state` и `code_challenge`; вход по-прежнему работает

## 3. Архив
- [ ] 3.1 `openspec validate csprng-oauth-secrets --strict`
- [ ] 3.2 Архивировать change после проверки на test
