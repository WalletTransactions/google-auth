# browser-sign-in Specification

## Purpose

Вход через Google из браузера: OAuth 2.0 Authorization Code + PKCE, проверка
`id_token` Google и выпуск своей сессии в cookie. Новый Google-аккаунт
получает учётную запись только после явного подтверждения.

## Requirements

### Requirement: Начало входа
`GET /auth/google` SHALL при `AUTH_METHODS` `google` или `both` отвечать редиректом на
`https://accounts.google.com/o/oauth2/v2/auth` с параметрами `client_id`,
`redirect_uri`, `response_type=code`, `scope=openid email profile`, `state`,
`code_challenge` (S256 от одноразового `code_verifier`),
`code_challenge_method=S256`, `access_type=online`, `prompt=select_account`.
Пара `state` → (`code_verifier`, `redirect_uri`) SHALL храниться в памяти
процесса до callback; после рестарта сервиса незавершённые входы теряются.
При `AUTH_METHODS=password` ручка SHALL отвечать `403`
`{"error":"auth_method_disabled"}` (см. `password-auth`).

#### Scenario: Пользователь жмёт «Войти через Google»
- **WHEN** браузер открывает `GET /auth/google`
- **THEN** ответ — редирект на Google с новым `state` и `code_challenge`, и `state` запомнен на сервере

#### Scenario: Google отключён настройкой
- **WHEN** `AUTH_METHODS=password` и браузер открывает `GET /auth/google`
- **THEN** ответ `403` `{"error":"auth_method_disabled"}`, на Google редиректа нет

### Requirement: Выбор redirect_uri
`redirect_uri` SHALL строиться как `<схема>://<хост>/auth/google/callback`, где
хост — `X-Forwarded-Host`, а если его нет — `Host`, а схема — `https`, если
пришёл `X-Forwarded-Proto: https`, иначе `http`. Хост вида `192.168.x.y[:порт]`
(голый IP) SHALL сначала переписываться в `192.168.x.y.nip.io[:порт]`.
Получившийся адрес SHALL использоваться, только если он есть в
`ALLOWED_REDIRECT_URIS` или совпадает с `REDIRECT_URL`; иначе SHALL
использоваться `REDIRECT_URL` (по умолчанию
`http://localhost:8080/auth/google/callback`).

#### Scenario: Вход с телефона в LAN
- **WHEN** запрос пришёл через гейтвей с `X-Forwarded-Host: 192.168.1.105:8090`, а `http://192.168.1.105.nip.io:8090/auth/google/callback` есть в `ALLOWED_REDIRECT_URIS`
- **THEN** Google получает этот nip.io-адрес как `redirect_uri`

#### Scenario: Уже nip.io-хост
- **WHEN** `Host: 192.168.1.105.nip.io:8090`
- **THEN** хост не переписывается повторно и сверяется со списком как есть

#### Scenario: Незнакомый хост
- **WHEN** `Host` не даёт адреса из списка
- **THEN** используется `REDIRECT_URL`

#### Scenario: Вход через TLS
- **WHEN** запрос пришёл с `X-Forwarded-Host: wallet.example.com` и `X-Forwarded-Proto: https`, а `https://wallet.example.com/auth/google/callback` есть в `ALLOWED_REDIRECT_URIS`
- **THEN** Google получает этот https-адрес как `redirect_uri`

### Requirement: Обмен кода в callback
`GET /auth/google/callback` SHALL принимать `code` и `state`, однократно
забирать сохранённую по `state` запись и обменивать `code` на токены в
`https://oauth2.googleapis.com/token` с тем же `redirect_uri` и
`code_verifier`, что ушли в Google при начале входа.

#### Scenario: Повтор старой ссылки
- **WHEN** callback приходит с `state`, который уже использован или неизвестен
- **THEN** ответ — HTML-страница ошибки с текстом «Неизвестный или уже использованный state — возможная CSRF-атака либо повторный переход по старой ссылке. Начните вход заново.»

#### Scenario: Google вернул ошибку
- **WHEN** callback пришёл с параметром `error=access_denied`
- **THEN** ответ — страница ошибки «Google вернул ошибку авторизации: access_denied»

### Requirement: Проверка id_token Google
`id_token` SHALL приниматься, только если его `kid` есть в JWKS Google
(`https://www.googleapis.com/oauth2/v3/certs`), подпись RS256 верна, `exp` не
истёк, `iss` — `https://accounts.google.com` или `accounts.google.com`, `aud`
равен `GOOGLE_CLIENT_ID` и `sub` не пуст.

#### Scenario: Токен для другого клиента
- **WHEN** `id_token` выпущен для чужого `client_id`
- **THEN** вход отклоняется с причиной «неверный audience в id_token»

### Requirement: Запросы к Google
Запросы к Google SHALL идти только по IPv4, с проверкой сертификата
(системное хранилище или `CA_BUNDLE_PATH`) и таймаутами соединения и чтения по
10 с.

#### Scenario: Сеть без исходящего IPv6
- **WHEN** у хоста нет маршрута в интернет по IPv6
- **THEN** обмен кода и загрузка JWKS идут по IPv4 без зависания

### Requirement: Ошибки входа — HTML со статусом 200
Все отказы браузерного входа (ошибка Google, нет `code`/`state`, неизвестный
`state`, сбой обмена, неверный `id_token`, неизвестный confirm-токен) SHALL
отдаваться HTML-страницей «Не удалось войти» с текстом причины и ссылкой
«Попробовать снова» на `/`, со статусом `200`. Текст причины SHALL
экранироваться (`&`, `<`, `>`, `"`, `'`): в нём бывают параметр `error` из
адреса и ответы Google.

#### Scenario: Подпись id_token не прошла
- **WHEN** `id_token` подписан неизвестным ключом
- **THEN** страница содержит «Не удалось верифицировать учётную запись: …», статус `200`

#### Scenario: Разметка в параметре error
- **WHEN** открыт `/auth/google/callback?error=<script>alert(1)</script>`
- **THEN** страница показывает `<script>alert(1)</script>` как текст (`&lt;script&gt;…`), скрипт не выполняется

### Requirement: Вход существующего пользователя
Если `sub` из `id_token` уже есть среди пользователей, сервис SHALL обновить
email, `email_verified`, имя, аватар и время последнего входа, выпустить новую
сессию для устройства `platform=web` (новый `device_id` на каждый вход,
`device_name` — `User-Agent`), выставить cookie сессии и ответить редиректом
на `/`.

#### Scenario: Повторный вход
- **WHEN** пользователь с уже заведённым Google-аккаунтом завершает вход
- **THEN** ответ — `302` на `/` с двумя `Set-Cookie` (`session` и `refresh_token`)

### Requirement: Отложенная регистрация
Если `sub` ещё не известен, сервис SHALL NOT создавать пользователя сразу: он
SHALL показать страницу «Аккаунт не найден» с именем, email и аватаром (все
значения HTML-экранированы) и формой `POST /auth/google/confirm-signup` со
скрытым одноразовым `token`. Проверенные claim'ы SHALL храниться в памяти до
подтверждения, но не дольше 15 минут. Исключение: если `email_verified=true` и email совпадает с
неподтверждённой парольной учётной записью без `google_sub`, сервис SHALL
привязать её (см. `password-auth`), выпустить сессию `platform=web` и
ответить редиректом на `/`, не показывая эту страницу.

#### Scenario: Имя с разметкой
- **WHEN** имя в Google-профиле содержит `<script>`
- **THEN** на странице оно выводится текстом, а не разметкой

#### Scenario: Email занят неподтверждённым парольным аккаунтом
- **WHEN** новый для Google `sub` приходит с `email_verified=true`, а такой email есть у парольной учётной записи с `email_verified=false`
- **THEN** ответ — `302` на `/` с cookie сессии, страницы «Аккаунт не найден» нет, пароль той записи удалён

### Requirement: Подтверждение регистрации
`POST /auth/google/confirm-signup` с известным `token` SHALL однократно
создать пользователя, выпустить сессию `platform=web` и ответить редиректом
на `/`.

#### Scenario: Повтор подтверждения
- **WHEN** тот же `token` отправлен второй раз
- **THEN** ответ — страница ошибки «Заявка на регистрацию не найдена или уже обработана — начните вход заново.»

#### Scenario: Новый пользователь подтверждает
- **WHEN** новый пользователь жмёт «Создать аккаунт»
- **THEN** появляется учётная запись, ответ — `302` на `/` с cookie сессии

#### Scenario: Новый пользователь отказывается
- **WHEN** новый пользователь жмёт «Отмена»
- **THEN** учётная запись не создаётся

### Requirement: Стартовая страница
`GET /` SHALL отдавать HTML-страницу со ссылками на доступные способы входа:
кнопка «Войти через Google» (ссылка на `/auth/google`) при `AUTH_METHODS`
`google` или `both`; при `password` или `both` — подсказка, что вход по паролю
выполняется через `POST /auth/login`. Через гейтвей `/` обслуживает wallet-web, поэтому
страница видна только при прямом обращении к сервису.

#### Scenario: Прямой заход
- **WHEN** `GET /` на порт сервиса при `AUTH_METHODS=both`
- **THEN** ответ `200`, `text/html; charset=utf-8`, в теле ссылка `/auth/google`

#### Scenario: Только пароль
- **WHEN** `GET /` при `AUTH_METHODS=password`
- **THEN** в теле нет ссылки `/auth/google`

### Requirement: Секреты входа и регистрации из CSPRNG
Непредсказуемые секреты, которые сервис выдаёт для входа и регистрации — OAuth
`state`, PKCE `code_verifier`, `confirm_token` подтверждения регистрации и
мобильный `nonce` — SHALL генерироваться из криптографического ГСЧ (CSPRNG), а не
из `std::mt19937` или иного предсказуемого источника (CWE-338).

#### Scenario: Секреты OAuth-старта
- **WHEN** сервис формирует редирект на OAuth-провайдера
- **THEN** `state` и PKCE `code_verifier` берутся из CSPRNG и непредсказуемы по прошлым значениям

#### Scenario: Выдача nonce без аутентификации
- **WHEN** клиент вызывает `POST /auth/nonce` и получает `nonce`
- **THEN** выданное значение не позволяет предсказать последующие секреты сервиса, так как источник — CSPRNG

### Requirement: Предел незавершённых входов
Записи начатых входов (`state` с PKCE) и заявок на регистрацию SHALL жить в
памяти 15 минут, не больше 10000 каждого вида. При переполнении SHALL
вытесняться самая старая. Просроченная или вытесненная запись ведёт себя как
неизвестная.

#### Scenario: Поток начатых входов
- **WHEN** без аутентификации приходит больше 10000 `GET /auth/google` за 15 минут
- **THEN** сервис хранит последние 10000 записей, память дальше не растёт

#### Scenario: Возврат от Google через час
- **WHEN** callback приходит через час после начала входа
- **THEN** ответ — та же страница ошибки, что для неизвестного `state`
