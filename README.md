# Sec-Bot — мониторинг новостей кибербезопасности

![Python](https://img.shields.io/badge/python-3.11-3776AB?logo=python&logoColor=white)
![Docker](https://img.shields.io/badge/docker-compose-2496ED?logo=docker&logoColor=white)
![DeepSeek](https://img.shields.io/badge/LLM-DeepSeek-4D6BFE)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

Бот раз в 6 часов собирает новости по кибербезопасности из RSS-лент и CISA KEV,
просит DeepSeek оценить критичность и присылает разбор в Telegram. Критичные
новости идут отдельными алертами, остальные — компактным дайджестом.
Личный инструмент, не SOC-платформа и не веб-сервис.

## Что делает

- Собирает до 20 записей с каждой из 6 RSS-лент за последние 24 часа и
  CISA KEV за 7 дней; уже отправленное пропускает.
- Отправляет до 20 самых свежих статей за цикл в DeepSeek батчами по 10.
  Модель возвращает JSON с критичностью, `kind`, переводом и признаками
  дублей; поля `overlap` (`full`/`partial`/`none`) и `seen_index` помогают
  отсеять повторы из предыдущих циклов.
- Публикует три потока: `🆕 CISA KEV`, `🔴 Алерты` (критичность 5) и
  `🟡 Контекст` (остальное и неанализированное). Сообщения режутся до 4000
  UTF-16-символов, ссылки и оригинальные заголовки сохраняются.
- Дедупликация: `seen_urls.json` и story-дубли — до LLM; CVE-дубли и полные
  LLM-дубли — после анализа. Подробности — в [docs/internals.md](docs/internals.md).
- После успешного цикла пишет heartbeat; после двух подряд ошибок отправляет
  служебное уведомление в `TELEGRAM_ADMIN_CHAT_ID` (или в основной чат).
- Раз в 6 часов повторяет цикл; после ошибки пауза растёт от 30 минут до 6 часов.

Пример ответа LLM:

```json
{"items": [{"i": 0, "criticality": 5, "kind": "news", "seen_index": null, "title_ru": "…", "summary_ru": "…", "details_ru": "…", "duplicate_of": null, "overlap": "none"}]}
```

## Требования

- Linux-хост с Docker Engine и Docker Compose v2.
- Ключ DeepSeek и Telegram-бот; ID чата/канала.
- Один экземпляр бота на комплект `seen_urls.json` и named volume: второй
  контейнер с теми же файлами будет дублировать отправку.
- Ориентир по ресурсам — лимиты из `docker-compose.yml`: 256 МБ RAM, 1 CPU.

## Структура проекта

```
sec-bot/
├── app.py                  # вся логика: RSS + KEV → LLM → Telegram
├── tests/                  # unittest-тесты
├── Dockerfile              # python:3.11-slim + digest, USER 10001
├── docker-compose.yml      # сервис sec-bot и named volume sec-bot-state
├── requirements.in         # прямые зависимости
├── requirements.txt        # lock-файл с хешами (pip-compile)
├── requirements-dev.txt    # ruff, mypy, types-requests, pip-audit
├── pyproject.toml          # настройки ruff/mypy
├── .env.example            # пример окружения
├── .github/                # CI и Dependabot
├── docs/internals.md       # дедупликация, память, ошибки
├── BACKLOG.md              # идеи и известные ограничения
├── seen_urls.json          # история отправленного (bind-mount с хоста)
└── README.md
```

`seen_urls.json` создаётся на хосте. `/app/state/recent.json` живёт в named
volume `sec-bot-state`; владелец тома наследуется из образа (`10001:10001`).

## Быстрый старт

```bash
git clone <repo-url> sec-bot && cd sec-bot

cp .env.example .env
$EDITOR .env
chmod 600 .env

# Файл должен быть именно файлом: без него Docker создаст каталог
echo '[]' > seen_urls.json
sudo chown 10001:10001 seen_urls.json

docker compose up -d --build
docker compose ps
docker compose logs -f --tail=50
```

Если `seen_urls.json` отсутствует, Docker создаст на его месте каталог и
бот не сможет вести историю. После завершения первого успешного цикла
`docker compose ps` должен показать `healthy`, а в логе — строку `[cycle]`.
Если публикуете в канал, добавьте бота администратором с правом публикации.

## Управление

```bash
docker compose down                    # остановить, данные сохраняются
docker compose up -d --build           # пересобрать после изменений кода
docker compose up -d --force-recreate  # применить новый .env
docker compose restart                 # просто перезапустить процесс
```

`restart` не перечитывает `.env` и не подхватывает изменения кода. Named
volume `sec-bot-state` переживает обычный `down` и пересборку.

### Обновление

```bash
git pull
docker compose up -d --build
```

Если изменилась только документация, пересборка контейнера не нужна.

### Сброс истории

Очистки `seen_urls.json` недостаточно: бот также помнит недавние заголовки и
истории в `recent.json`. Полный сброс:

```bash
docker compose down -v
echo '[]' | sudo tee seen_urls.json
docker compose up -d
```

`down -v` удаляет named volume с `recent.json`, а `tee` очищает историю
`seen_urls.json`. **Новости за последние 24 часа уйдут повторно.** Если файл
создаётся с нуля, после `tee` выполните `sudo chown 10001:10001 seen_urls.json`.

## Переменные окружения

Обязательные переменные проверяются при старте. Секреты передаются через
`.env` (`env_file` в compose), а не в образ.

| Переменная | Обязательна | Значение по умолчанию | Назначение |
|---|---|---|---|
| `DEEPSEEK_API_KEY` | да | — | ключ DeepSeek, `https://api.deepseek.com` |
| `TELEGRAM_TOKEN` | да | — | токен бота от `@BotFather` |
| `TELEGRAM_CHAT_ID` | да | — | ID чата/канала (у каналов начинается с `-100`) |
| `TELEGRAM_ADMIN_CHAT_ID` | нет | тот же чат | куда слать служебные уведомления о сбоях |
| `DRY_RUN` | нет | `0` | `1` — не отправлять в Telegram, но анализировать; см. ниже |
| `FILTER_NON_NEWS` | нет | `0` | `1` — отсев не-новостей; `0` — log-only |

Пример `.env` и значения-заглушки — в [`.env.example`](.env.example).
Чтобы узнать `chat_id`, напишите боту сообщение (например, `/start`), затем:

```bash
read -rsp "Токен бота: " TOKEN; echo
curl -s "https://api.telegram.org/bot${TOKEN}/getUpdates"; echo
unset TOKEN
```

Токен вводится скрыто и не попадает в историю команд. В ответе найдите
`"chat": {"id": …}` — это `TELEGRAM_CHAT_ID`.

## Источники

RSS: SecurityWeek, The Hacker News, Krebs on Security, BleepingComputer,
Zero Day Initiative и Dark Reading. CISA KEV забирается отдельным JSON-потоком
(`known_exploited_vulnerabilities.json`), с окном 7 дней и NVD-ссылками.
URL и правила KEV — в `app.py` и [docs/internals.md](docs/internals.md).

## DRY_RUN

```bash
DRY_RUN=1 docker compose up -d --force-recreate
docker compose logs -f --tail=50
# вернуть обычный режим
docker compose up -d --force-recreate
```

В `DRY_RUN` бот собирает и анализирует новости, но **не отправляет** сообщения
и **не пишет** `recent.json`. При этом намеренные пропуски (дубли, не-новости)
всё равно записываются в `seen_urls.json`. LLM-запросы выполняются и тратят
токены.

## Healthcheck и `unhealthy`

Бот обновляет `/tmp/heartbeat` только после успешного цикла; healthcheck
считает контейнер здоровым, если метке меньше 8 часов. `unhealthy` означает,
что циклы **падают или зависают** дольше этого срока — смотрите логи, это не
обязательно зависший LLM/Telegram. `restart: unless-stopped` не перезапускает
контейнер по `unhealthy`; для авторестарта нужен внешний watchdog.

## Пример лога

```text
2026-11-04 13:35:21 [INFO] sec-bot: [cycle] collected=39 kev=0 rss_new=2 window_dropped=56 dup_seen=37 dup_cycle=0 analyzed=2 ru_missing=0 llm_unconfirmed=0 non_news=0 non_news_guarded=0 story_dupes=0 story_max=0.00 kev_covered=0 cve_skipped=0 full_dupes=0 partial_dupes=0 cross_dupes=0 alerts=0 digest=2 messages=1 delivered=2 seen=142 dry_run=False
2026-11-04 13:35:21 [INFO] sec-bot: Сплю 360 мин до следующей проверки
```

## Настройки

Константы — в начале `app.py`; `DRY_RUN` и `FILTER_NON_NEWS` задаются в `.env`.
`CHECK_INTERVAL_SECONDS` и `FAILURE_RETRY_SECONDS` — интервалы цикла и
экспоненциального повтора после ошибок.

| Константа | Значение | Смысл |
|---|---|---|
| `RSS_FEEDS` | 6 лент | источники RSS |
| `FETCH_DEPTH` | `20` | максимум записей с ленты за цикл |
| `FETCH_WINDOW_HOURS` | `24` | окно свежести RSS |
| `ANALYZE_PER_CYCLE` | `20` | сколько статей за цикл уходит в LLM |
| `ANALYSIS_BATCH_SIZE` | `10` | новостей в одном вызове LLM |
| `ANALYSIS_BATCH_TIMEOUT` | `120` | таймаут батч-запроса, сек |
| `ANALYSIS_BATCH_MAX_TOKENS` | `4096` | лимит ответа батча |
| `ANALYSIS_SUMMARY_LIMIT` | `1500` | обрезка summary перед LLM |
| `ANALYSIS_SINGLE_TIMEOUT` | `60` | таймаут поштучного запроса, сек |
| `ALERTS_PER_MESSAGE` | `5` | алертов в сообщении |
| `P1_MAX_MESSAGES` | `5` | максимум сообщений с алертами; излишек → дайджест |
| `DIGEST_SPLIT_LIMIT` | `4000` | символов на сообщение (UTF-16) |
| `MAX_MESSAGES_PER_CYCLE` | `12` | мягкий потолок сообщений (только лог) |
| `MESSAGE_PAUSE_SECONDS` | `1` | пауза между сообщениями |
| `MAX_SEEN_URLS` | `5000` | последних ссылок в `seen_urls.json` |
| `CHECK_INTERVAL_SECONDS` | `6 * 60 * 60` | период опроса |
| `FAILURE_RETRY_SECONDS` | `30 * 60` | старт экспоненциального повтора после ошибок |
| `HTTP_TIMEOUT` | `20` | таймаут сетевого запроса, сек |
| `FETCH_ATTEMPTS` | `2` | попыток на ленту |
| `RETRY_DELAY_SECONDS` | `2` | пауза перед повтором, сек |
| `TELEGRAM_MAX_LENGTH` | `4096` | лимит длины сообщения Telegram |
| `KEV_TIMEOUT` | `15` | таймаут CISA KEV |
| `KEV_TRANSLATE_TIMEOUT` | `20` | таймаут перевода KEV |
| `KEV_LIMIT` | `10` | новых KEV-записей за прогон |
| `KEV_WINDOW_DAYS` | `7` | окно свежести KEV |
| `KEV_DESC_LIMIT` | `300` | обрезка описания KEV |
| `STORY_TTL_SECONDS` | `48 * 60 * 60` | окно поиска дублей-историй |
| `STORY_SIMILARITY` | `0.85` | порог схожести заголовков |
| `STORY_NEAR_MISS` | `0.4` | порог лога «почти совпадение» |
| `LLM_CONFIRM_SIMILARITY` | `0.25` | порог подтверждения LLM-дубля |
| `ZDI_GROUP_MIN` | `3` | сколько ZDI-адвизори одного продукта схлопывать |
| `RECENT_TITLES_TTL` | `24 * 60 * 60` | окно контекста для межцикловых повторов |
| `RECENT_TITLES_LIMIT` | `60` | сколько заголовков передавать в промпт |

## Если что-то не так

| Симптом | Причина | Решение |
|---|---|---|
| `401 ... api key is invalid` | ключ отозван/неверный | перевыпустить ключ, обновить `.env`, `up -d --force-recreate` |
| `402 Insufficient Balance` | нулевой баланс | пополнить счёт DeepSeek |
| `400 ... chat not found` | неверный `TELEGRAM_CHAT_ID` | получить настоящий `chat.id` через `getUpdates` |
| `403` на ленте | блокировка CDN/бот-защита | заменить источник |
| `[WARNING] CISA KEV fetch failed` | CISA 403/таймаут/битый JSON | проверить доступность URL; бот продолжит без KEV |
| `[WARNING] KEV translation failed` | LLM вернул битый JSON/таймаут | KEV уйдут с оригиналами; проверить ключ и баланс |
| `[RSS] … collected 0 of 20 in 24 h` | в ленте нет записей за сутки | норма: лента жива, новости старше окна |
| `Не удалось сохранить seen_urls.json` | нет прав на файл | `sudo chown 10001:10001 seen_urls.json` |
| `Не удалось сохранить recent-память` | нет прав на `/app/state`/том | проверить том; бот продолжит, но после рестарта будут повторы |
| `[WARNING] accounting mismatch` | сбой отбора/доставки | смотреть `[cycle]`; сообщить разработчику |
| `unhealthy` | циклы падают или зависают > 8 ч | смотреть логи; проверить LLM, Telegram и ошибки цикла |
| `[budget] N messages > 12` | новостей больше обычного | мягкий лимит: всё отправлено, сообщений больше |
| Контейнер сразу падает | не заданы переменные | проверить `.env` и `docker compose config` |

## Разработка

```bash
python -m venv .venv && source .venv/bin/activate
pip install --require-hashes -r requirements.txt
pip install -r requirements-dev.txt

ruff check .
mypy app.py
python -m unittest discover -s tests -v
pip-audit -r requirements.txt
```

То же самое, плюс сборка Docker-образа и проверки `import app`, UID 10001 и
read-only `/app/app.py`, выполняется в CI на push/PR и раз в неделю:
[`.github/workflows/ci.yml`](.github/workflows/ci.yml). Конфиги — в
[`pyproject.toml`](pyproject.toml); тестов — 218 (5 `expectedFailure`).

### Обновление зависимостей

`requirements.txt` генерируется из `requirements.in` под Python 3.11, вручную
его не правят. Прямые версии меняются в `requirements.in`, затем:

```bash
pip install -r requirements-dev.txt
python -m pip install pip-tools
pip-compile --generate-hashes --output-file requirements.txt requirements.in
pip install --require-hashes -r requirements.txt
pip-audit -r requirements.txt
```

Dependabot обновляет pip/docker/actions раз в месяц. Известные ограничения и
планы — в [BACKLOG.md](BACKLOG.md).

## Безопасность

- `.env` не коммитится; в контейнер передаётся через `env_file`, а не в образ.
- Контейнер не работает от root: `USER 10001:10001`, rootfs read-only,
  `--no-new-privileges`, `cap_drop: ALL`.
- Токены, попавшие в переписку или логи, перевыпустите: DeepSeek — в кабинете,
  Telegram — через `@BotFather` → `/revoke`.

## Документация и лицензия

- [docs/internals.md](docs/internals.md) — дедупликация, память, источники и
  обработка ошибок.
- [BACKLOG.md](BACKLOG.md) — идеи, известные ограничения и планы.
- MIT — см. [LICENSE](LICENSE). Автор: Sergey Kravchenko.
