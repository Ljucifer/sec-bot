# Sec-Bot — мониторинг новостей кибербезопасности

![Python](https://img.shields.io/badge/python-3.11-3776AB?logo=python&logoColor=white)
![Docker](https://img.shields.io/badge/docker-compose-2496ED?logo=docker&logoColor=white)
![DeepSeek](https://img.shields.io/badge/LLM-DeepSeek-4D6BFE)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

Бот раз в 6 часов собирает новости по кибербезопасности из RSS-лент и из каталога
CISA KEV (Known Exploited Vulnerabilities), просит DeepSeek оценить критичность
каждой новости и присылает разбор в Telegram. Критичные новости (0-day, массовые
взломы) помечаются отдельным заголовком, остальные идут как дайджест.

> **English TL;DR** — self-hosted Telegram bot: reads security RSS feeds and
> CISA KEV, scores each story with DeepSeek (1–5), translates titles into Russian,
> and posts a compact digest. Personal project, not a SOC platform.

---

## Статус

Личный проект для собственного мониторинга, а не продукт и не SOC-платформа:
один Telegram-канал, конфиг в константах, без веб-интерфейса и мультипользовательности.

- **Дедупликация**: полные дубли пропускаются и помечаются в истории —
  внутри цикла (`overlap=full`), межцикловые (`cross full`) и повторы по CVE.
  Из группы дублей остаётся самая информативная новость. Частичные
  (`partial` — раундапы и follow-up'ы) остаются. `story_dupes`, `story_max`
  и `kev_covered` тоже собирают статистику.
- **Недавняя память** (`_recent_stories`, `_recent_titles`) хранится в
  `/app/state/recent.json` в named volume `sec-bot-state` и переживает рестарт;
  TTL — 24/48 ч, просроченное чистится при загрузке.
- **KEV ↔ RSS**: если новость покрывает CVE KEV-записи, KEV-строка
  подавляется — новость остаётся.

---

## Что делает

1. Собирает до 20 записей с каждой из 6 RSS-лент за последние 24 часа —
   глубина сбора больше глубины доставки.
2. Пропускает то, что уже отправлял — дубли не попадают в канал.
3. Отправляет до 20 самых свежих статей за цикл в DeepSeek **пачками по 10**.
   Один вызов на пачку возвращает JSON: критичность, перевод заголовка,
   «Суть», «Детали», `kind` (тип материала), `seen_index` (номер `[R…]`
   ранее отправленной новости) и `duplicate_of` — номер более ранней новости,
   если перед ним то же событие другими словами:

   ```json
   {"items": [{"i": 0, "criticality": 5, "kind": "news", "seen_index": null, "title_ru": "…", "summary_ru": "…", "details_ru": "…", "duplicate_of": null}]}
   ```

   Битый JSON не роняет цикл: срабатывает фолбэк на поштучный разбор.
   Ошибка API (кроме 401) поштучный фолбэк не запускает — пачка сразу
   уходит в дайджест без разбора. Длинные summary обрезаются до 1500
   символов; при обрыве ответа по `max_tokens` пишется `[llm] ответ обрезан`.

4. Классифицирует результат: **5 → 🔴 алерты**, **4 → 🟡 контекст** (с `⚠️`),
   остальное и неанализированное — тоже в контекст.
5. Публикует тремя потоками: `🆕 CISA KEV` (отдельно), `🔴 Алерты`
   (пачками по 5) и `🟡 Контекст` (строками). Оригинальный заголовок
   остаётся для поиска, перевод идёт следом через `·`
   (`Original · Перевод`). Каждое сообщение режется по границам
   новостей до 4000 символов — ничего не выбрасывается.
6. Забирает CISA KEV — новые записи за последние 7 дней с NVD-ссылками —
   и переводит их отдельным запросом (при сбое остаются оригиналы).
7. Спит 6 часов и повторяет; после неуспешного цикла пауза растёт от 30 минут
   до 6 часов. Любой сбой сети, API или одного источника
   логируется, но не останавливает бота.

---

## Архитектура

```
        RSS-ленты (6 шт.)                  CISA KEV (JSON)
              │                                  │
              │ requests.get                     │ requests.get
              │ + браузерные заголовки           │ + браузерные заголовки
              │ + retry на 403/429/5xx           │ timeout 15 с
              ▼                                  ▼
     feedparser.parse()                 сортировка по dateAdded,
              │ до 20 записей/лента      окно 7 дней, NVD-ссылки
              │ за последние 24 ч                │
              └──────────────┬───────────────────┘
                             ▼
             дедупликация по seen_urls.json (ключ = ссылка)
                             ▼
          DeepSeek: до 20 самых свежих, батчи по 10 (KEV — отдельным запросом)
                             │  JSON: criticality, kind, title_ru, summary_ru,
                             │        details_ru, duplicate_of, overlap, seen_index
                             ▼
     классификация: 5 → 🔴, 4 → 🟡⚠️, 1–3 → 🟡, без анализа → 🟡·
                             ▼
   group_blocks(): разбивка по границам новостей, ≤ 4000 UTF-16 на сообщение
                             ▼
    🆕 KEV  →  🔴 Алерты (пачки по 5)  →  🟡 Контекст (строками)
                             ▼
    Telegram Bot API  sendMessage (HTML, без превью ссылок)
```

| Этап | Модуль | Что происходит |
|---|---|---|
| Загрузка RSS | `requests` + `get_with_retry()` | GET с таймаутом 20 с и повтором при 403/429/5xx |
| Разбор RSS | `feedparser` | до `FETCH_DEPTH` (20) записей за `FETCH_WINDOW_HOURS` (24 ч) |
| CISA KEV | `requests` → JSON | сортировка по `dateAdded`, окно 7 дней, NVD-ссылки |
| Перевод KEV | `openai` → DeepSeek | отдельный батч JSON; при ошибке — оригиналы |
| Дедупликация | `seen_urls.json` + `state/recent.json` | отправленное, недавние заголовки/истории и дубли внутри цикла |
| Анализ | `openai` SDK → DeepSeek | до `ANALYZE_PER_CYCLE` (20) самых свежих; батчи по 10 в JSON-режиме, поштучный фолбэк при битом ответе |
| Локализация | `extract_title_ru()` | `TITLE_RU` вырезается из разбора; fallback — оригинал |
| Классификация | `extract_criticality()` | 5 → 🔴, 4 → 🟡⚠️, 1–3 и без анализа → 🟡 |
| Разбивка | `group_blocks()` | по границам новостей, ≤ `DIGEST_SPLIT_LIMIT` (4000) UTF-16 |
| Доставка | `requests` → Telegram API | KEV → алерты → контекст; `seen_urls` батчем после успеха |

---

## Структура проекта

```
sec-bot/
├── app.py              # вся логика: RSS + KEV → LLM → Telegram
├── requirements.in     # прямые зависимости
├── requirements.txt    # lock-файл с хешами (pip-compile)
├── requirements-dev.txt # ruff, mypy, types-requests, pip-audit
├── Dockerfile          # python:3.11-slim + digest, запуск от непривилегированного bot
├── docker-compose.yml  # сервис sec-bot, restart: unless-stopped
├── seen_urls.json      # история отправленного (bind-mount с хоста)
├── .env                # секреты, в git не попадает
└── README.md
```

`state/recent.json` — не файл репозитория: он живёт в named volume
`sec-bot-state` и монтируется в `/app/state`. Владелец тома наследуется из
образа (`10001:10001`), ручной `chown` не нужен. `seen_urls.json` остаётся
как был, его история не мигрируется.

---

## Быстрый старт

```bash
git clone <repo-url> sec-bot && cd sec-bot

cp .env.example .env      # и впишите свои ключи
$EDITOR .env
chmod 600 .env

docker compose up -d --build
docker compose logs -f --tail=50
```

Остановить / перезапустить:

```bash
docker compose down                 # остановить
docker compose up -d --build        # пересобрать после правок кода
docker compose up -d --force-recreate   # применить новый .env
docker compose restart              # просто новый проход, без пересборки
```

> `docker compose restart` не перечитывает `.env` и не подхватывает изменения
> в коде — для этого нужен `up -d --build` / `--force-recreate`.

> Том `sec-bot-state` переживает `up --build` и обычный `down`.
> `docker compose down -v` удаляет его — recent-память сбросится, но
> `seen_urls.json` останется; после этого возможны повторы.

---

## Переменные окружения

Все секреты передаются через `.env` (см. `env_file` в `docker-compose.yml`).
Без них контейнер не стартует.

| Переменная | Обязательна | Назначение |
|---|---|---|
| `DEEPSEEK_API_KEY` | да | ключ DeepSeek, `https://api.deepseek.com` |
| `TELEGRAM_TOKEN` | да | токен бота от `@BotFather` |
| `TELEGRAM_CHAT_ID` | да | ID чата/канала, куда писать (число, у каналов с `-100…`) |
| `TELEGRAM_ADMIN_CHAT_ID` | нет | куда слать служебные уведомления о сбоях; по умолчанию тот же чат |

Пример `.env`:

```dotenv
DEEPSEEK_API_KEY=sk-...
TELEGRAM_TOKEN=123456789:AA...
TELEGRAM_CHAT_ID=-1001234567890
```

Узнать свой `chat_id` без сторонних ботов — напрямую у Telegram API.
Сначала напишите боту любое сообщение (например, `/start`), затем выполните:

```bash
read -rsp "Токен бота: " TOKEN; echo
curl -s "https://api.telegram.org/bot${TOKEN}/getUpdates"; echo
unset TOKEN
```

В ответе найдите `"chat": {"id": …}` — это и есть `TELEGRAM_CHAT_ID`.

Почему так безопасно: токен вводится скрыто (`-s`), не попадает в историю команд
и никуда не отправляется, кроме самого Telegram API; после запроса переменная
сразу удаляется (`unset TOKEN`). Сторонние сервисы не участвуют.

---

## Источники

### RSS-ленты

| Источник | URL | Комментарий |
|---|---|---|
| SecurityWeek | `https://www.securityweek.com/feed/` | индустрия, инциденты |
| The Hacker News | `https://thehackernews.com/feeds/posts/default` | оперативные новости |
| Krebs on Security | `https://krebsonsecurity.com/feed/` | расследования |
| BleepingComputer | `https://www.bleepingcomputer.com/feed/` | уязвимости, малварь |
| Zero Day Initiative | `https://www.zerodayinitiative.com/rss/published/` | 0-day advisory |
| Dark Reading | `https://www.darkreading.com/rss.xml` | аналитика и новости |

CISA (`/cybersecurity-advisories/all.xml`) убрана: их CDN (Akamai) отдаёт
`403` Python-клиенту — блокировка по TLS-отпечатку/IP, заголовками не лечится.
Если нужен именно CISA — добавить `curl_cffi` с `impersonate="chrome"`.

### CISA KEV (JSON, не RSS)

Отдельный поток:
`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`.
Это каталог подтверждённых эксплуатаций, а не лента новостей, поэтому логика
другая:

- забираем записи за последние `KEV_WINDOW_DAYS` (7) дней, а не всю базу
  (в ней ~1766 записей);
- сортируем по `dateAdded` (свежие первыми), а не полагаемся на порядок массива;
- ключ статьи — NVD-ссылка `https://nvd.nist.gov/vuln/detail/CVE-…`;
- поля: `title = "CISA KEV: {vulnerabilityName} ({cveID})"`,
  `summary = "{shortDescription} Required action: {requiredAction}"`,
  `published` — `dateAdded` в ISO 8601, `is_kev = True`.

KEV-записи уходят в Telegram отдельным сообщением «🆕 CISA KEV» и
переводятся отдельным запросом; если CVE KEV-записи уже освещён новостью,
строка KEV подавляется. Именно этот поток вытащил Brotli2Shell
(CVE-2026-111497, `dateAdded 2026-10-27`), который RSS-ленты к тому моменту
уже вытеснили.

---

## Заметки: защита от дублей

История отправленного лежит в `seen_urls.json` — плоский JSON-массив ссылок:

```json
[
  "https://www.bleepingcomputer.com/news/security/...",
  "https://thehackernews.com/2026/10/..."
]
```

Как это работает:

- **Ключ дедупликации** — `link` новости; если ссылки нет, используется
  `title:<заголовок>`, чтобы записи без `link` не схлопывались в один пустой ключ.
- **KEV-статьи** используют NVD-ссылку (`https://nvd.nist.gov/vuln/detail/CVE-…`)
  как ключ — она уникальна и стабильна. После успешной отправки KEV-сообщения
  ссылки попадают в `seen_urls.json` наравне с RSS; если отправка не удалась,
  запись будет получена снова в следующем цикле.
- **Проверка** стоит до обращения к LLM: дубль не тратит токены и время.
- **Запись** — батчем, после успешной отправки конкретного сообщения: в историю
  попадают только ссылки из него. Если сообщение упало, его новости остаются
  «невиденными» и уйдут в следующем цикле. Лучше повторить, чем потерять.
- **Сохранение после каждого сообщения**, а не в конце цикла — при падении
  процесса уже доставленное не потеряется.
- **Обрезка истории**: при сохранении остаются последние `MAX_SEEN_URLS`
  (5000) записей в порядке добавления — файл не растёт бесконечно.
  При ~40 новых в сутки это ~4 месяца; если старая новость всплывёт позже,
  она уйдёт повторно.
- **Атомарная запись**: временный файл + `os.replace()`. В Docker
  `seen_urls.json` — bind-mount, а `rename()` поверх точки монтирования ядро
  запрещает (`EBUSY`), поэтому при такой ошибке код откатывается на прямую
  перезапись файла.
- **Битый файл**: непарсящийся JSON или не-список откладывается в
  `seen_urls.json.corrupt`, работа продолжается с пустой историей.
  Не-строки в массиве отбрасываются (`skipped N invalid entries`),
  корректные записи сохраняются.
- **Недавняя память**: `_recent_titles` и `_recent_stories` хранятся в
  `/app/state/recent.json` (named volume `sec-bot-state`). Формат: `version`,
  `titles` (`ts`, `title`, `cves`, `key`), `stories` (`ts`, `title`, `cves`);
  `words` и `advisory` вычисляются при загрузке, поэтому изменения
  `_story_words` действуют и на старые записи. Перед сохранением и загрузкой
  применяются TTL (24/48 ч), запись идёт после каждого успешного сообщения в
  порядке send → seen → remember → state. Нет файла — пустая память; битый
  переименовывается в `.bad`; ошибка записи — только warning; в `DRY_RUN`
  state не пишется. SQLite не используется — P1-1 закрыт через JSON.
- **Дубли-истории** (одна новость на разных сайтах) фильтруются до анализа:
  совпадение CVE или почти идентичный заголовок (`STORY_SIMILARITY`).
  Из группы остаётся самая информативная новость (больше CVE, длиннее
  summary). В `[cycle]` это `story_dupes`/`story_max`, в логе —
  `[dedup] story: A ≈ B` и «почти совпадения» `[dedup] near miss (0.62)`.
  Заголовки не сравниваются, если у пары разные CVE или заголовок шаблонный
  advisory (ZDI) — иначе разные уязвимости склеивались бы.
- **KEV ↔ RSS**: если новость покрывает CVE KEV-записи (в заголовке,
  summary, ссылке или разборе LLM), KEV-строка не отправляется; новость
  остаётся, ссылка KEV помечается в `seen_urls`. В `[cycle]` это
  `kev_covered`, в логе — `[dedup] KEV covered by news: CVE-…`.
- **LLM-группировка**: батч-анализ видит пачку заголовков целиком и помечает
  дубли через `duplicate_of`, а степень совпадения — через `overlap`:
  `full` (то же событие в том же объёме) или `partial` (пересечение: раундап
  или другая грань события). В `[cycle]` это `full_dupes`/`partial_dupes`,
  в логе — `[dedup] LLM full: #2 ≈ #1`. Полные дубли не отправляются,
  частичные остаются.
- **Межцикловые повторы**: в промпт передаются до 60 заголовков за последние
  24 часа с номерами `[R0]`, `[R1]`…; если новость повторяет одну из них,
  модель возвращает её номер в `seen_index`. В `[cycle]` это `cross_dupes`,
  в логе — `[dedup] LLM cross full: … ≈ …`. Полные межцикловые дубли не
  отправляются, частичные остаются.
- **Подтверждение LLM-дублей**: предложение модели удалить полный дубль
  (`overlap=full` внутри пачки или cross) принимается только против
  выбранной записи `seen_index` и только при детерминированном подтверждении.
  Если CVE пересекаются — да; если CVE-конфликт — нет. Для шаблонных
  ZDI-заголовков без общего CVE подтверждение запрещено. Иначе берутся
  отличительные слова заголовков (`_story_words` минус `GENERIC_TITLE_WORDS`
  и числа; слова нормализуются NFKD с удалением диакритики; вендоры, продукты
  и платформы в общий список не входят): нужно ≥2 общих отличительных слова
  или ≥1 при Jaccard заголовков ≥ `LLM_CONFIRM_SIMILARITY` (0.25).
  Неверный `seen_index` или неподтверждённая пара оставляют новость; в логе —
  `[dedup] LLM unconfirmed (0.27): A ≈ B | shared=слово,…`, в `[cycle]` —
  счётчик `llm_unconfirmed`.
- **Cross-подтверждение**: подтверждение идёт только против записи, на которую
  указал `seen_index` в том же снимке, что ушёл в промпт; перебора других
  записей нет. Cross partial логируется по той же выбранной записи.
- **CVE-дубли**: CVE берём из заголовка, summary, ссылки и разбора LLM.
  Если все CVE новости уже встречались в отправленном за окно контекста —
  новость пропускается без обращения к модели; раундап с хотя бы одним новым
  CVE остаётся. Внутри цикла новости с одинаковым набором CVE схлопываются
  в одну. В `[cycle]` это `cve_skipped`.
- **Фильтр не-новостей**: `kind` — `news`, `opinion`, `interview`, `sponsored`,
  `recap` или `webinar`; неизвестное/пустое значение считается `news`,
  `sponsored` включает истории успеха клиентов вендора. При `FILTER_NON_NEWS=1`
  не-новости с `criticality` 1–2 и без CVE не отправляются и помечаются в seen;
  в логе — `[filter] non-news (kind): title`, в `[cycle]` — общий счётчик
  `non_news`. Guard: материал не удаляется при `criticality >= 3`, неизвестной
  критичности или CVE — тогда `[filter] non-news (kind) kept by guard: title`
  и отдельный `non_news_guarded` (сколько не-новостей из общего числа оставлено
  guard). При `FILTER_NON_NEWS=0` (log-only) всё доставляется, но классификация
  логируется и считается. KEV и overflow (без анализа) фильтр не затрагивает.
- **ZDI-группировка**: если одного продукта набралось `ZDI_GROUP_MIN`
  advisories, дайджест схлопывает их в один блок — «ZDI: Meta FAIRChem —
  9 advisories» со ссылками на все записи.

Полезные команды:

```bash
cat seen_urls.json                              # что уже отправлено
echo '[]' > seen_urls.json                      # сбросить историю
docker compose exec sec-bot cat /app/state/recent.json  # recent-память
docker compose restart                          # и отправить всё заново
```

---

## Заметки: обработка ошибок

Четыре уровня изоляции — сбой одного шага не валит остальные:

1. **Одна лента** — `requests.RequestException` → `[WARN] Источник заблокирован
   или недоступен: <url>` и переход к следующей ленте.
2. **Одна статья** — ошибка LLM логируется, остальные статьи обрабатываются.
3. **Одно сообщение** — ошибка отправки логируется, остальные пачки уходят;
   ссылки из упавшего сообщения не попадают в `seen_urls`.
4. **Весь цикл** — `log.exception(...)`, затем сон и новая попытка через 6 часов
   (после неуспешного цикла — от 30 минут с удвоением до 6 часов).

Ретраи (`get_with_retry`):

| Параметр | Значение |
|---|---|
| Повторяемые статусы | `403`, `429`, любые `5xx` |
| Всего попыток | 2 (первая + одна повторная) |
| Пауза между попытками | 2 секунды |
| `404` и прочие `4xx` | не ретраятся — сразу предупреждение |

Что ещё предусмотрено:

- HTTP-таймаут 20 с на каждый запрос — бот не зависает на «мёртвой» ленте.
- Разбивка сообщений по границам новостей до 4000 UTF-16 code units —
  ни одно сообщение не превышает лимит Telegram (4096).
- Экранирование HTML в заголовке, ссылке и ответе LLM — иначе `<`, `>`, `&`
  из RSS ломают разметку и Telegram отвечает `400`.
- Проверка обязательных переменных окружения на старте: понятная ошибка вместо
  падения в середине цикла.
- **CISA KEV**: 403/таймаут/битый JSON → `[WARN] CISA KEV fetch failed` и пустой
  список; остальной цикл продолжается. У KEV отдельный таймаут 15 с.
- **Перевод KEV**: ошибка/таймаут/битый JSON → `[WARN] KEV translation failed`,
  KEV-сообщение уходит с оригинальными названиями; цикл не прерывается.
- **Accounting** в конце цикла: `[cycle] collected=… analyzed=… alerts=… digest=…`
  и предупреждение `[WARN] accounting mismatch`, если что-то не сошлось.
- Логгеры `httpx`/`httpx2` приглушены до `WARNING`, чтобы не сыпать строкой
  `HTTP Request: POST ...` на каждый вызов.

---

## Настройки

Все константы — в начале `app.py`:

| Константа | Значение | Смысл |
|---|---|---|
| `RSS_FEEDS` | 6 лент | источники |
| `FETCH_DEPTH` | `20` | максимум записей с ленты за цикл |
| `FETCH_WINDOW_HOURS` | `24` | окно свежести для RSS |
| `ANALYZE_PER_CYCLE` | `20` | сколько статей за цикл уходит в LLM |
| `ANALYSIS_BATCH_SIZE` | `10` | сколько новостей в одном вызове LLM |
| `ANALYSIS_BATCH_TIMEOUT` | `120` | таймаут батч-запроса, сек |
| `ALERTS_PER_MESSAGE` | `5` | алертов в одном сообщении (или лимит 4000) |
| `P1_MAX_MESSAGES` | `5` | максимум сообщений с алертами; излишек → дайджест |
| `DIGEST_SPLIT_LIMIT` | `4000` | символов на сообщение (UTF-16) |
| `MAX_MESSAGES_PER_CYCLE` | `12` | мягкий потолок сообщений (только лог) |
| `MESSAGE_PAUSE_SECONDS` | `1` | пауза между сообщениями |
| `MAX_SEEN_URLS` | `5000` | сколько последних ссылок хранить в истории |
| `CHECK_INTERVAL_SECONDS` | `6 * 60 * 60` | период опроса |
| `HTTP_TIMEOUT` | `20` | таймаут запроса, сек |
| `FETCH_ATTEMPTS` | `2` | попыток на ленту |
| `RETRY_DELAY_SECONDS` | `2` | пауза перед повтором, сек |
| `TELEGRAM_MAX_LENGTH` | `4096` | лимит длины сообщения |
| `KEV_TIMEOUT` | `15` | таймаут запроса к CISA KEV |
| `KEV_TRANSLATE_TIMEOUT` | `20` | таймаут запроса перевода KEV |
| `KEV_LIMIT` | `10` | сколько новых KEV-записей за прогон |
| `KEV_WINDOW_DAYS` | `7` | окно свежести KEV |
| `KEV_DESC_LIMIT` | `300` | обрезка описания KEV (по границе слова, с «…») |
| `STORY_TTL_SECONDS` | `48 * 60 * 60` | окно поиска дублей-историй |
| `STORY_SIMILARITY` | `0.85` | порог схожести заголовков (Jaccard) |
| `STORY_NEAR_MISS` | `0.4` | порог лога «почти совпадение» |
| `ZDI_GROUP_MIN` | `3` | сколько ZDI-адвизори одного продукта схлопывать в блок |
| `RECENT_TITLES_TTL` | `24 * 60 * 60` | окно контекста для межцикловых повторов |
| `RECENT_TITLES_LIMIT` | `60` | сколько заголовков передавать в промпт |
| `DRY_RUN` | `0` | `1` — собрать и залогировать, но не отправлять |
| `FILTER_NON_NEWS` | `0` | `1` — не отправлять не-новости (кроме guard); `0` — log-only |

---

## Пример лога

```
2026-11-04 13:35:12 [INFO] sec-bot: Старт. Лент: 6, сбор: до 20/лента за 24 ч, анализ: 20/цикл, в истории: 140, интервал: 6 ч, dry_run=False
2026-11-04 13:35:12 [INFO] sec-bot: Читаю ленту: https://www.securityweek.com/feed/
2026-11-04 13:35:12 [INFO] sec-bot: [RSS] https://www.securityweek.com/feed/: collected 9 of 10 in 24 h
2026-11-04 13:35:13 [INFO] sec-bot: [RSS] https://thehackernews.com/feeds/posts/default: collected 13 of 20 in 24 h
2026-11-04 13:35:21 [INFO] sec-bot: [cycle] collected=39 kev=0 rss_new=2 window_dropped=56 dup_seen=37 dup_cycle=0 analyzed=2 ru_missing=0 llm_unconfirmed=0 non_news=0 non_news_guarded=0 story_dupes=0 story_max=0.00 kev_covered=0 cve_skipped=0 full_dupes=0 partial_dupes=0 cross_dupes=0 alerts=0 digest=2 messages=1 delivered=2 seen=142 dry_run=False
2026-11-04 13:35:21 [INFO] sec-bot: Сплю 6 ч до следующей проверки
```

---

## Локальный запуск (без Docker)

```bash
python -m venv .venv && source .venv/bin/activate
pip install --require-hashes -r requirements.txt

set -a; . ./.env; set +a      # экспортировать переменные из .env
python app.py
```

`app.py` читает секреты только из окружения — сам `.env` он не парсит.

---

## Разработка

```bash
pip install --require-hashes -r requirements.txt
pip install -r requirements-dev.txt

ruff check .                      # линтер
mypy app.py                       # проверка типов
python -m unittest discover -s tests -v
pip-audit -r requirements.txt     # CVE в зависимостях
```

То же самое прогоняется в CI (GitHub Actions) на каждый push и PR и раз в
неделю по расписанию; в CI также собирается Docker-образ и проверяются
`import app`, UID 10001 и read-only `/app/app.py`:
[`.github/workflows/ci.yml`](.github/workflows/ci.yml). Конфиги — в
[`pyproject.toml`](pyproject.toml). Тестов — 218 (5 из них — `expectedFailure`,
документирующие известную дыру «вендор + продукт»).

### Обновление зависимостей

`requirements.txt` генерируется из `requirements.in` под Python 3.11 и
редактировать его вручную нельзя. Прямые версии меняются в `requirements.in`,
затем lock пересобирается:

```bash
pip install -r requirements-dev.txt
python -m pip install pip-tools

pip-compile --generate-hashes --output-file requirements.txt requirements.in
pip install --require-hashes -r requirements.txt
pip-audit -r requirements.txt
```

Dependabot обновляет pip/docker/actions раз в месяц (cooldown 7 дней);
для Docker-образа Python major/minor обновления игнорируются, чтобы остаться
на 3.11. Python 3.13 — отдельная задача в бэклоге, без срока.

---

## Проверка без отправки (DRY_RUN)

```bash
DRY_RUN=1 docker compose up -d --force-recreate
docker compose logs -f --tail=50
```

Бот соберёт, проанализирует и разложит новости по сообщениям, но **не отправит**
их, **не изменит** `seen_urls.json` и не запишет recent-память. Вместо
отправки в лог пишется
`[DRY_RUN] сообщение (N новостей): …` — можно посмотреть формат, объём и
разбивку до боевого запуска:

```bash
docker compose up -d --force-recreate   # вернуть обычный режим
```

---

## Фильтр не-новостей (FILTER_NON_NEWS)

Фильтр откалиброван на 75 живых заголовках. По умолчанию `FILTER_NON_NEWS=0` —
**log-only**: не-новости доставляются как обычно, но в логе видны
`[filter] non-news (kind): title` и счётчики `non_news`/`non_news_guarded`
в `[cycle]`. Включает владелец.

Для включения добавьте в `.env`:

```dotenv
FILTER_NON_NEWS=1
```

и перезапустите сервис:

```bash
docker compose up -d
```

При включённом фильтре не-новости с `criticality` 1–2 и без CVE не
отправляются и помечаются в seen; guard оставляет материалы с
`criticality >= 3`, неизвестной критичностью или CVE.

---

## Healthcheck

Бот пишет `/tmp/heartbeat` после **успешного** цикла, а `HEALTHCHECK` в
Dockerfile считает контейнер `healthy`, если метка обновлялась менее 8 часов
назад (6 ч сна плюс запас на длинный цикл). Если цикл упал, метка не
обновляется, а повтор идёт через 30 минут, затем 60, 120… до 6 часов;
после двух падений подряд бот отправляет служебное уведомление в чат
(или в `TELEGRAM_ADMIN_CHAT_ID`).

```bash
docker compose ps       # STATUS: Up 5 minutes (healthy)
```

Важно: `restart: unless-stopped` **не** перезапускает контейнер по `unhealthy` —
healthcheck только показывает состояние. Для авторестарта нужен внешний
watchdog (например, `willfarrell/autoheal`).

---

## Если что-то не так

| Симптом | Причина | Решение |
|---|---|---|
| `401 ... api key is invalid` | ключ отозван/неверный | перевыпустить в кабинете DeepSeek, обновить `.env`, `up -d --force-recreate` |
| `402 Insufficient Balance` | нулевой баланс | пополнить счёт DeepSeek |
| `400 ... chat not found` | неверный `TELEGRAM_CHAT_ID` | получить настоящий ID через `getUpdates` |
| `403` на конкретной ленте | блокировка CDN/бот-защита | заменить источник или подключить `curl_cffi` |
| `[WARN] CISA KEV fetch failed` | CISA отдаёт 403 / таймаут / битый JSON | проверить доступность URL из контейнера; бот продолжит без KEV |
| `[WARN] KEV translation failed` | LLM вернул битый JSON / таймаут | KEV уйдут с оригинальными названиями; проверить ключ и баланс |
| `[RSS] … collected 0 of 20 in 24 h` | в ленте нет записей за сутки | это норма: лента жива, просто новости старше окна `FETCH_WINDOW_HOURS` |
| `Не удалось сохранить seen_urls.json` | нет прав на файл | `sudo chown 10001:10001 seen_urls.json` |
| `Не удалось сохранить recent-память` | нет прав на `/app/state`/том | проверить том; бот продолжит, но после рестарта будут повторы |
| `[WARN] accounting mismatch` | сбой в отборе/доставке | посмотреть `[cycle]`-строку цикла; сообщить разработчику |
| `unhealthy` в `docker compose ps` | цикл не завершался > 8 ч | проверить логи: завис LLM или Telegram |
| `seen_urls: skipped N invalid entries` | в истории были не-строки | ничего: мусор отброшен, валидные записи сохранены |
| `[budget] N messages > 12` | новостей больше, чем обычно | мягкий лимит: всё отправлено, просто больше сообщений |
| Контейнер сразу падает | не заданы переменные | проверить `.env`, затем `docker compose config` |

---

## Безопасность

- `.env` не коммитится; в Docker он передаётся через `env_file`, а не в образ.
- Контейнер работает не от root (`USER bot`, uid 10001).
- Токены, попавшие в переписку/логи, стоит перевыпустить: DeepSeek — в кабинете,
  Telegram — через `@BotFather` → `/revoke`.
- Если правите файлы на хосте под другим пользователем — держите общий доступ
  через группу, а не `chmod 777`.

---

## Участие

Issues и PR приветствуются, но у проекта нет roadmap и гарантий поддержки —
это личный инструмент, который развивается по мере необходимости.

---

## Идеи для развития

- Включить реальный пропуск дублей (story/KEV) после калибровки порогов.
- Вынести конфиг (ленты, пороги, промпты) из констант в файл.
- Разбить `app.py` на модули (`sources`, `state`, `delivery`) — при добавлении NVD.
- Добавить второй канал (например, для «только критичного»).

---

## Лицензия

MIT — см. [LICENSE](LICENSE). Автор: Sergey Kravchenko.
