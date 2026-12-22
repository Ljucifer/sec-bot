# Бэклог

## Ждёт данных

- **P1-2 — частотный порог N для подтверждения LLM-дублей.** Нужен, чтобы отсекать пары «вендор + продукт» без общего CVE; корпус готов, нужны 1–2 недели логов обычного потока. Место: `app.py` (`_confirm_llm_duplicate`, `_confirm_cross_duplicate`, `_shared_word_frequencies`), `tests/test_slice4.py` (`LlmConfirmationTests`, 5 синтетических пар под expectedFailure). Статус: ждёт 1–2 недели логов.
- **max_tokens батча.** Поднимать `ANALYSIS_BATCH_MAX_TOKENS`, только если в логах появится `[llm] ответ обрезан max_tokens`; иначе это лишние токены. Место: `app.py` (`analyze_batch`). Статус: ждёт логов.

## Ждёт решения владельца

- **Фильтр не-новостей — откалиброван, ждёт включения.** Отсев только при `criticality` 1–2 без CVE; 3+, неизвестная критичность и CVE остаются; `sponsored` включает истории успеха клиентов вендора. По умолчанию `FILTER_NON_NEWS=0`, включает владелец. Место: `app.py` (`_filter_non_news`, `analyze_cycle`), `docker-compose.yml` (`FILTER_NON_NEWS`). Статус: ждёт решения владельца.
- **P1-7 — опрос чаще 6 ч для алертов.** Продуктовый выбор: быстрее алерты, но дороже и шумнее; менять интервал без решения нельзя. Место: `app.py` (`CHECK_INTERVAL_SECONDS`, `run_cycles`). Статус: ждёт решения владельца.

## Можно делать

- **Оценка критичности нестабильна.** W3C: 5 в одном прогоне, меньше 5 в другом, а от неё зависят алерты; нужны чёткие критерии для каждого балла 1–5 в промпте. Место: `app.py` (`ANALYSIS_PROMPT`, `BATCH_ANALYSIS_PROMPT`, `extract_criticality`, `build_messages`). Статус: можно делать.
- **P2 — Docker и CI.** Нужны `3.13-slim` + digest, `--require-hashes`, код root-owned; в CI — pip-audit, hadolint, docker build, trivy, dependabot, actions по SHA; детали — раздел P2 в `sec-bot-review.md`. Место: `Dockerfile`, `.github/workflows/ci.yml`, `docker-compose.yml`. Статус: можно делать, но не начинать до разбора суток log-only; ждём `sec-bot-review.md`.
- **P1-3 — убрать круговой путь анализа через строку.** Сейчас `_compose_analysis` собирает строку, которую снова разбирают регулярки; нужен нормальный объект. Место: `app.py` (`_compose_analysis`, `extract_title_ru`, `extract_criticality`, `split_analysis`). Статус: можно делать.
- **P1-1 — SQLite вместо `seen_urls.json` и глобальных списков.** Переживает рестарт и убирает глобальные `_recent_titles` / `_recent_stories`; сейчас контекст теряется при перезапуске. Место: `app.py` (`SeenStore`, `load_seen_urls`, `save_seen_urls`, `_recent_titles`, `_recent_stories`, `dedupe_cycle`), `tests`. Статус: можно делать.
- **P1-4 — dataclass вместо dict/кортежей, разбиение app.py на модули и mypy --strict.** Снижает риск ошибок при ключах и распаковке, делает код проверяемым. Место: `app.py`, `tests`, `pyproject.toml`. Статус: можно делать.
- **P1-6 — RSS_FEEDS и константы в config.yaml.** Конфигурация без правки кода; сейчас константы зашиты в `app.py`. Место: `app.py` (константы), новый `config.yaml`. Статус: можно делать.
- **DRY_RUN и `seen_urls`.** Намеренные пропуски (CVE/story-дубли, а при `FILTER_NON_NEWS=1` — не-новости) всё равно пишутся в seen; нужен guard в одном месте/save_seen_urls для чистого сухого прогона. Место: `app.py` (`dedupe_cycle`, `drop_cve_duplicates`, `drop_full_duplicates`, `_filter_non_news`, `save_seen_urls`). Статус: можно делать.
- **except APIError в батче.** Сейчас он отправляет в unanalyzed и 400/`APIResponseValidationError`, где поштучный фолбэк мог бы помочь; нужен более узкий отбор ошибок. Место: `app.py` (`analyze_candidates`, `_analyze_single`). Статус: можно делать.
- **Поштучный фолбэк не прерывается при падении API.** При недоступном API он продолжает перебирать новости (до 60 с × 3 на новость); нужен ранний выход или общий бюджет. Место: `app.py` (`_analyze_single`, цикл фолбэка в `analyze_candidates`). Статус: можно делать.
- **Plain-text фолбэк на 400 теряет ссылки.** При ошибке разбора HTML текст отправляется без ссылок, а после снятия разметки может снова превысить лимит; нужна повторная разбивка по длине. Место: `app.py` (`send_telegram_message`, 400-фолбэк). Статус: можно делать.
- **Падение всех RSS-лент не считается неуспешным циклом.** `collect_sources` глотает ошибки лент, поэтому `CycleResult` не видит полного отказа; нужен `feeds_failed`. Место: `app.py` (`collect_sources`, `process_all_feeds`, `CycleResult`). Статус: можно делать.
- **Временные снимки recent/batch/overflow/freq corpus.** Нужны для калибровки N; после неё убрать, чтобы не раздувать лог. Место: `app.py` (`_log_freq_corpus`, `analyze_candidates`, `_log_title`). Статус: можно делать после калибровки N.
