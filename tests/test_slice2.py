"""Тесты Среза 2: дедупликация, анализ, доставка и пайплайн.

Запуск: python -m unittest discover -s tests -v
"""

import json
import logging
import time
import unittest
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import app


def make_item(index: int, published: str | None = None) -> dict:
    return {
        "title": f"News #{index}",
        "link": f"https://example.com/news/{index}",
        "summary": f"summary {index}",
        "published": published or f"2026-11-02T{index % 24:02d}:00:00+00:00",
        "is_kev": False,
    }


def make_kev(index: int = 0) -> dict:
    link = f"https://nvd.nist.gov/vuln/detail/CVE-2026-{index}"
    return {
        "title": f"CISA KEV: Flaw {index} (CVE-2026-{index})",
        "name": f"Flaw {index}",
        "cve_id": f"CVE-2026-{index}",
        "link": link,
        "key": link,
        "summary": "description",
        "published": "2026-11-01T00:00:00+00:00",
        "is_kev": True,
    }


class _FakeCompletions:
    def __init__(self, content=None, error=None):
        self.content = content
        self.error = error
        self.calls = 0

    def create(self, **kwargs):
        self.calls += 1
        if self.error:
            raise self.error
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=self.content))]
        )


class _FakeClient:
    def __init__(self, content=None, error=None):
        self.completions = _FakeCompletions(content, error)
        self.chat = SimpleNamespace(completions=self.completions)


class KevTranslationTests(unittest.TestCase):
    def test_empty_list_makes_no_request(self):
        client = _FakeClient(content="[]")
        self.assertEqual(app.translate_kev_articles([], client), {})
        self.assertEqual(client.completions.calls, 0)

    def test_valid_json(self):
        raw = json.dumps(
            [
                {
                    "cveID": "CVE-2026-1",
                    "title_ru": "Название",
                    "desc_ru": "Описание",
                }
            ],
            ensure_ascii=False,
        )
        result = app.translate_kev_articles([make_kev(1)], _FakeClient(content=raw))
        self.assertEqual(result["CVE-2026-1"]["title_ru"], "Название")
        self.assertEqual(result["CVE-2026-1"]["desc_ru"], "Описание")

    def test_fenced_json(self):
        raw = '```json\n[{"cveID": "CVE-2026-1", "title_ru": "Т", "desc_ru": "Д"}]\n```'
        result = app.translate_kev_articles([make_kev(1)], _FakeClient(content=raw))
        self.assertIn("CVE-2026-1", result)

    def test_partial_response(self):
        raw = '[{"cveID": "CVE-2026-1", "title_ru": "Т"}]'
        result = app.translate_kev_articles(
            [make_kev(1), make_kev(2)], _FakeClient(content=raw)
        )
        self.assertEqual(set(result), {"CVE-2026-1"})

    def test_broken_json(self):
        result = app.translate_kev_articles(
            [make_kev(1)], _FakeClient(content="not json")
        )
        self.assertEqual(result, {})

    def test_request_error(self):
        client = _FakeClient(error=RuntimeError("timeout"))
        self.assertEqual(app.translate_kev_articles([make_kev(1)], client), {})


class DedupeTests(unittest.TestCase):
    def test_filters_seen_and_cycle_duplicates(self):
        items = [make_item(1), make_item(2), make_item(1), make_item(3)]
        fresh, dup_seen, dup_cycle = app.dedupe_items(
            items, {"https://example.com/news/2"}
        )

        self.assertEqual([item["title"] for item in fresh], ["News #1", "News #3"])
        for item in fresh:
            self.assertIn("key", item)


class AnalyzeCandidatesTests(unittest.TestCase):
    def test_budget_and_order(self):
        items = [
            make_item(index, published=f"2026-11-01T{index:02d}:00:00+00:00")
            for index in range(30)
        ]
        calls: list[str] = []

        def fake_analyze(client, title, summary):
            calls.append(title)
            return "[Критичность: 3] Суть: тест."

        original = app.analyze_news
        original_batch = app.analyze_batch
        app.analyze_news = fake_analyze
        app.analyze_batch = lambda client, items, recent=None: None
        try:
            analyzed, rest, _, _ = app.analyze_candidates(items, object())
        finally:
            app.analyze_news = original
            app.analyze_batch = original_batch

        self.assertEqual(len(analyzed), app.ANALYZE_PER_CYCLE)
        self.assertEqual(len(rest), 30 - app.ANALYZE_PER_CYCLE)
        self.assertEqual(calls[0], "News #29")  # самые свежие первыми
        self.assertEqual(len(calls), app.ANALYZE_PER_CYCLE)


class MessageHeaderTests(unittest.TestCase):
    def test_headers_use_correct_plural_forms(self):
        self.assertEqual(app._digest_header(1), "🟡 <b>Контекст</b> — 1 новость")
        self.assertEqual(app._digest_header(5), "🟡 <b>Контекст</b> — 5 новостей")
        self.assertEqual(app._kev_header(1), "🆕 <b>CISA KEV</b> — 1 новая запись")
        self.assertEqual(app._alerts_header(2), "🔴 <b>Алерты</b> — 2 алерта")

    def test_split_messages_get_own_counts(self):
        items = [make_item(index) for index in range(6)]

        batches = app.build_batches(
            items,
            app.render_digest,
            app._digest_header,
            limit=80,
            separator="\n",
        )

        self.assertGreater(len(batches), 1)
        total = 0
        for text, group in batches:
            total += len(group)
            header = text.split("\n", 1)[0]
            self.assertIn(f"— {len(group)} ", header)
        self.assertEqual(total, 6)


class ZdiGroupTests(unittest.TestCase):
    @staticmethod
    def _zdi(index, product="Meta FAIRChem", suffix="utils"):
        link = f"https://www.zerodayinitiative.com/advisories/ZDI-26-{index}/"
        return {
            "title": (
                f"ZDI-26-{index}: (0Day) {product} {suffix} "
                "Deserialization of Untrusted Data Remote Code Execution Vulnerability"
            ),
            "link": link,
            "key": link,
            "summary": "",
            "published": f"2026-11-11T{index % 24:02d}:00:00+00:00",
            "criticality": 4,
            "analysis": "разбор",
            "title_ru": "перевод",
        }

    def test_product_key(self):
        self.assertEqual(
            app._zdi_product_key(
                "ZDI-26-945: (0Day) Meta FAIRChem utils load_model Vulnerability"
            ),
            "Meta FAIRChem",
        )
        self.assertIsNone(app._zdi_product_key("Google fixes Chrome zero-day"))

    def test_groups_only_when_threshold_reached(self):
        items = [
            self._zdi(945),
            self._zdi(946),
            self._zdi(947),
            self._zdi(950, "Meta fairseq", "dump"),
            self._zdi(951, "Meta fairseq", "load"),
        ]

        grouped = app.group_zdi_items(items)

        self.assertEqual(len(grouped), 3)
        self.assertTrue(grouped[0]["zdi_group"])
        self.assertEqual(len(grouped[0]["items"]), 3)
        self.assertFalse(grouped[1].get("zdi_group"))

    def test_group_block_keeps_all_links(self):
        items = [self._zdi(945), self._zdi(946), self._zdi(947)]
        block = app.group_zdi_items(items)[0]

        text = app.render_digest(block)

        for index in (945, 946, 947):
            self.assertIn(f"ZDI-26-{index}/", text)
        self.assertIn("3 advisories", text)

    def test_delivery_marks_all_children_as_seen(self):
        items = [self._zdi(945), self._zdi(946), self._zdi(947)]
        block = app.group_zdi_items(items)[0]

        original = {
            "send_telegram_message": app.send_telegram_message,
            "save_seen_urls": app.save_seen_urls,
            "MESSAGE_PAUSE_SECONDS": app.MESSAGE_PAUSE_SECONDS,
        }
        app.send_telegram_message = lambda *args: None
        app.save_seen_urls = lambda seen: None
        app.MESSAGE_PAUSE_SECONDS = 0
        try:
            seen = set()
            messages, delivered = app.deliver_batches(
                [("x", [block])], "t", "c", seen
            )
        finally:
            for name, value in original.items():
                setattr(app, name, value)

        self.assertEqual((messages, delivered), (1, 3))
        self.assertEqual(len(seen), 3)


class DeliverBatchesTests(unittest.TestCase):
    def setUp(self):
        self.original = {
            "send_telegram_message": app.send_telegram_message,
            "save_seen_urls": app.save_seen_urls,
            "DRY_RUN": app.DRY_RUN,
            "MESSAGE_PAUSE_SECONDS": app.MESSAGE_PAUSE_SECONDS,
            "_recent_titles": app._recent_titles,
            "_recent_stories": app._recent_stories,
        }
        app.save_seen_urls = lambda seen: None
        app.MESSAGE_PAUSE_SECONDS = 0
        app._recent_titles = []
        app._recent_stories = []

    def tearDown(self):
        for name, value in self.original.items():
            setattr(app, name, value)

    def test_seen_updated_only_after_success(self):
        app.send_telegram_message = lambda token, chat_id, text: None
        seen = set()

        messages, delivered = app.deliver_batches(
            [("ok", [{"key": "k1"}, {"key": "k2"}])], "t", "c", seen
        )

        self.assertEqual((messages, delivered), (1, 2))
        self.assertEqual(seen, {"k1", "k2"})

    def test_failed_message_not_recorded(self):
        def fake_send(token, chat_id, text):
            if text == "bad":
                raise RuntimeError("boom")

        app.send_telegram_message = fake_send
        seen = set()

        messages, delivered = app.deliver_batches(
            [("bad", [{"key": "k1"}]), ("good", [{"key": "k2"}])], "t", "c", seen
        )

        self.assertEqual((messages, delivered), (1, 1))
        self.assertEqual(seen, {"k2"})

    def test_dry_run_sends_nothing(self):
        app.DRY_RUN = True
        called = []
        app.send_telegram_message = lambda *args: called.append(args)
        seen = set()

        messages, delivered = app.deliver_batches(
            [("x", [{"key": "k1"}])], "t", "c", seen
        )

        self.assertEqual(called, [])
        self.assertEqual(seen, set())
        self.assertEqual((messages, delivered), (1, 0))

    def test_400_parse_fallback_still_marks_seen(self):
        original_post = app.requests.post
        calls: list[dict] = []

        def fake_post(url, **kwargs):
            calls.append(kwargs)
            if len(calls) == 1:
                return SimpleNamespace(
                    ok=False,
                    status_code=400,
                    text="Bad Request: can't parse entities",
                )
            return SimpleNamespace(ok=True, status_code=200, text="")

        app.requests.post = fake_post
        try:
            seen: set[str] = set()
            messages, delivered = app.deliver_batches(
                [("x", [{"key": "k1"}])], "t", "c", seen
            )
        finally:
            app.requests.post = original_post

        self.assertEqual((messages, delivered), (1, 1))
        self.assertEqual(seen, {"k1"})

    def test_sent_titles_remembered(self):
        app.send_telegram_message = lambda *args: None

        app.deliver_batches(
            [("ok", [{"key": "k1", "title": "Story one"}])], "t", "c", set()
        )

        self.assertEqual(app.recent_titles_snapshot(), ["Story one"])

    def test_successful_delivery_remembers_story(self):
        app.send_telegram_message = lambda *args: None

        app.deliver_batches(
            [
                (
                    "ok",
                    [{"key": "k1", "title": "Some long story about a breach"}],
                )
            ],
            "t",
            "c",
            set(),
        )

        self.assertEqual(len(app._recent_stories), 1)

    def test_failed_delivery_does_not_remember_story(self):
        def boom(*args):
            raise RuntimeError("down")

        app.send_telegram_message = boom

        app.deliver_batches(
            [
                (
                    "x",
                    [{"key": "k1", "title": "Some long story about a breach"}],
                )
            ],
            "t",
            "c",
            set(),
        )

        self.assertEqual(app._recent_stories, [])

    def test_sent_cves_remembered(self):
        app.send_telegram_message = lambda *args: None

        app.deliver_batches(
            [
                (
                    "ok",
                    [
                        {
                            "key": "k1",
                            "title": "VMware vCenter flaw CVE-2026-1111",
                            "summary": "",
                        }
                    ],
                )
            ],
            "t",
            "c",
            set(),
        )

        self.assertEqual(app.recent_cves_snapshot(), {"CVE-2026-1111"})

    def test_cves_from_analysis_remembered(self):
        app.send_telegram_message = lambda *args: None

        app.deliver_batches(
            [
                (
                    "ok",
                    [
                        {
                            "key": "k1",
                            "title": "Critical VMware vCenter flaw",
                            "summary": "",
                            "analysis": (
                                "[Критичность: 5] Суть: эксплуатируют "
                                "CVE-2026-2222. Детали: патч вышел."
                            ),
                        }
                    ],
                )
            ],
            "t",
            "c",
            set(),
        )

        self.assertEqual(app.recent_cves_snapshot(), {"CVE-2026-2222"})

    def test_kev_titles_not_remembered(self):
        app.send_telegram_message = lambda *args: None

        app.deliver_batches(
            [("ok", [{"key": "k1", "title": "CISA KEV: X", "is_kev": True}])],
            "t",
            "c",
            set(),
        )

        self.assertEqual(app.recent_titles_snapshot(), [])


class FetchKevTests(unittest.TestCase):
    def setUp(self):
        self._get = app.requests.get

        yesterday = datetime.now(UTC) - timedelta(days=1)
        payload = {
            "vulnerabilities": [
                {
                    "cveID": "CVE-2026-1111",
                    "vulnerabilityName": "Test vulnerability",
                    "shortDescription": "desc",
                    "requiredAction": "patch",
                    "dateAdded": yesterday.strftime("%Y-%m-%d"),
                }
            ]
        }

        class FakeResponse:
            def raise_for_status(self):
                pass

            def json(self):
                return payload

        app.requests.get = lambda *args, **kwargs: FakeResponse()

    def tearDown(self):
        app.requests.get = self._get

    def test_kev_returned_again_after_failed_delivery(self):
        seen = app.SeenStore()

        first = app.fetch_kev_articles(seen)
        self.assertEqual(len(first), 1)

        # Доставка не удалась: ссылка в seen_urls не попала.
        second = app.fetch_kev_articles(seen)
        self.assertEqual(len(second), 1)

        # После успешной доставки запись больше не возвращается.
        seen.add(first[0]["key"])
        self.assertEqual(app.fetch_kev_articles(seen), [])


class CollectSourcesTests(unittest.TestCase):
    def setUp(self):
        self.original = {
            "RSS_FEEDS": app.RSS_FEEDS,
            "fetch_feed_news": app.fetch_feed_news,
            "fetch_kev_articles": app.fetch_kev_articles,
        }

    def tearDown(self):
        for name, value in self.original.items():
            setattr(app, name, value)

    def test_collects_rss_and_kev_and_counts_dropped(self):
        app.RSS_FEEDS = ["https://a", "https://b"]

        def fake_fetch(url):
            if url == "https://b":
                raise app.requests.RequestException("blocked")
            return [make_item(1)], 10

        app.fetch_feed_news = fake_fetch
        app.fetch_kev_articles = lambda seen: [make_kev(1)]

        rss, kev, dropped = app.collect_sources(app.SeenStore())

        self.assertEqual([item["title"] for item in rss], ["News #1"])
        self.assertEqual(dropped, 9)
        self.assertEqual(len(kev), 1)

    def test_unexpected_error_skips_feed(self):
        app.RSS_FEEDS = ["https://a"]

        def fake_fetch(url):
            raise ValueError("boom")

        app.fetch_feed_news = fake_fetch
        app.fetch_kev_articles = lambda seen: []

        rss, kev, dropped = app.collect_sources(app.SeenStore())

        self.assertEqual(rss, [])
        self.assertEqual(kev, [])
        self.assertEqual(dropped, 0)


class FreqCorpusTests(unittest.TestCase):
    def setUp(self):
        self._corpus = app._freq_corpus
        app._freq_corpus = {}
        self._get = app.get_with_retry
        self._parse = app.feedparser.parse

    def tearDown(self):
        app._freq_corpus = self._corpus
        app.get_with_retry = self._get
        app.feedparser.parse = self._parse

    def test_fetch_feed_news_collects_before_window_filter(self):
        now = time.time()

        class FakeResponse:
            content = b""

            def raise_for_status(self):
                pass

        entries = [
            {
                "title": "Old Microsoft patch",
                "link": "https://example.com/a?utm_source=x",
                "published_parsed": time.gmtime(now - 3 * 86400),
            },
            {
                "title": "Old Microsoft patch duplicate",
                "link": "https://example.com/a?utm_source=y",
                "published_parsed": time.gmtime(now - 3 * 86400),
            },
            {
                "title": "Fresh Microsoft flaw",
                "link": "https://example.com/b",
                "published_parsed": time.gmtime(now),
            },
        ]
        app.get_with_retry = lambda url: FakeResponse()
        app.feedparser.parse = lambda content: SimpleNamespace(
            bozo=False, entries=entries
        )

        news, examined = app.fetch_feed_news(
            "https://feed.example", depth=10, window_hours=24
        )

        self.assertEqual((len(news), examined), (1, 3))
        self.assertEqual(len(app._freq_corpus), 2)
        self.assertIn("https://example.com/a", app._freq_corpus)
        self.assertIn("https://example.com/b", app._freq_corpus)
        self.assertEqual(
            app._shared_word_frequencies(
                {"microsoft"}, app._freq_corpus, set()
            ),
            {"microsoft": 2},
        )

    def test_freq_corpus_logged_in_parts_of_20(self):
        app._freq_corpus = {
            f"https://example.com/{index}": f"Title {index}"
            for index in range(45)
        }
        records: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        old_level = app.log.level
        app.log.setLevel(logging.INFO)
        app.log.addHandler(handler)
        try:
            app._log_freq_corpus()
        finally:
            app.log.removeHandler(handler)
            app.log.setLevel(old_level)

        lines = [record for record in records if "freq corpus" in record]
        self.assertEqual(len(lines), 3)
        self.assertIn("part 1/3", lines[0])
        self.assertIn("part 2/3", lines[1])
        self.assertIn("part 3/3", lines[2])
        self.assertEqual(lines[0].count("Title "), 20)
        self.assertEqual(lines[2].count("Title "), 5)

    def test_shared_frequencies_exclude_pair_by_key(self):
        # Записи корпуса — другие объекты, чем элементы пачки; исключаем
        # именно по key, иначе пара добавит +1 к каждому своему слову.
        corpus = {
            "https://example.com/1": "Microsoft Windows SMB Flaw Exploited",
            "https://example.com/2": "Microsoft Windows Kerberos Bug",
            "https://example.com/3": "Microsoft Security Update",
        }

        frequencies = app._shared_word_frequencies(
            {"microsoft", "windows"},
            corpus,
            {"https://example.com/1", "https://example.com/2"},
        )

        self.assertEqual(frequencies["microsoft"], 1)
        self.assertEqual(frequencies["windows"], 0)


class KevSuppressionTests(unittest.TestCase):
    def setUp(self):
        self._save = app.save_seen_urls
        app.save_seen_urls = lambda seen: None

    def tearDown(self):
        app.save_seen_urls = self._save

    def test_suppresses_covered_and_marks_seen(self):
        kev = [make_kev(1111)]
        news = [
            {
                "title": "Flaw exploited",
                "summary": "tracked as CVE-2026-1111",
                "link": "https://e.com/1",
            }
        ]
        seen = app.SeenStore()

        remaining, count = app.suppress_covered_kev(kev, news, seen)

        self.assertEqual(remaining, [])
        self.assertEqual(count, 1)
        self.assertIn(kev[0]["key"], seen)

    def test_keeps_uncovered(self):
        kev = [make_kev(1111)]
        news = [
            {
                "title": "Other news",
                "summary": "CVE-2026-9999",
                "link": "https://e.com/1",
            }
        ]
        seen = app.SeenStore()

        remaining, count = app.suppress_covered_kev(kev, news, seen)

        self.assertEqual(len(remaining), 1)
        self.assertEqual(count, 0)
        self.assertEqual(len(seen), 0)

    def test_cve_from_analysis_also_counts(self):
        kev = [make_kev(1111)]
        news = [
            {
                "title": "Other news",
                "summary": "",
                "analysis": "affected by CVE-2026-1111",
                "link": "https://e.com/1",
            }
        ]
        seen = app.SeenStore()

        remaining, count = app.suppress_covered_kev(kev, news, seen)

        self.assertEqual(remaining, [])
        self.assertEqual(count, 1)


class DedupeCycleTests(unittest.TestCase):
    def setUp(self):
        self._save = app.save_seen_urls
        self._stories = app._recent_stories
        app.save_seen_urls = lambda seen: None
        app._recent_stories = []

    def tearDown(self):
        app.save_seen_urls = self._save
        app._recent_stories = self._stories

    def test_removes_seen_and_story_duplicates(self):
        items = [
            {"title": "Seen story", "link": "https://seen", "summary": ""},
            {
                "title": "Peninsula Energy Halts Trading After Cyber Incident",
                "link": "https://a",
                "summary": "",
            },
            {
                "title": "Peninsula Energy Halts Trading After Cyber Incident",
                "link": "https://b",
                "summary": "",
            },
        ]
        seen = app.SeenStore(["https://seen"])

        fresh, dup_seen, dup_cycle, rss_new, story_dupes, story_max = (
            app.dedupe_cycle(items, seen)
        )

        self.assertEqual(len(fresh), 1)
        self.assertEqual(dup_seen, 1)
        self.assertEqual(dup_cycle, 0)
        self.assertEqual(rss_new, 2)
        self.assertEqual(story_dupes, 1)
        self.assertEqual(story_max, 1.0)
        self.assertIn("https://b", seen)
        # Истории не запоминаются до успешной доставки.
        self.assertEqual(app._recent_stories, [])


class CycleResultTests(unittest.TestCase):
    def test_success(self):
        self.assertFalse(app.CycleResult().failed)

    def test_failed_messages(self):
        self.assertTrue(app.CycleResult(failed_messages=1).failed)

    def test_all_analysis_failed(self):
        self.assertTrue(
            app.CycleResult(analysis_attempted=2, analysis_failed=2).failed
        )

    def test_partial_analysis_failure_is_not_failure(self):
        self.assertFalse(
            app.CycleResult(analysis_attempted=2, analysis_failed=1).failed
        )

    def test_no_analysis_is_not_failure(self):
        self.assertFalse(app.CycleResult().failed)


class RunCyclesTests(unittest.TestCase):
    def setUp(self):
        self._process = app.process_all_feeds
        self._heartbeat = app.touch_heartbeat
        self._notify = app.notify_admin
        self._sleep = app.time.sleep
        app.time.sleep = lambda seconds: None

    def tearDown(self):
        app.process_all_feeds = self._process
        app.touch_heartbeat = self._heartbeat
        app.notify_admin = self._notify
        app.time.sleep = self._sleep

    @staticmethod
    def _config():
        return {"TELEGRAM_TOKEN": "t", "TELEGRAM_CHAT_ID": "c"}

    def test_failed_cycle_does_not_touch_heartbeat(self):
        calls: list[str] = []
        sleeps: list[int] = []

        def boom(*args):
            raise RuntimeError("boom")

        app.process_all_feeds = boom
        app.touch_heartbeat = lambda: calls.append("heartbeat")
        app.notify_admin = lambda *args: calls.append("notify")
        app.time.sleep = lambda seconds: sleeps.append(seconds)

        app.run_cycles(object(), self._config(), app.SeenStore(), max_cycles=1)

        self.assertEqual(calls, [])
        self.assertEqual(sleeps, [app.FAILURE_RETRY_SECONDS])

    def test_two_failures_notify_once(self):
        calls: list[str] = []
        sleeps: list[int] = []

        def boom(*args):
            raise RuntimeError("boom")

        app.process_all_feeds = boom
        app.touch_heartbeat = lambda: calls.append("heartbeat")
        app.notify_admin = lambda *args: calls.append("notify")
        app.time.sleep = lambda seconds: sleeps.append(seconds)

        app.run_cycles(object(), self._config(), app.SeenStore(), max_cycles=2)

        self.assertEqual(calls, ["notify"])
        self.assertEqual(
            sleeps, [app.FAILURE_RETRY_SECONDS, app.FAILURE_RETRY_SECONDS * 2]
        )

    def test_exponential_backoff_on_six_failures(self):
        sleeps: list[int] = []

        def boom(*args):
            raise RuntimeError("boom")

        app.process_all_feeds = boom
        app.touch_heartbeat = lambda: None
        app.notify_admin = lambda *args: None
        app.time.sleep = lambda seconds: sleeps.append(seconds)

        app.run_cycles(object(), self._config(), app.SeenStore(), max_cycles=6)

        self.assertEqual(
            [seconds // 60 for seconds in sleeps],
            [30, 60, 120, 240, 360, 360],
        )

    def test_success_touches_heartbeat(self):
        calls: list[str] = []
        sleeps: list[int] = []
        app.process_all_feeds = lambda *args: app.CycleResult()
        app.touch_heartbeat = lambda: calls.append("heartbeat")
        app.notify_admin = lambda *args: calls.append("notify")
        app.time.sleep = lambda seconds: sleeps.append(seconds)

        app.run_cycles(object(), self._config(), app.SeenStore(), max_cycles=1)

        self.assertEqual(calls, ["heartbeat"])
        self.assertEqual(sleeps, [app.CHECK_INTERVAL_SECONDS])

    def test_failed_send_marks_cycle_failed(self):
        calls: list[str] = []
        sleeps: list[int] = []
        app.process_all_feeds = lambda *args: app.CycleResult(failed_messages=1)
        app.touch_heartbeat = lambda: calls.append("heartbeat")
        app.notify_admin = lambda *args: calls.append("notify")
        app.time.sleep = lambda seconds: sleeps.append(seconds)

        app.run_cycles(object(), self._config(), app.SeenStore(), max_cycles=1)

        self.assertEqual(calls, [])
        self.assertEqual(sleeps, [app.FAILURE_RETRY_SECONDS])

    def test_all_analysis_failed_marks_cycle_failed(self):
        calls: list[str] = []
        sleeps: list[int] = []
        app.process_all_feeds = lambda *args: app.CycleResult(
            analysis_attempted=2, analysis_failed=2
        )
        app.touch_heartbeat = lambda: calls.append("heartbeat")
        app.notify_admin = lambda *args: calls.append("notify")
        app.time.sleep = lambda seconds: sleeps.append(seconds)

        app.run_cycles(object(), self._config(), app.SeenStore(), max_cycles=1)

        self.assertEqual(calls, [])
        self.assertEqual(sleeps, [app.FAILURE_RETRY_SECONDS])


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.original = {
            "RSS_FEEDS": app.RSS_FEEDS,
            "fetch_feed_news": app.fetch_feed_news,
            "fetch_kev_articles": app.fetch_kev_articles,
            "translate_kev_articles": app.translate_kev_articles,
            "analyze_news": app.analyze_news,
            "analyze_batch": app.analyze_batch,
            "send_telegram_message": app.send_telegram_message,
            "save_seen_urls": app.save_seen_urls,
            "DRY_RUN": app.DRY_RUN,
            "FILTER_NON_NEWS": app.FILTER_NON_NEWS,
            "MESSAGE_PAUSE_SECONDS": app.MESSAGE_PAUSE_SECONDS,
        }
        app.RSS_FEEDS = ["https://feed.example/"]
        app.DRY_RUN = False
        app.FILTER_NON_NEWS = False
        app.MESSAGE_PAUSE_SECONDS = 0
        app.save_seen_urls = lambda seen: None
        app.translate_kev_articles = lambda articles, client: {}

    def tearDown(self):
        for name, value in self.original.items():
            setattr(app, name, value)

    def test_no_loss_and_kev_first(self):
        items = [make_item(index) for index in range(30)]

        def fake_analyze(client, title, summary):
            number = int(title.split("#")[1])
            score = 5 if number % 10 == 0 else 3
            return f"[Критичность: {score}] Суть: тест."

        app.fetch_feed_news = lambda feed_url: (items, len(items))
        app.fetch_kev_articles = lambda seen: [make_kev(1)]
        app.analyze_news = fake_analyze
        sent: list[str] = []
        app.send_telegram_message = lambda token, chat_id, text: sent.append(text)

        seen: set[str] = set()
        app.process_all_feeds(object(), "t", "c", seen)

        self.assertEqual(len(seen), 31)  # 30 RSS + 1 KEV
        self.assertTrue(sent)
        self.assertIn("CISA KEV", sent[0])
        self.assertIn("1 новая запись", sent[0])  # плюрализация заголовка
        alert_text = next(text for text in sent if "Алерты" in text)
        self.assertIn("2 алерта", alert_text)  # 20 и 10 попали в анализ
        self.assertTrue(any("🔴" in text for text in sent))
        self.assertTrue(any("🟡" in text for text in sent))

    def test_cycle_logs_freq_corpus(self):
        original_corpus = app._freq_corpus
        items = [make_item(0)]

        def fake_fetch(feed_url):
            app._freq_corpus["https://example.com/0"] = items[0]["title"]
            app._freq_corpus["https://example.com/old"] = "Old Microsoft patch"
            return (items, len(items))

        app.fetch_feed_news = fake_fetch
        app.fetch_kev_articles = lambda seen: []
        app.analyze_news = lambda client, title, summary: "[Критичность: 3] Суть: т."
        sent: list[str] = []
        app.send_telegram_message = lambda token, chat_id, text: sent.append(text)
        records: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        old_level = app.log.level
        app.log.setLevel(logging.INFO)
        app.log.addHandler(handler)
        try:
            app.process_all_feeds(object(), "t", "c", app.SeenStore())
        finally:
            app.log.removeHandler(handler)
            app.log.setLevel(old_level)
            app._freq_corpus = original_corpus

        self.assertTrue(any("freq_corpus=2" in record for record in records))
        self.assertTrue(
            any(
                "[dedup] freq corpus (2) part 1/1:" in record
                for record in records
            )
        )

    def _run_filtered_cycle(self, items, batch_entries):
        app.fetch_feed_news = lambda feed_url: (items, len(items))
        app.fetch_kev_articles = lambda seen: []
        app.analyze_batch = lambda client, chunk, recent=None: batch_entries

    def test_non_news_filter_drops_8_titles(self):
        kinds = {
            "How SelectQuote Turned Compliance Into Better Access Control": (
                "sponsored"
            ),
            "⚡ Recap: WeChat 0-Click, Microsoft 365 Spoofing, Redis Hack, "
            "AI Passcode Guessing and More": "recap",
            "America's Cybersecurity Wake-Up Call": "opinion",
            "2026: The Year Cybersecurity Changed Speed": "opinion",
            "Hollie Hennessy: OT has no air gap. Here's what leaders must fix": (
                "interview"
            ),
            "Your Post-Quantum Migration Needs Five Deadlines": "opinion",
            "Theresa Lanowitz on AI-driven offensive security and cyber "
            "resilience": "interview",
            "Rik Turner on AI's double-edged impact on cybersecurity and "
            "2027 risks": "interview",
        }
        titles = list(kinds)
        items = [make_item(index) for index in range(len(titles))]
        for item, title in zip(items, titles, strict=True):
            item["title"] = title
        app.FILTER_NON_NEWS = True
        app.fetch_feed_news = lambda feed_url: (items, len(items))
        app.fetch_kev_articles = lambda seen: []

        def fake_batch(client, chunk, recent=None):
            return [
                {
                    "criticality": 2,
                    "kind": kinds[item["title"]],
                    "title_ru": "RU",
                    "summary_ru": "s",
                    "details_ru": "d",
                    "duplicate_of": None,
                    "overlap": "none",
                    "cross": False,
                }
                for item in chunk
            ]

        app.analyze_batch = fake_batch
        sent: list[str] = []
        app.send_telegram_message = lambda token, chat_id, text: sent.append(text)
        seen = app.SeenStore()

        with self.assertLogs(app.log, level="INFO") as logs:
            app.process_all_feeds(object(), "t", "c", seen)

        self.assertEqual(sent, [])
        self.assertEqual(len(seen), 8)
        self.assertEqual(
            sum("[filter] non-news (" in line for line in logs.output), 8
        )
        self.assertTrue(
            any(
                "non_news=8 non_news_guarded=0" in line
                for line in logs.output
            )
        )

    def test_opinion_with_cve_is_delivered(self):
        original_titles = app._recent_titles
        original_stories = app._recent_stories
        app._recent_titles = []
        app._recent_stories = []
        item = make_item(0)
        item["title"] = "Acme flaw CVE-2026-88888 patched"
        app.FILTER_NON_NEWS = True
        self._run_filtered_cycle(
            [item],
            [
                {
                    "criticality": 3,
                    "kind": "opinion",
                    "title_ru": "RU",
                    "summary_ru": "s",
                    "details_ru": "d",
                    "duplicate_of": None,
                    "overlap": "none",
                    "cross": False,
                }
            ],
        )
        sent: list[str] = []
        app.send_telegram_message = lambda token, chat_id, text: sent.append(text)
        seen = app.SeenStore()

        try:
            with self.assertLogs(app.log, level="INFO") as logs:
                app.process_all_feeds(object(), "t", "c", seen)
        finally:
            app._recent_titles = original_titles
            app._recent_stories = original_stories

        self.assertTrue(any(item["title"] in text for text in sent))
        self.assertIn(item["link"], seen)
        self.assertTrue(
            any(
                "[filter] non-news (opinion) kept by guard" in line
                for line in logs.output
            )
        )
        self.assertTrue(
            any(
                "non_news=1 non_news_guarded=1" in line
                for line in logs.output
            )
        )

    def test_sponsored_alert_is_delivered(self):
        item = make_item(0)
        item["title"] = "Acme major breach"
        app.FILTER_NON_NEWS = True
        self._run_filtered_cycle(
            [item],
            [
                {
                    "criticality": 5,
                    "kind": "sponsored",
                    "title_ru": "RU",
                    "summary_ru": "s",
                    "details_ru": "d",
                    "duplicate_of": None,
                    "overlap": "none",
                    "cross": False,
                }
            ],
        )
        sent: list[str] = []
        app.send_telegram_message = lambda token, chat_id, text: sent.append(text)
        seen = app.SeenStore()

        with self.assertLogs(app.log, level="INFO") as logs:
            app.process_all_feeds(object(), "t", "c", seen)

        self.assertTrue(any(item["title"] in text for text in sent))
        self.assertIn(item["link"], seen)
        self.assertTrue(
            any(
                "[filter] non-news (sponsored) kept by guard" in line
                for line in logs.output
            )
        )
        self.assertTrue(
            any(
                "non_news=1 non_news_guarded=1" in line
                for line in logs.output
            )
        )

    def test_non_news_log_only_mode_delivers(self):
        item = make_item(0)
        item["title"] = "Acme analysis piece"
        app.FILTER_NON_NEWS = False
        self._run_filtered_cycle(
            [item],
            [
                {
                    "criticality": 2,
                    "kind": "opinion",
                    "title_ru": "RU",
                    "summary_ru": "s",
                    "details_ru": "d",
                    "duplicate_of": None,
                    "overlap": "none",
                    "cross": False,
                }
            ],
        )
        sent: list[str] = []
        app.send_telegram_message = lambda token, chat_id, text: sent.append(text)
        seen = app.SeenStore()

        with self.assertLogs(app.log, level="INFO") as logs:
            app.process_all_feeds(object(), "t", "c", seen)

        self.assertTrue(any(item["title"] in text for text in sent))
        self.assertTrue(
            any(
                "[filter] non-news (opinion): Acme analysis piece" in line
                for line in logs.output
            )
        )
        self.assertFalse(
            any("kept by guard" in line for line in logs.output)
        )
        self.assertTrue(
            any(
                "non_news=1 non_news_guarded=0" in line
                for line in logs.output
            )
        )

    def test_recap_with_criticality_3_is_delivered(self):
        item = make_item(0)
        item["title"] = "Acme weekly recap"
        app.FILTER_NON_NEWS = True
        self._run_filtered_cycle(
            [item],
            [
                {
                    "criticality": 3,
                    "kind": "recap",
                    "title_ru": "RU",
                    "summary_ru": "s",
                    "details_ru": "d",
                    "duplicate_of": None,
                    "overlap": "none",
                    "cross": False,
                }
            ],
        )
        sent: list[str] = []
        app.send_telegram_message = lambda token, chat_id, text: sent.append(text)
        seen = app.SeenStore()

        with self.assertLogs(app.log, level="INFO") as logs:
            app.process_all_feeds(object(), "t", "c", seen)

        self.assertTrue(any(item["title"] in text for text in sent))
        self.assertIn(item["link"], seen)
        self.assertTrue(
            any(
                "[filter] non-news (recap) kept by guard" in line
                for line in logs.output
            )
        )
        self.assertTrue(
            any(
                "non_news=1 non_news_guarded=1" in line
                for line in logs.output
            )
        )

    def test_opinion_without_criticality_is_delivered(self):
        item = make_item(0)
        item["title"] = "Acme opinion without score"
        app.FILTER_NON_NEWS = True
        self._run_filtered_cycle(
            [item],
            [
                {
                    "criticality": None,
                    "kind": "opinion",
                    "title_ru": "RU",
                    "summary_ru": "s",
                    "details_ru": "d",
                    "duplicate_of": None,
                    "overlap": "none",
                    "cross": False,
                }
            ],
        )
        app.analyze_news = (
            lambda client, title, summary: "Суть: без оценки."
        )
        sent: list[str] = []
        app.send_telegram_message = lambda token, chat_id, text: sent.append(text)
        seen = app.SeenStore()

        with self.assertLogs(app.log, level="INFO") as logs:
            app.process_all_feeds(object(), "t", "c", seen)

        self.assertTrue(any(item["title"] in text for text in sent))
        self.assertIn(item["link"], seen)
        self.assertTrue(
            any(
                "[filter] non-news (opinion) kept by guard" in line
                for line in logs.output
            )
        )
        self.assertTrue(
            any(
                "non_news=1 non_news_guarded=1" in line
                for line in logs.output
            )
        )

    def test_full_duplicate_is_skipped_and_marked_seen(self):
        items = [make_item(0), make_item(1)]
        for item in items:
            item["title"] += " CVE-2026-9876"
        app.fetch_feed_news = lambda feed_url: (items, len(items))
        app.fetch_kev_articles = lambda seen: []

        def fake_batch(client, chunk, recent=None):
            return [
                {
                    "criticality": 3,
                    "title_ru": f"RU {offset}",
                    "summary_ru": "s",
                    "details_ru": "d",
                    "duplicate_of": 0 if offset == 1 else None,
                    "overlap": "full" if offset == 1 else "none",
                }
                for offset, _item in enumerate(chunk)
            ]

        app.analyze_batch = fake_batch
        sent: list[str] = []
        app.send_telegram_message = lambda token, chat_id, text: sent.append(text)

        seen = app.SeenStore()
        app.process_all_feeds(object(), "t", "c", seen)

        self.assertIn("<b>Контекст</b> — 1 новость", sent[0])
        self.assertEqual(len(seen), 2)

    def test_seen_before_injection_delivered(self):
        original_titles = app._recent_titles
        app._recent_titles = [
            {
                "ts": time.time(),
                "title": "Gardening tips for the spring season",
                "cves": set(),
            }
        ]
        item = make_item(0)
        app.fetch_feed_news = lambda feed_url: ([item], 1)
        app.fetch_kev_articles = lambda seen: []

        def fake_batch(client, chunk, recent=None):
            return [
                {
                    "criticality": 3,
                    "title_ru": "RU",
                    "summary_ru": "s",
                    "details_ru": "d",
                    "duplicate_of": None,
                    "overlap": "full",
                    "cross": True,
                }
            ]

        app.analyze_batch = fake_batch
        sent: list[str] = []
        app.send_telegram_message = lambda token, chat_id, text: sent.append(text)
        records: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        old_level = app.log.level
        app.log.setLevel(logging.INFO)
        app.log.addHandler(handler)
        try:
            seen = app.SeenStore()
            result = app.process_all_feeds(object(), "t", "c", seen)
        finally:
            app.log.removeHandler(handler)
            app.log.setLevel(old_level)
            app._recent_titles = original_titles

        self.assertFalse(result.failed)
        self.assertEqual(len(seen), 1)
        self.assertIn("News #0", "\n".join(sent))
        self.assertTrue(any("LLM unconfirmed" in r for r in records))
        self.assertTrue(any("shared=" in r for r in records))
        self.assertTrue(any("llm_unconfirmed=1" in r for r in records))

    def test_dry_run_keeps_history(self):
        app.DRY_RUN = True
        app.fetch_feed_news = lambda feed_url: ([make_item(1)], 1)
        app.fetch_kev_articles = lambda seen: []
        app.analyze_news = lambda client, title, summary: "[Критичность: 2] Суть: т."
        sent = []
        app.send_telegram_message = lambda *args: sent.append(args)

        seen: set[str] = set()
        app.process_all_feeds(object(), "t", "c", seen)

        self.assertEqual(sent, [])
        self.assertEqual(seen, set())

    def test_all_analysis_failures_delivered_without_analysis(self):
        items = [make_item(0), make_item(1)]
        app.fetch_feed_news = lambda feed_url: (items, len(items))
        app.fetch_kev_articles = lambda seen: []

        def failing_batch(client, chunk, recent=None):
            raise RuntimeError("llm down")

        def failing_news(client, title, summary):
            raise RuntimeError("llm down")

        app.analyze_batch = failing_batch
        app.analyze_news = failing_news
        sent: list[str] = []
        app.send_telegram_message = lambda token, chat_id, text: sent.append(text)

        records: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        app.log.addHandler(handler)
        try:
            seen = app.SeenStore()
            result = app.process_all_feeds(object(), "t", "c", seen)
        finally:
            app.log.removeHandler(handler)

        self.assertEqual(result.analysis_attempted, 2)
        self.assertEqual(result.analysis_failed, 2)
        self.assertTrue(result.failed)
        self.assertEqual(len(seen), 2)
        self.assertTrue(sent)
        self.assertFalse(any("accounting mismatch" in r for r in records))

    def test_failed_send_reported_in_result(self):
        items = [make_item(0)]
        app.fetch_feed_news = lambda feed_url: (items, len(items))
        app.fetch_kev_articles = lambda seen: []
        app.analyze_news = lambda client, title, summary: "[Критичность: 3] Суть: т."

        def failing_send(*args):
            raise RuntimeError("telegram down")

        app.send_telegram_message = failing_send
        seen = app.SeenStore()

        result = app.process_all_feeds(object(), "t", "c", seen)

        self.assertEqual(result.failed_messages, 1)
        self.assertTrue(result.failed)
        self.assertEqual(len(seen), 0)

    def test_digest_uses_title_ru(self):
        app.fetch_feed_news = lambda feed_url: ([make_item(1)], 1)
        app.fetch_kev_articles = lambda seen: []
        app.analyze_news = lambda c, t, s: (
            "[Критичность: 3] Суть: т. TITLE_RU: Переведённый заголовок"
        )
        sent = []
        app.send_telegram_message = lambda *args: sent.append(args[2])

        seen: set[str] = set()
        app.process_all_feeds(object(), "t", "c", seen)

        digest = next(text for text in sent if "Контекст" in text)
        self.assertIn("Переведённый заголовок", digest)
        self.assertNotIn("TITLE_RU", digest)

    def test_alert_labels_and_title_ru_stripped(self):
        app.fetch_feed_news = lambda feed_url: ([make_item(1)], 1)
        app.fetch_kev_articles = lambda seen: []
        app.analyze_news = lambda c, t, s: (
            "[Критичность: 5] Суть: кратко. Детали: подробно. TITLE_RU: Перевод"
        )
        sent = []
        app.send_telegram_message = lambda *args: sent.append(args[2])

        seen: set[str] = set()
        app.process_all_feeds(object(), "t", "c", seen)

        alert = next(text for text in sent if "Алерты" in text)
        self.assertIn("<b>Суть:</b> кратко.", alert)
        self.assertIn("<b>Детали:</b> подробно.", alert)
        self.assertNotIn("TITLE_RU", alert)

    def test_kev_translation_applied(self):
        app.fetch_feed_news = lambda feed_url: ([], 0)
        app.fetch_kev_articles = lambda seen: [make_kev(1)]
        app.translate_kev_articles = lambda articles, client: {
            "CVE-2026-1": {
                "title_ru": "Перевод названия",
                "desc_ru": "Краткое описание",
            }
        }
        sent = []
        app.send_telegram_message = lambda *args: sent.append(args[2])

        seen: set[str] = set()
        app.process_all_feeds(object(), "t", "c", seen)

        self.assertEqual(len(sent), 1)
        self.assertIn("CVE-2026-1 (Flaw 1)", sent[0])
        self.assertIn(" · <b>Перевод названия</b>", sent[0])
        self.assertIn("Краткое описание", sent[0])

    def test_kev_translation_fallback(self):
        app.fetch_feed_news = lambda feed_url: ([], 0)
        app.fetch_kev_articles = lambda seen: [make_kev(1)]
        app.translate_kev_articles = lambda articles, client: {}
        sent = []
        app.send_telegram_message = lambda *args: sent.append(args[2])

        seen: set[str] = set()
        app.process_all_feeds(object(), "t", "c", seen)

        self.assertIn("CVE-2026-1 (Flaw 1)", sent[0])
        self.assertNotIn(" · <b>", sent[0])

    def test_alert_overflow_goes_to_digest(self):
        items = [make_item(index) for index in range(30)]
        app.fetch_feed_news = lambda feed_url: (items, len(items))
        app.fetch_kev_articles = lambda seen: []
        # Длинный разбор, чтобы 20 алертов не влезли в 5 сообщений.
        app.analyze_news = lambda client, title, summary: (
            "[Критичность: 5] Детали. " * 80
        )
        sent: list[str] = []
        app.send_telegram_message = lambda token, chat_id, text: sent.append(text)

        seen: set[str] = set()
        app.process_all_feeds(object(), "t", "c", seen)

        alert_messages = [text for text in sent if "🔴 <b>Алерты</b>" in text]
        digest_messages = [text for text in sent if "🟡 <b>Контекст</b>" in text]

        self.assertLessEqual(len(alert_messages), app.P1_MAX_MESSAGES)
        self.assertTrue(digest_messages)
        self.assertIn("🔴", digest_messages[0])  # overflow помечен
        self.assertEqual(len(seen), 30)


if __name__ == "__main__":
    unittest.main()
