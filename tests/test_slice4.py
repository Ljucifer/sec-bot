"""Тесты батч-анализа: парсер JSON, фолбэк и группировка дублей."""

import json
import logging
import time
import unittest
from types import SimpleNamespace
from unittest import mock

import httpx2

import app


def make_item(index, published=None):
    return {
        "title": f"News #{index}",
        "link": f"https://e.com/{index}",
        "summary": f"Summary {index}",
        "published": published or f"2026-11-01T{index:02d}:00:00+00:00",
        "is_kev": False,
    }


def make_client(content, calls, finish_reason="stop"):
    def create(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(content=content),
                    finish_reason=finish_reason,
                )
            ]
        )

    return SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=create))
    )


def entry(
    index,
    criticality=3,
    duplicate_of=None,
    title_ru=None,
    summary="S",
    details="D",
    overlap=None,
    seen_index=None,
    kind="news",
):
    if overlap is None:
        overlap = (
            "full"
            if duplicate_of is not None or seen_index is not None
            else "none"
        )
    return {
        "i": index,
        "criticality": criticality,
        "kind": kind,
        "title_ru": title_ru if title_ru is not None else f"RU {index}",
        "summary_ru": summary,
        "details_ru": details,
        "duplicate_of": duplicate_of,
        "overlap": overlap,
        "seen_index": seen_index,
    }


class BatchParseTests(unittest.TestCase):
    def test_valid_payload(self):
        raw = json.dumps({"items": [entry(0, 4), entry(1, 5, duplicate_of=0)]})
        parsed = app._parse_batch_response(raw, 2)

        self.assertEqual(parsed[0]["criticality"], 4)
        self.assertEqual(parsed[1]["duplicate_of"], 0)

    def test_kind_normalized_and_defaults_to_news(self):
        missing_kind = entry(3)
        del missing_kind["kind"]
        raw = json.dumps(
            {
                "items": [
                    entry(0, kind="opinion"),
                    entry(1, kind=" WEBINAR "),
                    entry(2, kind="unknown"),
                    missing_kind,
                ]
            }
        )

        parsed = app._parse_batch_response(raw, 4)

        self.assertEqual(
            [item["kind"] for item in parsed if item is not None],
            ["opinion", "webinar", "news", "news"],
        )

    def test_code_fence_stripped(self):
        raw = "```json\n" + json.dumps({"items": [entry(0)]}) + "\n```"
        parsed = app._parse_batch_response(raw, 1)

        self.assertIsNotNone(parsed[0])

    def test_invalid_json(self):
        self.assertIsNone(app._parse_batch_response("не json", 2))

    def test_missing_items_key(self):
        self.assertIsNone(app._parse_batch_response('{"data": []}', 2))

    def test_out_of_range_and_missing_entries(self):
        raw = json.dumps({"items": [entry(0), entry(5), entry(1)]})
        parsed = app._parse_batch_response(raw, 3)

        self.assertIsNotNone(parsed[0])
        self.assertIsNotNone(parsed[1])
        self.assertIsNone(parsed[2])

    def test_criticality_clamped_and_rejects_non_int(self):
        raw = json.dumps(
            {
                "items": [
                    entry(0, criticality=9),
                    entry(1, criticality=0),
                    entry(2, criticality=True),
                    entry(3, criticality="5"),
                ]
            }
        )
        parsed = app._parse_batch_response(raw, 4)

        self.assertEqual(parsed[0]["criticality"], 5)
        self.assertEqual(parsed[1]["criticality"], 1)
        self.assertIsNone(parsed[2]["criticality"])
        self.assertIsNone(parsed[3]["criticality"])

    def test_duplicate_of_normalized(self):
        raw = json.dumps(
            {
                "items": [
                    entry(0, duplicate_of=0),
                    entry(1, duplicate_of=9),
                    entry(2, duplicate_of=0),
                ]
            }
        )
        parsed = app._parse_batch_response(raw, 3)

        self.assertIsNone(parsed[0]["duplicate_of"])
        self.assertIsNone(parsed[1]["duplicate_of"])
        self.assertEqual(parsed[2]["duplicate_of"], 0)

    def test_overlap_normalized(self):
        items = [
            dict(entry(0, duplicate_of=None)),
            dict(entry(1, duplicate_of=0, overlap="FULL")),
            dict(entry(2, duplicate_of=0, overlap="partial")),
            dict(entry(3, duplicate_of=0, overlap="junk")),
            {
                key: value
                for key, value in entry(4, duplicate_of=0).items()
                if key != "overlap"
            },
        ]

        parsed = app._parse_batch_response(json.dumps({"items": items}), 5)

        self.assertEqual(parsed[0]["overlap"], "none")
        self.assertEqual(parsed[1]["overlap"], "full")
        self.assertEqual(parsed[2]["overlap"], "partial")
        self.assertEqual(parsed[3]["overlap"], "partial")
        self.assertEqual(parsed[4]["overlap"], "partial")

    def test_negative_duplicate_is_ignored(self):
        raw = json.dumps({"items": [entry(0, duplicate_of=-1)]})

        parsed = app._parse_batch_response(raw, 1)

        self.assertIsNone(parsed[0]["duplicate_of"])
        self.assertIsNone(parsed[0]["seen_index"])

    def test_seen_index_parsed(self):
        raw = json.dumps(
            {"items": [entry(0, seen_index=0, overlap="full")]}
        )

        parsed = app._parse_batch_response(raw, 1)

        self.assertEqual(parsed[0]["seen_index"], 0)
        self.assertEqual(parsed[0]["overlap"], "full")

    def test_seen_index_normalization(self):
        for value in (3, "3", "R3", "[R3]"):
            with self.subTest(value=value):
                raw = json.dumps(
                    {"items": [entry(0, seen_index=value, overlap="full")]}
                )
                parsed = app._parse_batch_response(raw, 1)
                self.assertEqual(parsed[0]["seen_index"], 3)

        for value in (None, "null"):
            with self.subTest(value=value):
                raw = json.dumps(
                    {"items": [entry(0, seen_index=value, overlap="full")]}
                )
                parsed = app._parse_batch_response(raw, 1)
                self.assertIsNone(parsed[0]["seen_index"])

        raw = json.dumps(
            {"items": [entry(0, seen_index="abc", overlap="full")]}
        )
        parsed = app._parse_batch_response(raw, 1)
        self.assertEqual(parsed[0]["seen_index"], -1)

    def test_non_dict_entries_ignored(self):
        raw = json.dumps({"items": ["мусор", entry(0)]})
        parsed = app._parse_batch_response(raw, 1)

        self.assertIsNotNone(parsed[0])


class AnalyzeBatchTests(unittest.TestCase):
    def test_numbers_items_in_prompt(self):
        calls = []
        payload = json.dumps({"items": [entry(0), entry(1)]})
        client = make_client(payload, calls)

        entries = app.analyze_batch(client, [make_item(0), make_item(1)])

        self.assertEqual(len(entries), 2)
        user = calls[0]["messages"][1]["content"]
        self.assertIn("[0] News #0", user)
        self.assertIn("[1] News #1", user)
        system = calls[0]["messages"][0]["content"]
        self.assertIn("duplicate_of", system)
        self.assertIn("kind", system)
        self.assertIn("история успеха клиента вендора", system)
        self.assertIn("для [R3] верни 3", system)

    def test_recent_titles_go_to_prompt(self):
        calls = []
        payload = json.dumps({"items": [entry(0)]})
        client = make_client(payload, calls)

        app.analyze_batch(client, [make_item(0)], ["Old story one"])

        user = calls[0]["messages"][1]["content"]
        self.assertIn("Ранее уже отправлено", user)
        self.assertIn("[R0] Old story one", user)
        self.assertIn("seen_index", user)
        self.assertNotIn("seen_before", user)

    def test_requests_json_mode(self):
        calls = []
        payload = json.dumps({"items": [entry(0)]})
        client = make_client(payload, calls)

        app.analyze_batch(client, [make_item(0)])

        self.assertEqual(calls[0]["response_format"], {"type": "json_object"})

    def test_long_summary_truncated(self):
        calls = []
        payload = json.dumps({"items": [entry(0)]})
        client = make_client(payload, calls)
        item = make_item(0)
        item["summary"] = "A" * 2000

        app.analyze_batch(client, [item])

        user = calls[0]["messages"][1]["content"]
        self.assertIn("A" * 1500, user)
        self.assertNotIn("A" * 1501, user)

    def test_finish_reason_length_logged(self):
        calls = []
        payload = json.dumps({"items": [entry(0)]})
        client = make_client(payload, calls, finish_reason="length")
        records: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        app.log.addHandler(handler)
        try:
            app.analyze_batch(client, [make_item(0)])
        finally:
            app.log.removeHandler(handler)

        self.assertTrue(any("обрезан" in message for message in records))


class AnalyzeNewsTests(unittest.TestCase):
    def test_single_timeout_longer_than_http_timeout(self):
        calls = []
        client = make_client("ok", calls)

        app.analyze_news(client, "Title", "Summary")

        self.assertGreater(calls[0]["timeout"], app.HTTP_TIMEOUT)


class AnalyzeCandidatesBatchTests(unittest.TestCase):
    def test_uses_batch_and_keeps_duplicate_links(self):
        items = [make_item(index) for index in range(25)]
        for item in items:
            item["title"] += " CVE-2026-1111"
        chunks: list[int] = []

        def fake_batch(client, chunk, recent=None):
            chunks.append(len(chunk))
            result = []
            for offset, _item in enumerate(chunk):
                result.append(
                    entry(
                        offset,
                        criticality=3,
                        duplicate_of=0 if offset == 1 else None,
                        title_ru=f"RU {offset}",
                    )
                )
            return result

        original = app.analyze_batch
        app.analyze_batch = fake_batch
        try:
            analyzed, rest, _, _ = app.analyze_candidates(items, object())
        finally:
            app.analyze_batch = original

        self.assertEqual(len(analyzed), app.ANALYZE_PER_CYCLE)
        self.assertEqual(len(rest), 5)
        self.assertEqual(chunks, [10, 10])
        self.assertEqual(analyzed[0]["title_ru"], "RU 0")
        self.assertEqual(analyzed[1]["duplicate_of"], 0)
        self.assertEqual(analyzed[1]["overlap"], "full")
        self.assertEqual(analyzed[0]["criticality"], 3)

    def test_unconfirmed_full_duplicate_is_kept(self):
        items = [make_item(0), make_item(1)]

        def fake_batch(client, chunk, recent=None):
            return [entry(0), entry(1, duplicate_of=0)]

        original = app.analyze_batch
        app.analyze_batch = fake_batch
        records: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        old_level = app.log.level
        app.log.setLevel(logging.INFO)
        app.log.addHandler(handler)
        try:
            analyzed, _, _, unconfirmed = app.analyze_candidates(items, object())
        finally:
            app.log.removeHandler(handler)
            app.log.setLevel(old_level)
            app.analyze_batch = original

        self.assertEqual(len(analyzed), 2)
        self.assertIsNone(analyzed[1]["duplicate_of"])
        self.assertEqual(analyzed[1]["overlap"], "none")
        self.assertEqual(unconfirmed, 1)
        self.assertTrue(any("LLM unconfirmed" in record for record in records))
        self.assertTrue(any("shared=" in record for record in records))

    @staticmethod
    def _cross_batch(client, chunk, recent=None):
        return [
            {
                "criticality": 4,
                "title_ru": "RU",
                "summary_ru": "s",
                "details_ru": "d",
                "duplicate_of": None,
                "overlap": "full",
                "seen_index": 1,
            }
            for _ in chunk
        ]

    def test_cross_confirmation_uses_seen_index(self):
        original_titles = app._recent_titles
        app._recent_titles = [
            {
                "ts": time.time(),
                "title": "Hackers Exploit Critical Flaws in Attacks Targeting Servers",
                "cves": set(),
                "key": "https://e.com/distractor",
            },
            {
                "ts": time.time(),
                "title": "Acronis Backup Plugin Bug Exploited",
                "cves": set(),
                "key": "https://e.com/acronis-pair",
            },
            {
                "ts": time.time(),
                "title": "Acronis Cloud Backup Update",
                "cves": set(),
                "key": "https://e.com/acronis-extra",
            },
        ]
        item = make_item(0)
        item["title"] = (
            "Hackers Exploit Two Acronis Backup Plugin Flaws in Critical Attacks"
        )
        item["key"] = "https://e.com/0"
        records: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        old_level = app.log.level
        app.log.setLevel(logging.INFO)
        app.log.addHandler(handler)
        original = app.analyze_batch
        app.analyze_batch = self._cross_batch
        try:
            analyzed, _, _, unconfirmed = app.analyze_candidates([item], object())
        finally:
            app.analyze_batch = original
            app.log.removeHandler(handler)
            app.log.setLevel(old_level)
            app._recent_titles = original_titles

        self.assertTrue(analyzed[0]["cross_duplicate"])
        self.assertEqual(unconfirmed, 0)
        self.assertTrue(
            any(
                "LLM cross full" in record
                and "Acronis Backup Plugin Bug Exploited" in record
                for record in records
            )
        )
        self.assertFalse(
            any(
                "LLM cross full" in record
                and "Hackers Exploit Critical Flaws in Attacks Targeting Servers"
                in record
                for record in records
            )
        )
        self.assertTrue(
            any(
                "shared=acronis,backup,plugin" in record
                for record in records
            )
        )

    def test_cross_unconfirmed_uses_seen_index(self):
        original_titles = app._recent_titles
        app._recent_titles = [
            {
                "ts": time.time(),
                "title": "Acronis Newsletter Data Breach Exposes Customers",
                "cves": set(),
            },
            {
                "ts": time.time(),
                "title": "Hackers Exploit Critical Flaws in Attacks Targeting Servers",
                "cves": set(),
            },
        ]
        item = make_item(0)
        item["title"] = (
            "Hackers Exploit Two Acronis Backup Plugin Flaws in Critical Attacks"
        )
        records: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        old_level = app.log.level
        app.log.setLevel(logging.INFO)
        app.log.addHandler(handler)
        original = app.analyze_batch
        app.analyze_batch = self._cross_batch
        try:
            analyzed, _, _, unconfirmed = app.analyze_candidates([item], object())
        finally:
            app.analyze_batch = original
            app.log.removeHandler(handler)
            app.log.setLevel(old_level)
            app._recent_titles = original_titles

        self.assertFalse(analyzed[0]["cross_duplicate"])
        self.assertEqual(unconfirmed, 1)
        self.assertTrue(
            any(
                "LLM unconfirmed" in record
                and "Acronis Newsletter Data Breach Exposes Customers" in record
                for record in records
            )
        )
        self.assertTrue(any("shared=acronis" in record for record in records))

    def test_unconfirmed_full_logs_shared_words(self):
        original_titles = app._recent_titles
        app._recent_titles = []
        items = [make_item(0), make_item(1)]
        items[0]["title"] = "Acronis Backup Tool"
        items[1]["title"] = "Acronis Cloud Service"

        def fake_batch(client, chunk, recent=None):
            return [entry(0), entry(1, duplicate_of=0)]

        records: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        old_level = app.log.level
        app.log.setLevel(logging.INFO)
        app.log.addHandler(handler)
        original = app.analyze_batch
        app.analyze_batch = fake_batch
        try:
            analyzed, _, _, unconfirmed = app.analyze_candidates(items, object())
        finally:
            app.analyze_batch = original
            app.log.removeHandler(handler)
            app.log.setLevel(old_level)
            app._recent_titles = original_titles

        self.assertEqual(len(analyzed), 2)
        self.assertEqual(unconfirmed, 1)
        self.assertTrue(
            any(
                "LLM unconfirmed" in record and "shared=acronis" in record
                for record in records
            )
        )

    def test_confirmed_full_logs_shared_words(self):
        original_titles = app._recent_titles
        app._recent_titles = []
        items = [make_item(0), make_item(1)]
        items[0]["title"] = "Acronis Backup Tool CVE-2026-1111"
        items[1]["title"] = "Acronis Cloud Service CVE-2026-1111"

        def fake_batch(client, chunk, recent=None):
            return [entry(0), entry(1, duplicate_of=0)]

        records: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        old_level = app.log.level
        app.log.setLevel(logging.INFO)
        app.log.addHandler(handler)
        original = app.analyze_batch
        app.analyze_batch = fake_batch
        try:
            analyzed, _, _, _ = app.analyze_candidates(items, object())
        finally:
            app.analyze_batch = original
            app.log.removeHandler(handler)
            app.log.setLevel(old_level)
            app._recent_titles = original_titles

        self.assertEqual(len(analyzed), 2)
        self.assertTrue(
            any(
                "LLM full" in record and "shared=acronis" in record
                for record in records
            )
        )

    def test_falls_back_to_single_calls(self):
        items = [make_item(index) for index in range(3)]
        calls: list[str] = []

        def fake_news(client, title, summary):
            calls.append(title)
            return "[Критичность: 4] TITLE_RU: RU\nСуть: суть.\nДетали: детали."

        original_batch = app.analyze_batch
        original_news = app.analyze_news
        app.analyze_batch = lambda client, items, recent=None: None
        app.analyze_news = fake_news
        try:
            analyzed, _, _, _ = app.analyze_candidates(items, object())
        finally:
            app.analyze_batch = original_batch
            app.analyze_news = original_news

        self.assertEqual(len(analyzed), 3)
        self.assertEqual(len(calls), 3)
        self.assertEqual(analyzed[0]["criticality"], 4)
        self.assertEqual(analyzed[0]["title_ru"], "RU")
        self.assertIsNone(analyzed[0]["duplicate_of"])

    def test_batch_exception_triggers_fallback(self):
        items = [make_item(0)]
        calls: list[str] = []

        def fake_news(client, title, summary):
            calls.append(title)
            return "[Критичность: 3] Суть: суть."

        def broken_batch(client, chunk, recent=None):
            raise RuntimeError("boom")

        original_batch = app.analyze_batch
        original_news = app.analyze_news
        app.analyze_batch = broken_batch
        app.analyze_news = fake_news
        try:
            analyzed, _, _, _ = app.analyze_candidates(items, object())
        finally:
            app.analyze_batch = original_batch
            app.analyze_news = original_news

        self.assertEqual(len(analyzed), 1)
        self.assertEqual(calls, ["News #0"])

    def test_broken_batch_json_falls_back(self):
        calls: list[dict] = []
        client = make_client("не json", calls)
        fallback: list[str] = []

        def fake_news(client, title, summary):
            fallback.append(title)
            return "[Критичность: 3] Суть: т."

        original_news = app.analyze_news
        app.analyze_news = fake_news
        try:
            analyzed, _unanalyzed, failed, _ = app.analyze_candidates(
                [make_item(0)], client
            )
        finally:
            app.analyze_news = original_news

        self.assertEqual(fallback, ["News #0"])
        self.assertEqual(len(analyzed), 1)
        self.assertEqual(failed, 0)

    def test_failed_analysis_goes_to_unanalyzed(self):
        items = [make_item(0), make_item(1)]

        def failing_batch(client, chunk, recent=None):
            raise RuntimeError("llm down")

        def failing_news(client, title, summary):
            raise RuntimeError("llm down")

        original_batch = app.analyze_batch
        original_news = app.analyze_news
        app.analyze_batch = failing_batch
        app.analyze_news = failing_news
        try:
            analyzed, unanalyzed, failed, _ = app.analyze_candidates(items, object())
        finally:
            app.analyze_batch = original_batch
            app.analyze_news = original_news

        self.assertEqual(analyzed, [])
        self.assertEqual(len(unanalyzed), 2)
        self.assertEqual(failed, 2)

    def test_failed_analysis_over_budget_order(self):
        items = [make_item(index) for index in range(25)]

        def failing_batch(client, chunk, recent=None):
            raise RuntimeError("llm down")

        def failing_news(client, title, summary):
            raise RuntimeError("llm down")

        original_batch = app.analyze_batch
        original_news = app.analyze_news
        app.analyze_batch = failing_batch
        app.analyze_news = failing_news
        try:
            analyzed, unanalyzed, failed, _ = app.analyze_candidates(items, object())
        finally:
            app.analyze_batch = original_batch
            app.analyze_news = original_news

        self.assertEqual(analyzed, [])
        self.assertEqual(len(unanalyzed), 25)
        self.assertEqual(failed, 20)

    def test_api_error_skips_fallback_and_goes_unanalyzed(self):
        items = [make_item(0), make_item(1)]
        fallback_calls: list[str] = []

        def api_batch(client, chunk, recent=None):
            raise app.APIError(
                "insufficient balance",
                request=httpx2.Request("POST", "https://api.deepseek.com"),
                body=None,
            )

        def fake_news(client, title, summary):
            fallback_calls.append(title)
            return "[Критичность: 3] Суть: т."

        original_batch = app.analyze_batch
        original_news = app.analyze_news
        app.analyze_batch = api_batch
        app.analyze_news = fake_news
        try:
            analyzed, unanalyzed, failed, _ = app.analyze_candidates(items, object())
        finally:
            app.analyze_batch = original_batch
            app.analyze_news = original_news

        self.assertEqual(analyzed, [])
        self.assertEqual(len(unanalyzed), 2)
        self.assertEqual(failed, 2)
        self.assertEqual(fallback_calls, [])

    def test_cross_duplicate_flag_stored(self):
        original_titles = app._recent_titles
        app._recent_titles = [
            {
                "ts": time.time(),
                "title": "Old FortiWeb flaw CVE-2026-4444",
                "cves": {"CVE-2026-4444"},
            }
        ]
        item = make_item(0)
        item["title"] = "Fresh FortiWeb flaw CVE-2026-4444"

        def fake_batch(client, chunk, recent=None):
            return [
                {
                    "criticality": 4,
                    "title_ru": "RU",
                    "summary_ru": "s",
                    "details_ru": "d",
                    "duplicate_of": None,
                    "overlap": "full",
                    "seen_index": 0,
                }
            ]

        original = app.analyze_batch
        app.analyze_batch = fake_batch
        try:
            analyzed, _, _, _ = app.analyze_candidates([item], object())
        finally:
            app.analyze_batch = original
            app._recent_titles = original_titles

        self.assertTrue(analyzed[0]["cross_duplicate"])

    def test_cross_duplicate_rejected_for_different_cve(self):
        original_titles = app._recent_titles
        app._recent_titles = [
            {
                "ts": time.time(),
                "title": "Old SAP NetWeaver flaw CVE-2026-1111",
                "cves": {"CVE-2026-1111"},
            }
        ]
        item = make_item(0)
        item["title"] = "Hackers exploit FortiWeb flaw CVE-2026-2222"

        def fake_batch(client, chunk, recent=None):
            return [
                {
                    "criticality": 4,
                    "title_ru": "RU",
                    "summary_ru": "s",
                    "details_ru": "d",
                    "duplicate_of": None,
                    "overlap": "full",
                    "seen_index": 0,
                }
            ]

        original = app.analyze_batch
        app.analyze_batch = fake_batch
        try:
            analyzed, _, _, unconfirmed = app.analyze_candidates([item], object())
        finally:
            app.analyze_batch = original
            app._recent_titles = original_titles

        self.assertFalse(analyzed[0]["cross_duplicate"])
        self.assertEqual(analyzed[0]["overlap"], "none")
        self.assertEqual(unconfirmed, 1)

    def test_auth_error_propagates(self):
        original = app.analyze_batch
        # У настоящего openai.AuthenticationError обязательны response и body,
        # поэтому создаём экземпляр без вызова конструктора.
        auth_error = app.AuthenticationError.__new__(app.AuthenticationError)

        def broken_batch(client, chunk, recent=None):
            raise auth_error

        app.analyze_batch = broken_batch
        try:
            with self.assertRaises(app.AuthenticationError):
                app.analyze_candidates([make_item(0)], object())
        finally:
            app.analyze_batch = original


class DropFullDuplicatesTests(unittest.TestCase):
    def setUp(self):
        self._original = app.save_seen_urls
        self.saved: list[list[str]] = []
        app.save_seen_urls = lambda seen: self.saved.append(list(seen.order))

    def tearDown(self):
        app.save_seen_urls = self._original

    def test_removes_only_full_duplicates(self):
        items = [
            {"key": "k1", "overlap": "none", "criticality": 3, "summary": "long"},
            {
                "key": "k2",
                "overlap": "full",
                "duplicate_key": "k1",
                "criticality": 2,
                "summary": "",
            },
            {"key": "k3", "overlap": "partial"},
        ]
        seen = app.SeenStore(["old"])

        remaining, skipped = app.drop_full_duplicates(items, seen)

        self.assertEqual([item["key"] for item in remaining], ["k1", "k3"])
        self.assertEqual(skipped, 1)
        self.assertIn("k2", seen)
        self.assertEqual(len(self.saved), 1)

    def test_nothing_to_drop(self):
        items = [{"key": "k1", "overlap": "partial"}]
        seen = app.SeenStore()

        remaining, skipped = app.drop_full_duplicates(items, seen)

        self.assertEqual(len(remaining), 1)
        self.assertEqual(skipped, 0)
        self.assertEqual(self.saved, [])

    def test_mutual_duplicates_keep_best(self):
        items = [
            {
                "key": "a",
                "overlap": "full",
                "duplicate_key": "b",
                "criticality": 3,
                "summary": "short",
            },
            {
                "key": "b",
                "overlap": "full",
                "duplicate_key": "a",
                "criticality": 5,
                "summary": "much longer summary",
            },
        ]
        seen = app.SeenStore()

        remaining, skipped = app.drop_full_duplicates(items, seen)

        self.assertEqual([item["key"] for item in remaining], ["b"])
        self.assertEqual(skipped, 1)

    def test_chain_keeps_single_best(self):
        items = [
            {"key": "a", "overlap": "full", "duplicate_key": "b", "criticality": 3},
            {"key": "b", "overlap": "full", "duplicate_key": "c", "criticality": 3},
            {"key": "c", "overlap": "full", "duplicate_key": "b", "criticality": 4},
        ]
        seen = app.SeenStore()

        remaining, skipped = app.drop_full_duplicates(items, seen)

        self.assertEqual([item["key"] for item in remaining], ["c"])
        self.assertEqual(skipped, 2)

    def test_cross_full_is_dropped(self):
        items = [{"key": "k1", "overlap": "full", "cross_duplicate": True}]
        seen = app.SeenStore()

        remaining, skipped = app.drop_full_duplicates(items, seen)

        self.assertEqual(remaining, [])
        self.assertEqual(skipped, 1)
        self.assertIn("k1", seen)


class DropCveDuplicatesTests(unittest.TestCase):
    def setUp(self):
        self._original = app.save_seen_urls
        self.saved: list[list[str]] = []
        app.save_seen_urls = lambda seen: self.saved.append(list(seen.order))

    def tearDown(self):
        app.save_seen_urls = self._original

    def test_known_cve_dropped(self):
        items = [
            {
                "key": "k1",
                "title": "VMware vCenter flaw CVE-2026-1111",
                "summary": "",
            }
        ]
        seen = app.SeenStore()

        remaining, skipped = app.drop_cve_duplicates(
            items, {"CVE-2026-1111"}, seen
        )

        self.assertEqual(remaining, [])
        self.assertEqual(skipped, 1)
        self.assertIn("k1", seen)

    def test_multi_cve_with_new_one_kept(self):
        items = [
            {
                "key": "k1",
                "title": "Patch Tuesday fixes CVE-2026-1111 and CVE-2026-2222",
                "summary": "",
            }
        ]

        remaining, skipped = app.drop_cve_duplicates(
            items, {"CVE-2026-1111"}, app.SeenStore()
        )

        self.assertEqual(len(remaining), 1)
        self.assertEqual(skipped, 0)

    def test_same_cve_inside_cycle_keeps_best(self):
        items = [
            {
                "key": "a",
                "title": "VMware flaw CVE-2026-1111",
                "summary": "short",
                "criticality": 3,
            },
            {
                "key": "b",
                "title": "Critical VMware flaw CVE-2026-1111",
                "summary": "much longer summary",
                "criticality": 5,
            },
        ]

        remaining, skipped = app.drop_cve_duplicates(items, set(), app.SeenStore())

        self.assertEqual([item["key"] for item in remaining], ["b"])
        self.assertEqual(skipped, 1)

    def test_no_cve_untouched(self):
        items = [{"key": "k1", "title": "No identifiers here", "summary": ""}]

        remaining, skipped = app.drop_cve_duplicates(
            items, {"CVE-2026-1111"}, app.SeenStore()
        )

        self.assertEqual(len(remaining), 1)
        self.assertEqual(skipped, 0)


class RecentTitlesTests(unittest.TestCase):
    def setUp(self):
        self._original = app._recent_titles
        app._recent_titles = []

    def tearDown(self):
        app._recent_titles = self._original

    def test_remembers_and_lists_newest_first(self):
        with mock.patch.object(app.time, "time", return_value=1000.0):
            app.remember_titles([{"title": "First"}, {"title": "Second"}])
        with mock.patch.object(app.time, "time", return_value=1001.0):
            app.remember_titles([{"title": "Third"}])
            titles = app.recent_titles_snapshot()

        self.assertEqual(titles, ["Third", "Second", "First"])

    def test_ttl_prunes_old_titles(self):
        with mock.patch.object(app.time, "time", return_value=1000.0):
            app.remember_titles([{"title": "Old story"}])

        with mock.patch.object(
            app.time,
            "time",
            return_value=1000.0 + app.RECENT_TITLES_TTL + 1,
        ):
            self.assertEqual(app.recent_titles_snapshot(), [])


class LlmConfirmationTests(unittest.TestCase):
    TRUE_PAIRS = [
        (
            "1Password",
            "1Password customer data stolen after employee GitHub account breach",
            "1Password Breach Exposes Customer Data, Internal Source Code",
        ),
        (
            "1Password-THN",
            "1Password Hacked, Customer Data and Source Code Stolen in GitHub Account Breach",
            "1Password customer data stolen after employee GitHub account breach",
        ),
        (
            "PHP",
            "PHP Patches 5 Critical Flaws, Including Decades-Old Command Execution Bugs "
            "in Its Apache Module",
            "PHP fixes two critical RCE flaws in Apache mod_php",
        ),
        (
            "Acronis",
            "Fresh Acronis cPanel Backup Plugin Flaws Exploited in Attacks",
            "Hackers Exploit Two Acronis Backup Plugin Flaws Threatening Linux Hosting Servers",
        ),
        (
            "Cisco",
            "Cisco Discloses Actively Exploited CVSS 10.0 VPN RCE Flaw in ASA and FTD Firewalls",
            "Cisco warns of max severity ASA, FTD firewall flaw exploited in attacks",
        ),
        (
            "RandReaper",
            "RandReaper UEFI Wiper Targets Israeli Security Ecosystem",
            "RandReaper UEFI data wiper poses as Windows CHKDSK while erasing drives",
        ),
        (
            "Polish",
            "Polish energy giants hit by cyberattacks disrupting gas station sales",
            "Hackers Hit 2 Polish Energy Companies, Cause Disruption",
        ),
        (
            "IIS2Bleed",
            "Microsoft: Windows IIS2Bleed flaw now exploited in attacks",
            "Microsoft Flags In-the-Wild Exploitation of IIS2Bleed Vulnerability",
        ),
        (
            "DOJ",
            "Hackers Breach U.S. Justice Department Emergency Alert System "
            "Using AI-Assisted Attack Tools",
            "US Justice Department confirms cyberattack amid AI hacking wave",
        ),
    ]

    # Подтверждённые cross-пары из sec-bot-24h.log (22.12.2026).
    REAL_LOG_CROSS_PAIRS = [
        (
            "ivanti-shutdown",
            "Ivanti shuts down ITSM cloud services after AI-driven cyberattack",
            "Ivanti Takes Cloud ITSM Offline After Attackers Use Stolen "
            "Credentials to Access Microsoft 365",
        ),
        (
            "ivanti-halt",
            "Ivanti Halts ITSM Cloud in Response to AI-Assisted Cyberattack",
            "Ivanti Takes Cloud ITSM Offline After Attackers Use Stolen "
            "Credentials to Access Microsoft 365",
        ),
        (
            "apple-zeroday",
            "Apple patches MobileBackup zero-day flaw exploited in attacks",
            "Apple Patches iPhone Zero-Day Vulnerability Suspected of "
            "Exploitation in Targeted Attacks",
        ),
        (
            "shinyhunters-indictment",
            "U.S. Unseals ShinyHunters Indictment Over Alleged Hacks of More "
            "Than 60 Companies",
            "Alleged ShinyHunters Members Indicted as Murder-for-Hire Details "
            "Emerge",
        ),
        (
            "yazio-breach",
            "Hackers Accessed Data of 26.5 Million Yazio Users",
            "Yazio data breach exposes personal data of 26.5 million users",
        ),
    ]

    @staticmethod
    def _batch_with_seen_index(seen_index, overlap="full"):
        def fake_batch(client, chunk, recent=None):
            return [
                {
                    "criticality": 4,
                    "kind": "news",
                    "title_ru": "RU",
                    "summary_ru": "s",
                    "details_ru": "d",
                    "duplicate_of": None,
                    "overlap": overlap,
                    "seen_index": seen_index,
                }
                for _ in chunk
            ]

        return fake_batch

    def test_real_log_cross_pairs_are_confirmed(self):
        original_titles = app._recent_titles
        original_batch = app.analyze_batch
        now = time.time()
        try:
            app.analyze_batch = self._batch_with_seen_index(1)
            for name, first, second in self.REAL_LOG_CROSS_PAIRS:
                app._recent_titles = [
                    {"ts": now, "title": second, "cves": set()},
                    {
                        "ts": now,
                        "title": "Gardening tips for the spring season",
                        "cves": set(),
                    },
                ]
                item = make_item(0)
                item["title"] = first

                analyzed, _, _, unconfirmed = app.analyze_candidates(
                    [item], object()
                )

                self.assertTrue(
                    analyzed[0]["cross_duplicate"], f"{name}: не подтвердилась"
                )
                self.assertEqual(unconfirmed, 0, name)
        finally:
            app.analyze_batch = original_batch
            app._recent_titles = original_titles

    def test_wrong_seen_index_does_not_drop(self):
        original_titles = app._recent_titles
        original_batch = app.analyze_batch
        now = time.time()
        item = make_item(0)
        item["title"] = "Hackers Accessed Data of 26.5 Million Yazio Users"
        app._recent_titles = [
            {"ts": now, "title": item["title"], "cves": set()},
            {
                "ts": now,
                "title": "Gardening tips for the spring season",
                "cves": set(),
            },
        ]
        app.analyze_batch = self._batch_with_seen_index(0)
        try:
            analyzed, _, _, unconfirmed = app.analyze_candidates(
                [item], object()
            )
        finally:
            app.analyze_batch = original_batch
            app._recent_titles = original_titles

        self.assertFalse(analyzed[0]["cross_duplicate"])
        self.assertEqual(unconfirmed, 1)

    def test_invalid_seen_index_keeps_item(self):
        original_titles = app._recent_titles
        original_batch = app.analyze_batch
        original_level = app.log.level
        now = time.time()
        item = make_item(0)
        item["title"] = "Hackers Accessed Data of 26.5 Million Yazio Users"
        app._recent_titles = [
            {"ts": now, "title": item["title"], "cves": set()},
        ]
        app.analyze_batch = self._batch_with_seen_index(99)
        records: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        app.log.setLevel(logging.INFO)
        app.log.addHandler(handler)
        try:
            analyzed, _, _, unconfirmed = app.analyze_candidates(
                [item], object()
            )
        finally:
            app.analyze_batch = original_batch
            app._recent_titles = original_titles
            app.log.removeHandler(handler)
            app.log.setLevel(original_level)

        self.assertFalse(analyzed[0]["cross_duplicate"])
        self.assertEqual(unconfirmed, 1)
        self.assertTrue(
            any(
                "LLM unconfirmed (invalid seen_index 99)" in record
                for record in records
            )
        )

    def test_unparsed_seen_index_string_keeps_item(self):
        original_titles = app._recent_titles
        original_batch = app.analyze_batch
        original_level = app.log.level
        now = time.time()
        item = make_item(0)
        item["title"] = "Hackers Accessed Data of 26.5 Million Yazio Users"
        app._recent_titles = [
            {
                "ts": now,
                "title": "Gardening tips for the spring season",
                "cves": set(),
            },
        ]

        def fake_batch(client, chunk, recent=None):
            raw = json.dumps(
                {
                    "items": [
                        entry(
                            0,
                            criticality=4,
                            seen_index="abc",
                            overlap="full",
                        )
                    ]
                }
            )
            return app._parse_batch_response(raw, len(chunk))

        app.analyze_batch = fake_batch
        records: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        app.log.setLevel(logging.INFO)
        app.log.addHandler(handler)
        try:
            analyzed, _, _, unconfirmed = app.analyze_candidates(
                [item], object()
            )
        finally:
            app.analyze_batch = original_batch
            app._recent_titles = original_titles
            app.log.removeHandler(handler)
            app.log.setLevel(original_level)

        self.assertEqual(len(analyzed), 1)
        self.assertFalse(analyzed[0]["cross_duplicate"])
        self.assertEqual(unconfirmed, 1)
        self.assertTrue(
            any(
                "LLM unconfirmed (invalid seen_index -1)" in record
                for record in records
            )
        )

    def test_cross_partial_log_uses_seen_index(self):
        original_titles = app._recent_titles
        original_batch = app.analyze_batch
        original_level = app.log.level
        now = time.time()
        item = make_item(0)
        item["title"] = (
            "US Charges Two Suspected ShinyHunters Hackers Held in France"
        )
        app._recent_titles = [
            {
                "ts": now,
                "title": "Alleged ShinyHunters Members Indicted as "
                "Murder-for-Hire Details Emerge",
                "cves": set(),
            },
            {
                "ts": now,
                "title": "Suspected Silver Fox Hackers Target Belarus With "
                "ValleyRAT in Telegram Phishing Attacks",
                "cves": set(),
            },
        ]
        app.analyze_batch = self._batch_with_seen_index(1, overlap="partial")
        records: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        app.log.setLevel(logging.INFO)
        app.log.addHandler(handler)
        try:
            analyzed, _, _, _ = app.analyze_candidates([item], object())
        finally:
            app.analyze_batch = original_batch
            app._recent_titles = original_titles
            app.log.removeHandler(handler)
            app.log.setLevel(original_level)

        self.assertEqual(analyzed[0]["overlap"], "partial")
        self.assertTrue(
            any(
                "LLM cross partial" in record
                and "Alleged ShinyHunters Members Indicted" in record
                for record in records
            )
        )
        self.assertFalse(
            any(
                "LLM cross partial" in record and "Silver Fox" in record
                for record in records
            )
        )

    def test_advisory_titles_confirm_only_by_common_cve(self):
        first = (
            "ZDI-26-1283: VMware Workstation vmware-authd Link Following "
            "Local Privilege Escalation Vulnerability"
        )
        second = (
            "ZDI-26-1282: VMware Workstation HGFS Link Following Local "
            "Privilege Escalation Vulnerability"
        )

        confirmed, _score, _shared = app._confirm_llm_duplicate(
            set(), first, second, set()
        )
        confirmed_common_cve, _score, _shared = app._confirm_llm_duplicate(
            {"CVE-2026-1111"}, first, second, {"CVE-2026-1111"}
        )

        self.assertFalse(confirmed)
        self.assertTrue(confirmed_common_cve)

    def test_story_words_normalize_diacritics(self):
        self.assertEqual(
            app._story_words("Nestlé"), app._story_words("Nestle")
        )
        self.assertIn("nestle", app._distinctive_words("Nestlé"))

    def test_historical_pairs_are_confirmed(self):
        for name, first, second in self.TRUE_PAIRS:
            with self.subTest(name=name):
                confirmed, score, shared = app._confirm_llm_duplicate(
                    set(), first, second, set()
                )

                self.assertTrue(
                    confirmed, f"{name}: shared={sorted(shared)} jac={score:.3f}"
                )
                self.assertGreaterEqual(len(shared), 1)

    def test_different_cves_reject(self):
        confirmed, score, shared = app._confirm_llm_duplicate(
            {"CVE-2026-142383"},
            "Hackers exploit critical FortiWeb flaw to create rogue admin accounts",
            "Hackers Exploit CVSS 10.0 SAP NetWeaver Flaw to Target Privileged Accounts",
            {"CVE-2026-120017"},
        )

        self.assertFalse(confirmed)
        self.assertEqual(shared, set())
        # Jaccard равен порогу, но CVE-конфликт запрещает подтверждение.
        self.assertGreaterEqual(score, app.LLM_CONFIRM_SIMILARITY)

    def test_cve_conflict_rejects_even_with_shared_words(self):
        confirmed, _score, shared = app._confirm_llm_duplicate(
            {"CVE-2026-1111"},
            "Microsoft Exchange zero-day exploited in attacks CVE-2026-1111",
            "Microsoft Exchange zero-day exploited in attacks CVE-2026-2222",
            {"CVE-2026-2222"},
        )

        self.assertFalse(confirmed)
        self.assertGreaterEqual(len(shared), 2)

    def test_same_cve_confirms_even_with_low_similarity(self):
        confirmed, _score, _shared = app._confirm_llm_duplicate(
            {"CVE-2026-1111"},
            "Completely different headline about network gear",
            "Gardening tips for spring",
            {"CVE-2026-1111"},
        )

        self.assertTrue(confirmed)

    def test_no_cves_low_similarity_rejected(self):
        confirmed, score, shared = app._confirm_llm_duplicate(
            set(),
            "Quantum computing breakthrough",
            "Gardening tips for spring",
            set(),
        )

        self.assertFalse(confirmed)
        self.assertLess(score, app.LLM_CONFIRM_SIMILARITY)
        self.assertEqual(shared, set())

    def test_negative_pairs_from_one_day_not_confirmed(self):
        day17_titles = {
            "cisco": "Code Execution Flaw in Cisco Firewalls Exploited in Attacks",
            "fortiweb": (
                "Hackers Exploit Critical FortiWeb Flaw to Plant Admin Backdoors "
                "that Survive Patching"
            ),
            "doj": (
                "Hackers Breach U.S. Justice Department Emergency Alert System "
                "Using AI-Assisted Attack Tools"
            ),
            "microsoft": "Microsoft: Windows IIS2Bleed flaw now exploited in attacks",
            "google": "FTC seeks $1 billion Google settlement over children’s Gemini privacy",
            "php": (
                "PHP Patches 5 Critical Flaws, Including Decades-Old Command "
                "Execution Bugs in Its Apache Module"
            ),
        }
        pairs = [
            ("cisco", "fortiweb"),
            ("cisco", "doj"),
            ("cisco", "microsoft"),
            ("cisco", "google"),
            ("cisco", "php"),
            ("fortiweb", "doj"),
            ("fortiweb", "microsoft"),
            ("fortiweb", "google"),
            ("fortiweb", "php"),
            ("doj", "microsoft"),
            ("doj", "google"),
            ("doj", "php"),
            ("microsoft", "google"),
            ("microsoft", "php"),
            ("google", "php"),
        ]

        for left, right in pairs:
            with self.subTest(pair=f"{left}/{right}"):
                confirmed, score, shared = app._confirm_llm_duplicate(
                    set(),
                    day17_titles[left],
                    day17_titles[right],
                    set(),
                )

                self.assertFalse(
                    confirmed, f"{left}/{right}: shared={sorted(shared)} jac={score:.3f}"
                )

    def test_other_negative_pairs_not_confirmed(self):
        pairs = [
            (
                "citrix/fortinet",
                "Citrix Patches Six Critical NetScaler Flaws That Could Allow RCE "
                "and Authentication Bypass",
                "Critical Fortinet Flaw Allowing Unauthenticated Code Execution "
                "Under Active Exploitation",
            ),
            (
                "android/webkit",
                "Google Issues Patches for Critical Android Flaw That Could Allow "
                "RCE Without User Interaction",
                "Apple Patches 30+ iOS, macOS, Safari Flaws, Including "
                "AI-Discovered WebKit Bugs",
            ),
            (
                "metlife/sega",
                "Insurance giant MetLife discloses breach of groups benefits portals",
                "Sega newsletter data breach exposes 22 million email addresses",
            ),
            (
                "fortiweb/sap",
                "Hackers exploit critical FortiWeb flaw to create rogue admin accounts",
                "Hackers Exploit CVSS 10.0 SAP NetWeaver Flaw to Target Privileged Accounts",
            ),
        ]

        for name, first, second in pairs:
            with self.subTest(pair=name):
                confirmed, score, shared = app._confirm_llm_duplicate(
                    set(), first, second, set()
                )

                self.assertFalse(
                    confirmed, f"{name}: shared={sorted(shared)} jac={score:.3f}"
                )

    def test_common_vendor_only_not_confirmed(self):
        confirmed, score, shared = app._confirm_llm_duplicate(
            set(),
            "Microsoft Rules Out Cyberattack in Outage, Warns of Phishing Campaign",
            "Microsoft December 2026 Patch Tuesday fixes 1,541 flaws, four zero days",
            set(),
        )

        self.assertFalse(confirmed)
        self.assertEqual(shared, {"microsoft"})
        self.assertLess(score, app.LLM_CONFIRM_SIMILARITY)

    VENDOR_PRODUCT_PAIRS = {
        "microsoft": (
            "Microsoft Windows SMB Flaw Exploited in Attacks",
            "Microsoft Fixes Windows Kerberos Bug in Patch Tuesday",
        ),
        "google": (
            "Google Chrome Update Fixes Sixth Zero-Day of the Year",
            "Google Chrome Extensions Caught Stealing Browser Cookies",
        ),
        "ivanti": (
            "Ivanti Connect Secure Flaw Exploited by Chinese Hackers",
            "Ivanti Patches New Connect Secure Authentication Bypass",
        ),
        "apple": (
            "Apple iOS Update Patches Kernel Zero-Day",
            "Apple iOS Spyware Campaign Targets Journalists",
        ),
        "cisco": (
            "Cisco IOS XE Web UI Flaw Exploited",
            "Cisco IOS XE Devices Hit by New Backdoor Implant",
        ),
    }

    def _assert_vendor_product_not_confirmed(self, name):
        first, second = self.VENDOR_PRODUCT_PAIRS[name]
        confirmed, _score, shared = app._confirm_llm_duplicate(
            set(), first, second, set()
        )
        self.assertFalse(
            confirmed,
            f"подтверждена пара «{first}» / «{second}», shared={sorted(shared)}",
        )

    # Известная дыра: >=2 общих отличительных пропускают пары
    # «вендор + продукт». Частотный порог N отменён, поэтому
    # @expectedFailure с пяти тестов ниже не снимаем.

    @unittest.expectedFailure
    def test_vendor_product_microsoft(self):
        self._assert_vendor_product_not_confirmed("microsoft")

    @unittest.expectedFailure
    def test_vendor_product_google(self):
        self._assert_vendor_product_not_confirmed("google")

    @unittest.expectedFailure
    def test_vendor_product_ivanti(self):
        self._assert_vendor_product_not_confirmed("ivanti")

    @unittest.expectedFailure
    def test_vendor_product_apple(self):
        self._assert_vendor_product_not_confirmed("apple")

    @unittest.expectedFailure
    def test_vendor_product_cisco(self):
        self._assert_vendor_product_not_confirmed("cisco")


if __name__ == "__main__":
    unittest.main()
