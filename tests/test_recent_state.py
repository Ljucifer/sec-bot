"""Тесты сохранения recent-памяти между перезапусками."""

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import app


def make_item(index, title=None):
    return {
        "title": title or f"News #{index}",
        "link": f"https://e.com/{index}",
        "summary": f"Summary {index}",
        "published": "2026-11-01T00:00:00+00:00",
        "is_kev": False,
        "key": f"https://e.com/{index}",
    }


class RecentStateTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.original = {
            "RECENT_STATE_FILE": app.RECENT_STATE_FILE,
            "SEEN_URLS_FILE": app.SEEN_URLS_FILE,
            "DRY_RUN": app.DRY_RUN,
            "MESSAGE_PAUSE_SECONDS": app.MESSAGE_PAUSE_SECONDS,
            "_recent_titles": app._recent_titles,
            "_recent_stories": app._recent_stories,
        }
        app.RECENT_STATE_FILE = str(Path(self.temp_dir.name) / "recent.json")
        app.SEEN_URLS_FILE = str(Path(self.temp_dir.name) / "seen_urls.json")
        app.DRY_RUN = False
        app.MESSAGE_PAUSE_SECONDS = 0
        app._recent_titles = []
        app._recent_stories = []

    def tearDown(self):
        for name, value in self.original.items():
            setattr(app, name, value)

    def _write_state(self, payload: object) -> None:
        Path(app.RECENT_STATE_FILE).write_text(
            json.dumps(payload, ensure_ascii=False),
            encoding="utf-8",
        )

    def test_restart_restores_memory_and_filters_repeat(self):
        title = "Critical FortiWeb flaw CVE-2026-4444"
        item = make_item(0, title=title)
        app.remember_titles([item])
        app.remember_story(item)
        app.save_recent_state()

        raw = json.loads(Path(app.RECENT_STATE_FILE).read_text(encoding="utf-8"))
        self.assertEqual(raw["version"], 1)
        self.assertEqual(set(raw["titles"][0]), {"ts", "title", "cves", "key"})
        self.assertEqual(set(raw["stories"][0]), {"ts", "title", "cves"})
        self.assertNotIn("words", raw["stories"][0])
        self.assertNotIn("advisory", raw["stories"][0])

        app._recent_titles = []
        app._recent_stories = []
        app.load_recent_state()

        self.assertEqual(app.recent_titles_snapshot(), [title])
        self.assertEqual(
            app._recent_stories[0]["words"],
            app._story_words(title),
        )
        self.assertEqual(
            app._recent_stories[0]["advisory"],
            app._is_advisory_title(title),
        )

        repeat = make_item(1, title=title)
        fresh, duplicates, _ = app.partition_story_duplicates(
            [repeat], persist=False
        )
        self.assertEqual(fresh, [])
        self.assertEqual(len(duplicates), 1)

    def test_expired_entries_are_pruned_on_load(self):
        now = time.time()
        self._write_state(
            {
                "version": 1,
                "titles": [
                    {
                        "ts": now - app.RECENT_TITLES_TTL - 10,
                        "title": "Old title",
                        "cves": [],
                        "key": "old-key",
                    }
                ],
                "stories": [
                    {
                        "ts": now - app.STORY_TTL_SECONDS - 10,
                        "title": "Old story",
                        "cves": [],
                    }
                ],
            }
        )

        app.load_recent_state()

        self.assertEqual(app._recent_titles, [])
        self.assertEqual(app._recent_stories, [])

    def test_missing_file_starts_with_empty_memory(self):
        app.load_recent_state()

        self.assertEqual(app._recent_titles, [])
        self.assertEqual(app._recent_stories, [])
        self.assertFalse(Path(app.RECENT_STATE_FILE + ".bad").exists())

    def test_broken_file_is_quarantined(self):
        Path(app.RECENT_STATE_FILE).write_text("{broken", encoding="utf-8")

        app.load_recent_state()

        self.assertEqual(app._recent_titles, [])
        self.assertEqual(app._recent_stories, [])
        self.assertFalse(Path(app.RECENT_STATE_FILE).exists())
        self.assertEqual(
            Path(app.RECENT_STATE_FILE + ".bad").read_text(encoding="utf-8"),
            "{broken",
        )

    def test_failed_message_is_not_written_to_state(self):
        ok_item = make_item(0)
        bad_item = make_item(1)
        seen = app.SeenStore()

        def fake_send(token, chat_id, text):
            if text == "bad":
                raise RuntimeError("telegram is down")

        with mock.patch.object(app, "send_telegram_message", fake_send):
            messages, delivered = app.deliver_batches(
                [("ok", [ok_item]), ("bad", [bad_item])],
                "t",
                "c",
                seen,
            )

        self.assertEqual((messages, delivered), (1, 1))
        self.assertEqual(seen.order, [ok_item["key"]])
        self.assertEqual([item["title"] for item in app._recent_titles], [ok_item["title"]])
        raw = json.loads(Path(app.RECENT_STATE_FILE).read_text(encoding="utf-8"))
        self.assertEqual([item["title"] for item in raw["titles"]], [ok_item["title"]])
        self.assertEqual(
            [item["title"] for item in raw["stories"]],
            [ok_item["title"]],
        )

    def test_write_error_does_not_break_delivery(self):
        item = make_item(0)
        seen = app.SeenStore()

        with mock.patch.object(app, "send_telegram_message", lambda *args: None):
            with mock.patch.object(
                app.os, "replace", side_effect=OSError("disk is full")
            ):
                messages, delivered = app.deliver_batches(
                    [("ok", [item])],
                    "t",
                    "c",
                    seen,
                )

        self.assertEqual((messages, delivered), (1, 1))
        self.assertEqual(seen.order, [item["key"]])
        self.assertEqual([entry["title"] for entry in app._recent_titles], [item["title"]])

    def test_dry_run_does_not_write_state(self):
        app.DRY_RUN = True
        item = make_item(0)
        seen = app.SeenStore()

        with mock.patch.object(
            app, "send_telegram_message", side_effect=AssertionError("must not send")
        ):
            messages, delivered = app.deliver_batches(
                [("x", [item])],
                "t",
                "c",
                seen,
            )

        self.assertEqual((messages, delivered), (1, 0))
        self.assertEqual(seen.order, [])
        self.assertEqual(app._recent_titles, [])
        self.assertFalse(Path(app.RECENT_STATE_FILE).exists())

        app.remember_titles([item])
        app.save_recent_state()
        self.assertFalse(Path(app.RECENT_STATE_FILE).exists())
