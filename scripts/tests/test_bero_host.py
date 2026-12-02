#!/usr/bin/env python3
"""BERO HOST advent calendar check-in tests (all credentials synthetic)."""
from __future__ import annotations

import html
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import bero_host
from common import Response, env_seq
from report_fields import extract_for

COOKIE_1 = "laravel-session=V1.0FAKE_SESSION_ONE; remember_web=V1.0FAKE_REMEMBER_ONE"
COOKIE_2 = "laravel-session=V1.0FAKE_SESSION_TWO; remember_web=V1.0FAKE_REMEMBER_TWO"


def _snapshot(opened=None, name="promotion.advent.calendar"):
    return {
        "data": {"openedDoor": opened},
        "memo": {
            "id": "V1.0FAKE_WIRE_ID",
            "name": name,
            "path": "aktion/advent",
            "method": "GET",
        },
        "checksum": "V1.0FAKE_CHECKSUM",
    }


def _page_html(opened=None, today=1, today_extra="", update_uri="https://bero-host.de/livewire-ca69439e/update"):
    snapshot = html.escape(json.dumps(_snapshot(opened), separators=(",", ":")), quote=True)
    today_tag = (
        f'<div class="adv-door adv-door--today {today_extra}" '
        f'x-on:click="opening = {today}; $wire.openDoor({today})" aria-label="Tür {today}">'
        if today is not None
        else ""
    )
    return f"""<!DOCTYPE html><html><head>
<meta name="csrf-token" content="V1.0FAKE_CSRF_TOKEN_VALUE">
</head><body>
<div wire:key="lw-1-0" wire:snapshot="{snapshot}" wire:id="V1.0FAKE_WIRE_ID"
     wire:name="promotion.advent.calendar"></div>
{today_tag}
<div class="adv-door adv-door--future" disabled aria-label="Tür 2"></div>
<script data-module-url="https://bero-host.de/livewire-ca69439e"
        data-update-uri="{update_uri}"></script>
</body></html>"""


def _update_payload(opened=1, event=True):
    effects = {"returns": [None], "html": "<div></div>"}
    if event:
        effects["dispatches"] = [{"name": "advent-door-opened", "params": []}]
    return {
        "components": [
            {
                "snapshot": json.dumps(_snapshot(opened), separators=(",", ":")),
                "effects": effects,
            }
        ],
        "assets": [],
    }


def _resp(code, body="", url="https://bero-host.de/aktion/advent"):
    payload = body if isinstance(body, str) else json.dumps(body)
    return Response(code, None, payload.encode("utf-8"), url)


class FakeClient:
    def __init__(self, get_resp, post_resp=None):
        self.get_resp = get_resp
        self.post_resp = post_resp or _resp(200, _update_payload())
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append({"method": method, "url": url, **kwargs})
        if method.upper() == "GET":
            return self.get_resp
        return self.post_resp


class TestParseAdventPage(unittest.TestCase):
    def test_extracts_protocol_fields(self):
        page = bero_host.parse_advent_page(_page_html())
        self.assertEqual(page.csrf, "V1.0FAKE_CSRF_TOKEN_VALUE")
        self.assertEqual(page.today_door, 1)
        self.assertFalse(page.today_opened)
        self.assertEqual(page.update_uri, "https://bero-host.de/livewire-ca69439e/update")
        self.assertIsNone(page.snapshot_data.get("openedDoor"))
        self.assertIn('"name":"promotion.advent.calendar"', page.snapshot_raw)

    def test_no_today_door_outside_event_window(self):
        page = bero_host.parse_advent_page(_page_html(today=None))
        self.assertIsNone(page.today_door)

    def test_opened_class_detected(self):
        page = bero_host.parse_advent_page(_page_html(today_extra="adv-door--opened"))
        self.assertTrue(page.today_opened)

    def test_rejects_foreign_update_uri(self):
        with self.assertRaisesRegex(ValueError, "不在 bero-host.de"):
            bero_host.parse_advent_page(_page_html(update_uri="https://evil.example/update"))

    def test_relative_update_uri_is_resolved(self):
        page = bero_host.parse_advent_page(_page_html(update_uri="/livewire-ca69439e/update"))
        self.assertEqual(page.update_uri, "https://bero-host.de/livewire-ca69439e/update")

    def test_rejects_page_without_component(self):
        with self.assertRaisesRegex(ValueError, "未找到活动组件"):
            bero_host.parse_advent_page("<html><body>login</body></html>")


class TestCheckinAccount(unittest.TestCase):
    def test_success_posts_livewire_payload(self):
        client = FakeClient(_resp(200, _page_html()))
        ok = bero_host.checkin_account(1, 1, COOKIE_1, None, http=client)
        self.assertTrue(ok)
        self.assertEqual([c["method"] for c in client.calls], ["GET", "POST"])
        post = client.calls[1]
        self.assertEqual(post["url"], "https://bero-host.de/livewire-ca69439e/update")
        self.assertEqual(post["headers"]["X-Livewire"], "1")
        # The POST must NOT carry a hand-written Cookie header: the server
        # re-issues laravel-session on the page GET, and the client's cookie jar
        # holds those fresh values. Overriding with the stale provided cookie
        # pairs an old session with a new CSRF token and Laravel answers 419
        # ("Deine Sitzung ist abgelaufen", 2026-12-03).
        self.assertNotIn("Cookie", post["headers"], "Cookie 必须由 jar 提供，不能手写")
        payload = post["json_data"]
        self.assertEqual(payload["_token"], "V1.0FAKE_CSRF_TOKEN_VALUE")
        comp = payload["components"][0]
        self.assertEqual(comp["updates"], {})
        self.assertEqual(comp["calls"], [{"method": "openDoor", "params": [1], "metadata": {}}])
        self.assertIn('"name":"promotion.advent.calendar"', comp["snapshot"])

    def test_snapshot_opened_skips_post(self):
        client = FakeClient(_resp(200, _page_html(opened=1)))
        ok = bero_host.checkin_account(1, 1, COOKIE_1, None, http=client)
        self.assertTrue(ok)
        self.assertEqual([c["method"] for c in client.calls], ["GET"])

    def test_opened_class_skips_post(self):
        client = FakeClient(_resp(200, _page_html(today_extra="adv-door--opened")))
        self.assertTrue(bero_host.checkin_account(1, 1, COOKIE_1, None, http=client))
        self.assertEqual([c["method"] for c in client.calls], ["GET"])

    def test_no_today_door_is_success_without_post(self):
        client = FakeClient(_resp(200, _page_html(today=None)))
        self.assertTrue(bero_host.checkin_account(1, 1, COOKIE_1, None, http=client))
        self.assertEqual([c["method"] for c in client.calls], ["GET"])

    def test_page_http_error_fails(self):
        client = FakeClient(_resp(403, "denied"))
        self.assertFalse(bero_host.checkin_account(1, 1, COOKIE_1, None, http=client))

    def test_livewire_http_error_fails(self):
        client = FakeClient(_resp(200, _page_html()), _resp(500, "oops"))
        self.assertFalse(bero_host.checkin_account(1, 1, COOKIE_1, None, http=client))

    def test_unconfirmed_door_fails(self):
        client = FakeClient(_resp(200, _page_html()), _resp(200, _update_payload(opened=2)))
        self.assertFalse(bero_host.checkin_account(1, 1, COOKIE_1, None, http=client))

    def test_invalid_json_response_fails(self):
        client = FakeClient(_resp(200, _page_html()), _resp(200, "not-json"))
        self.assertFalse(bero_host.checkin_account(1, 1, COOKIE_1, None, http=client))

    def test_missing_dispatch_still_succeeds_when_state_confirms(self):
        client = FakeClient(_resp(200, _page_html()), _resp(200, _update_payload(event=False)))
        self.assertTrue(bero_host.checkin_account(1, 1, COOKIE_1, None, http=client))

    def test_multi_account_cookies_are_isolated(self):
        c1 = FakeClient(_resp(200, _page_html()))
        c2 = FakeClient(_resp(200, _page_html()))
        self.assertTrue(bero_host.checkin_account(1, 2, COOKIE_1, None, http=c1))
        self.assertTrue(bero_host.checkin_account(2, 2, COOKIE_2, None, http=c2))
        self.assertEqual(c1.calls[0]["headers"]["Cookie"], COOKIE_1)
        self.assertEqual(c2.calls[0]["headers"]["Cookie"], COOKIE_2)
        self.assertNotEqual(c1.calls[0]["headers"]["User-Agent"], c2.calls[0]["headers"]["User-Agent"])


class TestEgressResolution(unittest.TestCase):
    def test_falls_back_to_nodeseek_residential_egress(self):
        endpoint = Mock(display_name="【TW-X1】")
        def fake(task):
            return [endpoint] if task == "nodeseek" else []
        with patch.object(bero_host, "get_task_proxy_endpoints", side_effect=fake):
            self.assertIs(bero_host.resolve_egress(), endpoint)

    def test_missing_egress_fails_closed(self):
        with patch.object(bero_host, "get_task_proxy_endpoints", return_value=[]), \
             patch.dict("os.environ", {}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "未找到 BERO_HOST 代理出口"):
                bero_host.resolve_egress()

    def test_allow_direct_opt_in(self):
        with patch.object(bero_host, "get_task_proxy_endpoints", return_value=[]), \
             patch.dict("os.environ", {"BERO_HOST_ALLOW_DIRECT": "1"}, clear=True):
            self.assertIsNone(bero_host.resolve_egress())

    def test_env_seq_matches_lowercase_prefix_key(self):
        with patch.dict("os.environ", {"bero_host_COOKIE_1": COOKIE_1}, clear=True):
            self.assertEqual(env_seq("bero_host_", "COOKIE", with_index=True), [(1, COOKIE_1)])

    def test_main_rejects_accounts_beyond_cap(self):
        # MAX_ACCOUNTS cap guards the registry timeout: 20-60s stagger per
        # account must never exhaust the runner deadline mid-run.
        env = {f"bero_host_COOKIE_{i}": COOKIE_1 for i in range(1, bero_host.MAX_ACCOUNTS + 2)}
        with patch.dict("os.environ", env, clear=True):
            with self.assertRaisesRegex(RuntimeError, "超过本任务上限"):
                bero_host.main()


class TestReportFieldsBeroHost(unittest.TestCase):
    def test_accounts_badges_summary_and_errors(self):
        output = "\n".join([
            "[1/2] 👤 账号: #1",
            "🎉 已开启第 1 扇门",
            "[2/2] 👤 账号: #2",
            "❌ 签到失败：Livewire HTTP 500",
            "成功 1/2",
        ])
        res = extract_for("bero_host.py", output)
        self.assertEqual(res["summary"], "成功 1/2")
        self.assertTrue(any("已开启第 1 扇门" in line for line in res["lines"]))
        self.assertTrue(any("❌" in line for line in res["fail_lines"]))
        self.assertTrue(any(badge == ("reward", "开启第 1 扇门") for badge in res["badges"]))

    def test_already_and_no_door_lines(self):
        output = "\n".join([
            "[1/2] 👤 账号: #1",
            "✅ 今日已开启第 1 扇门",
            "[2/2] 👤 账号: #2",
            "✅ 今日无门（活动未开始或已结束）",
            "成功 2/2",
        ])
        res = extract_for("bero_host.py", output)
        joined = " | ".join(res["lines"])
        self.assertIn("今日已开", joined)
        self.assertIn("今日无门", joined)
        self.assertEqual(res["fail_lines"], [])


if __name__ == "__main__":
    unittest.main()
