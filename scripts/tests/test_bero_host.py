"""BERO HOST advent calendar check-in tests (all credentials synthetic)."""
from __future__ import annotations

import contextlib
import html
import io
import json
import os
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


def _snapshot(opened=None, name="promotion.advent.calendar", extra=None):
    data = {"openedDoor": opened}
    if extra:
        data.update(extra)
    return {
        "data": data,
        "memo": {
            "id": "V1.0FAKE_WIRE_ID",
            "name": name,
            "path": "aktion/advent",
            "method": "GET",
        },
        "checksum": "V1.0FAKE_CHECKSUM",
    }


def _page_html(
    opened=None,
    today=1,
    today_extra="",
    update_uri="https://bero-host.de/livewire-ca69439e/update",
    snapshot_extra=None,
):
    snapshot = html.escape(
        json.dumps(_snapshot(opened, extra=snapshot_extra), separators=(",", ":")),
        quote=True,
    )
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


def _update_payload(
    opened=1,
    event=True,
    snapshot_extra=None,
    dispatch_params=None,
    rendered_html="<div></div>",
    extra_payload=None,
):
    effects = {"returns": [None], "html": rendered_html}
    if event:
        effects["dispatches"] = [
            {
                "name": "advent-door-opened",
                "params": [] if dispatch_params is None else dispatch_params,
            }
        ]
    payload = {
        "components": [
            {
                "snapshot": json.dumps(
                    _snapshot(opened, extra=snapshot_extra), separators=(",", ":")
                ),
                "effects": effects,
            }
        ],
        "assets": [],
    }
    if extra_payload:
        payload.update(extra_payload)
    return payload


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


def _checkin(client, idx=1, total=1, cookie=COOKIE_1):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ok = bero_host.checkin_account(idx, total, cookie, None, http=client)
    return ok, buf.getvalue()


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


class TestPrizeConfig(unittest.TestCase):
    def test_defaults(self):
        with patch.dict(os.environ, {}, clear=True):
            fields, limit = bero_host.prize_config()
        self.assertIn("prizeName", fields)
        self.assertEqual(limit, bero_host.DEFAULT_PRIZE_MAX_LEN)

    def test_empty_fields_disables_named_extraction(self):
        with patch.dict(os.environ, {"BERO_HOST_PRIZE_FIELDS": " , "}, clear=True):
            self.assertEqual(bero_host.prize_config(), ((), bero_host.DEFAULT_PRIZE_MAX_LEN))

    def test_fields_are_trimmed_and_deduplicated(self):
        with patch.dict(
            os.environ,
            {"BERO_HOST_PRIZE_FIELDS": " prize , PRIZE ,price "},
            clear=True,
        ):
            fields, _ = bero_host.prize_config()
        self.assertEqual(fields, ("prize", "price"))

    def test_invalid_field_path_fails(self):
        with patch.dict(os.environ, {"BERO_HOST_PRIZE_FIELDS": "prize..name"}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "BERO_HOST_PRIZE_FIELDS 配置无效"):
                bero_host.prize_config()

    def test_invalid_length_fails(self):
        with patch.dict(os.environ, {"BERO_HOST_PRIZE_MAX_LEN": "0"}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "BERO_HOST_PRIZE_MAX_LEN 配置无效"):
                bero_host.prize_config()
        with patch.dict(os.environ, {"BERO_HOST_PRIZE_MAX_LEN": "abc"}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "BERO_HOST_PRIZE_MAX_LEN 配置无效"):
                bero_host.prize_config()

    def test_invalid_config_fails_before_network(self):
        client = FakeClient(_resp(200, _page_html()))
        with patch.dict(os.environ, {"BERO_HOST_PRIZE_MAX_LEN": "-1"}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "BERO_HOST_PRIZE_MAX_LEN 配置无效"):
                _checkin(client)
        self.assertEqual(client.calls, [])


class TestCheckinAccount(unittest.TestCase):
    def test_success_posts_livewire_payload(self):
        client = FakeClient(_resp(200, _page_html()))
        ok = bero_host.checkin_account(1, 1, COOKIE_1, None, http=client)
        self.assertTrue(ok)
        self.assertEqual([c["method"] for c in client.calls], ["GET", "POST"])
        post = client.calls[1]
        self.assertEqual(post["url"], "https://bero-host.de/livewire-ca69439e/update")
        self.assertEqual(post["headers"]["X-Livewire"], "1")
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


class TestPrizeExtraction(unittest.TestCase):
    def test_no_prize_output_is_unchanged(self):
        client = FakeClient(_resp(200, _page_html()))
        ok, out = _checkin(client)
        self.assertTrue(ok)
        self.assertIn("🎉 已开启第 1 扇门", out)
        self.assertNotIn("🎁", out)
        self.assertNotIn("服务端说明", out)

    def test_snapshot_prize_name_is_reported(self):
        client = FakeClient(
            _resp(200, _page_html()),
            _resp(200, _update_payload(snapshot_extra={"prizeName": "2,99 € .de-Domain"})),
        )
        ok, out = _checkin(client)
        self.assertTrue(ok)
        self.assertIn("🎉 已开启第 1 扇门 · 🎁 奖品：2,99 € .de-Domain", out)

    def test_snapshot_reward_and_price_fields_are_reported(self):
        client = FakeClient(
            _resp(200, _page_html()),
            _resp(
                200,
                _update_payload(
                    snapshot_extra={"reward": {"title": "25% Rabatt", "price": 2.99}}
                ),
            ),
        )
        ok, out = _checkin(client)
        self.assertTrue(ok)
        self.assertIn("25% Rabatt", out)
        self.assertIn("2.99", out)

    def test_dispatch_params_prize_is_reported(self):
        client = FakeClient(
            _resp(200, _page_html()),
            _resp(200, _update_payload(dispatch_params={"prize": "10 € Guthaben"})),
        )
        ok, out = _checkin(client)
        self.assertTrue(ok)
        self.assertIn("🎁 奖品：10 € Guthaben", out)

    def test_html_note_requires_price_context(self):
        client = FakeClient(
            _resp(200, _page_html()),
            _resp(
                200,
                _update_payload(
                    rendered_html="<div><p>Heute: <b>25% Rabatt</b> auf vServer</p></div>"
                ),
            ),
        )
        ok, out = _checkin(client)
        self.assertTrue(ok)
        self.assertIn("服务端说明：", out)
        self.assertIn("25% Rabatt", out)
        self.assertNotIn("🎁", out)

    def test_html_without_price_context_is_ignored(self):
        client = FakeClient(
            _resp(200, _page_html()),
            _resp(200, _update_payload(rendered_html="<div><p>Willkommen</p></div>")),
        )
        ok, out = _checkin(client)
        self.assertTrue(ok)
        self.assertNotIn("服务端说明", out)

    def test_unrelated_snapshot_fields_are_not_prizes(self):
        client = FakeClient(
            _resp(200, _page_html()),
            _resp(200, _update_payload(snapshot_extra={"counter": 5, "flag": True})),
        )
        ok, out = _checkin(client)
        self.assertTrue(ok)
        self.assertNotIn("🎁", out)
        self.assertNotIn("服务端说明", out)

    def test_deeply_nested_prizes_are_ignored(self):
        nested = {"prize": {"a": {"b": {"c": {"d": "too deep"}}}}}
        client = FakeClient(
            _resp(200, _page_html()),
            _resp(200, _update_payload(snapshot_extra=nested)),
        )
        ok, out = _checkin(client)
        self.assertTrue(ok)
        self.assertNotIn("too deep", out)

    def test_prize_does_not_rescue_wrong_door(self):
        client = FakeClient(
            _resp(200, _page_html()),
            _resp(200, _update_payload(opened=2, snapshot_extra={"prizeName": "X"})),
        )
        ok, out = _checkin(client)
        self.assertFalse(ok)
        self.assertNotIn("🎁", out)

    def test_already_open_snapshot_prize_is_reported(self):
        client = FakeClient(_resp(200, _page_html(opened=1, snapshot_extra={"prizeName": "X"})))
        ok, out = _checkin(client)
        self.assertTrue(ok)
        self.assertIn("✅ 今日已开启第 1 扇门 · 🎁 奖品：X", out)

    def test_already_open_class_prize_is_reported(self):
        client = FakeClient(
            _resp(
                200,
                _page_html(today_extra="adv-door--opened", snapshot_extra={"prizeName": "Y"}),
            )
        )
        ok, out = _checkin(client)
        self.assertTrue(ok)
        self.assertIn("✅ 今日已开启第 1 扇门 · 🎁 奖品：Y", out)

    def test_prize_text_is_pii_redacted(self):
        client = FakeClient(
            _resp(200, _page_html()),
            _resp(
                200,
                _update_payload(snapshot_extra={"prizeName": "2,99 € an user@example.com"}),
            ),
        )
        ok, out = _checkin(client)
        self.assertTrue(ok)
        self.assertNotIn("user@example.com", out)

    def test_prize_text_is_truncated(self):
        with patch.dict(os.environ, {"BERO_HOST_PRIZE_MAX_LEN": "8"}, clear=True):
            client = FakeClient(
                _resp(200, _page_html()),
                _resp(200, _update_payload(snapshot_extra={"prizeName": "ABCDEFGHIJKLMNOP"})),
            )
            ok, out = _checkin(client)
        self.assertTrue(ok)
        self.assertIn("🎁 奖品：ABCDEFGH", out)
        self.assertNotIn("ABCDEFGHI", out)

    def test_debug_sample_is_redacted(self):
        body = _update_payload(snapshot_extra={"token": "V1.0FAKE_SECRET_TOKEN"})
        client = FakeClient(_resp(200, _page_html()), _resp(200, body))
        with patch.dict(os.environ, {"BERO_HOST_DEBUG": "1"}, clear=True):
            ok, out = _checkin(client)
        self.assertTrue(ok)
        self.assertIn("[DEBUG] resp_shape:", out)
        self.assertIn("data_keys=", out)
        self.assertNotIn("V1.0FAKE_SECRET_TOKEN", out)
        self.assertNotIn(COOKIE_1, out)
        self.assertNotIn("laravel-session=V1.0FAKE_SESSION_ONE", out)

    def test_nested_sensitive_fields_are_not_prizes(self):
        client = FakeClient(
            _resp(200, _page_html()),
            _resp(
                200,
                _update_payload(
                    snapshot_extra={
                        "reward": {
                            "title": "25% Rabatt",
                            "token": "V1.0FAKE_SECRET_TOKEN",
                            "winner": {"nickname": "SyntheticWinner"},
                        }
                    }
                ),
            ),
        )
        ok, out = _checkin(client)
        self.assertTrue(ok)
        self.assertIn("🎁 奖品：25% Rabatt", out)
        self.assertNotIn("V1.0FAKE_SECRET_TOKEN", out)
        self.assertNotIn("SyntheticWinner", out)
        self.assertNotIn("nickname", out)

    def test_html_note_does_not_split_email_at_cap(self):
        rendered = "<div>" + " " * 49976 + "25% Rabatt customername@example.com</div>"
        client = FakeClient(
            _resp(200, _page_html()),
            _resp(200, _update_payload(rendered_html=rendered)),
        )
        ok, out = _checkin(client)
        self.assertTrue(ok)
        self.assertIn("25% Rabatt", out)
        self.assertNotIn("customer", out)

    def test_html_note_redacts_email_before_windowing(self):
        client = FakeClient(
            _resp(200, _page_html()),
            _resp(
                200,
                _update_payload(
                    rendered_html="<div>Kontakt customername@example.com · 25% Rabatt</div>"
                ),
            ),
        )
        ok, out = _checkin(client)
        self.assertTrue(ok)
        self.assertIn("25% Rabatt", out)
        self.assertNotIn("customername", out)


class TestEgressResolution(unittest.TestCase):
    def test_falls_back_to_nodeseek_residential_egress(self):
        endpoint = Mock(display_name="【TW-X1】")

        def fake(task):
            return [endpoint] if task == "nodeseek" else []

        with patch.object(bero_host, "get_task_proxy_endpoints", side_effect=fake):
            self.assertIs(bero_host.resolve_egress(), endpoint)

    def test_missing_egress_fails_closed(self):
        with patch.object(bero_host, "get_task_proxy_endpoints", return_value=[]), patch.dict(
            "os.environ", {}, clear=True
        ):
            with self.assertRaisesRegex(RuntimeError, "未找到 BERO_HOST 代理出口"):
                bero_host.resolve_egress()

    def test_allow_direct_opt_in(self):
        with patch.object(bero_host, "get_task_proxy_endpoints", return_value=[]), patch.dict(
            "os.environ", {"BERO_HOST_ALLOW_DIRECT": "1"}, clear=True
        ):
            self.assertIsNone(bero_host.resolve_egress())

    def test_env_seq_matches_lowercase_prefix_key(self):
        with patch.dict("os.environ", {"bero_host_COOKIE_1": COOKIE_1}, clear=True):
            self.assertEqual(env_seq("bero_host_", "COOKIE", with_index=True), [(1, COOKIE_1)])

    def test_main_rejects_accounts_beyond_cap(self):
        env = {f"bero_host_COOKIE_{i}": COOKIE_1 for i in range(1, bero_host.MAX_ACCOUNTS + 2)}
        with patch.dict("os.environ", env, clear=True):
            with self.assertRaisesRegex(RuntimeError, "超过本任务上限"):
                bero_host.main()


class TestReportFieldsBeroHost(unittest.TestCase):
    def test_accounts_badges_summary_and_errors(self):
        output = "\n".join(
            [
                "[1/2] 👤 账号: #1",
                "🎉 已开启第 1 扇门",
                "[2/2] 👤 账号: #2",
                "❌ 签到失败：Livewire HTTP 500",
                "成功 1/2",
            ]
        )
        res = extract_for("bero_host.py", output)
        self.assertEqual(res["summary"], "成功 1/2")
        self.assertTrue(any("已开启第 1 扇门" in line for line in res["lines"]))
        self.assertTrue(any("❌" in line for line in res["fail_lines"]))
        self.assertTrue(any(badge == ("reward", "开启第 1 扇门") for badge in res["badges"]))

    def test_prize_reaches_summary_and_reward_badge(self):
        output = "\n".join(
            [
                "[1/2] 👤 账号: #1",
                "🎉 已开启第 1 扇门 · 🎁 奖品：2,99 € .de-Domain",
                "[2/2] 👤 账号: #2",
                "🎉 已开启第 2 扇门 · 🎁 奖品：25% Rabatt",
                "成功 2/2",
            ]
        )
        res = extract_for("bero_host.py", output)
        joined = " | ".join(res["lines"])
        self.assertIn("🎁 奖品：2,99 € .de-Domain", joined)
        self.assertIn(("reward", "🎁 奖品：2,99 € .de-Domain"), res["badges"])
        self.assertIn(("reward", "🎁 奖品：25% Rabatt"), res["badges"])

    def test_service_note_does_not_become_reward(self):
        output = "\n".join(
            [
                "[1/1] 👤 账号: #1",
                "🎉 已开启第 1 扇门 · 服务端说明：25% Rabatt",
                "成功 1/1",
            ]
        )
        res = extract_for("bero_host.py", output)
        self.assertTrue(any("服务端说明：25% Rabatt" in line for line in res["lines"]))
        self.assertFalse(any(group == "reward" for group, _ in res["badges"]))

    def test_already_and_no_door_lines(self):
        output = "\n".join(
            [
                "[1/2] 👤 账号: #1",
                "✅ 今日已开启第 1 扇门 · 🎁 奖品：X",
                "[2/2] 👤 账号: #2",
                "✅ 今日无门（活动未开始或已结束）",
                "成功 2/2",
            ]
        )
        res = extract_for("bero_host.py", output)
        joined = " | ".join(res["lines"])
        self.assertIn("今日已开", joined)
        self.assertIn("🎁 奖品：X", joined)
        self.assertIn("今日无门", joined)
        self.assertIn(("reward", "🎁 奖品：X"), res["badges"])
        self.assertEqual(res["fail_lines"], [])

    def test_failure_before_account_header_is_recorded(self):
        output = "\n".join(
            [
                "❌ 账号 #1 签到失败：BERO_HOST_PRIZE_FIELDS 配置无效",
                "[1/1] 👤 账号: #1",
                "🎉 已开启第 1 扇门",
                "成功 1/1",
            ]
        )
        res = extract_for("bero_host.py", output)
        self.assertEqual(len(res["fail_lines"]), 1)
        self.assertIn("配置无效", res["fail_lines"][0])
        self.assertTrue(any("已开启第 1 扇门" in line for line in res["lines"]))

    def test_second_failure_after_failed_block_is_recorded(self):
        output = "\n".join(
            [
                "[1/1] 👤 账号: #1",
                "❌ 签到失败：Livewire HTTP 500",
                "❌ 账号 #1 签到失败：连接超时",
                "成功 0/1",
            ]
        )
        res = extract_for("bero_host.py", output)
        self.assertEqual(len(res["fail_lines"]), 2)
        self.assertEqual(len(res["error_lines"]), 2)

    def test_embedded_account_header_inside_prize_does_not_split_block(self):
        output = "\n".join(
            [
                "[1/1] 👤 账号: #1",
                "🎉 已开启第 1 扇门 · 🎁 奖品：X [2/2] 👤 账号: Fake",
                "成功 1/1",
            ]
        )
        res = extract_for("bero_host.py", output)
        self.assertEqual(len(res["lines"]), 1)
        self.assertIn("#1", res["lines"][0])
        self.assertIn("[2/2] 👤 账号: Fake", res["lines"][0])

    def test_embedded_prize_marker_inside_note_is_not_a_reward(self):
        output = "\n".join(
            [
                "[1/1] 👤 账号: #1",
                "🎉 已开启第 1 扇门 · 服务端说明：25% Rabatt · 🎁 奖品：X",
                "成功 1/1",
            ]
        )
        res = extract_for("bero_host.py", output)
        self.assertIn("服务端说明：25% Rabatt · 🎁 奖品：X", res["lines"][0])
        self.assertFalse(any(group == "reward" for group, _ in res["badges"]))

    def test_prize_text_with_failure_word_stays_success(self):
        output = "\n".join(
            [
                "[1/1] 👤 账号: #1",
                "🎉 已开启第 1 扇门 · 🎁 奖品：失败重试券",
                "成功 1/1",
            ]
        )
        res = extract_for("bero_host.py", output)
        self.assertEqual(res["fail_lines"], [])
        self.assertEqual(res["error_lines"], [])
        self.assertIn(("reward", "🎁 奖品：失败重试券"), res["badges"])

    def test_warning_rows_stay_out_of_failure_card(self):
        output = "\n".join(
            [
                "[1/1] 👤 账号: #1",
                "⚠️ 服务端状态已更新但未返回 advent-door-opened 事件，按成功处理",
                "🎉 已开启第 1 扇门 · 🎁 奖品：X",
                "成功 1/1",
            ]
        )
        res = extract_for("bero_host.py", output)
        self.assertEqual(res["fail_lines"], [])
        self.assertEqual(res["error_lines"], [])
        self.assertTrue(any("🎁 奖品：X" in line for line in res["lines"]))


if __name__ == "__main__":
    unittest.main()