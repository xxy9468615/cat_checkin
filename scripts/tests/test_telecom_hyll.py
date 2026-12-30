#!/usr/bin/env python3
"""China Telecom Haoyun Lianlian wheel (hyll) unit tests.

All credentials and server payloads are synthetic (V1.0FAKE prefix) per H2 and rule 9a(5).
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import telecom
from common import Response
from report_fields import extract_for

# DES3(KEY_3DES, IV_3DES, pad(b"V1.0FAKETICKET")).hex(), shared with nstars tests.
_FAKE_TICKET_HEX = "ef000f678df87bf4f839819b6ae88d1b"
_DAY = "2026-12-30"
_PHONE = "18912345678"


def _json(payload, code=200, headers=None):
    return Response(code, {"Content-Type": "application/json", **(headers or {})},
                    json.dumps(payload, ensure_ascii=False).encode(), "https://wapmas.189.cn")


def _pages_ok(**overrides):
    body = {
        "code": "1",
        "isLogin": "true",
        "activityId": telecom.HYLL_ACTIVITY_ID,
        "currentTime": f"{_DAY} 10:00:00",
        "components": {"text": "好运连连大转盘 单次需消耗10金豆 每日可参与3次 2026年12月31日"},
    }
    body.update(overrides)
    return body


class FakeHttp:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []
        self.jar = []
        self.impersonate = ""

    def request(self, method, url, *, headers=None, data=None, json_data=None,
                form=None, timeout=60, **kwargs):
        self.calls.append({
            "method": method, "url": url, "headers": dict(headers or {}),
            "data": data, "json_data": json_data, "kwargs": dict(kwargs),
        })
        for needle, handler in self.routes:
            if needle in url:
                return handler(method, url, headers or {}, data, json_data, kwargs)
        return Response(404, {}, b"{}", url)


def _routes(*, pages=None, phone=None, remaining=None, balance=None, draw=None):
    """Build FakeHttp routes with success defaults and optional override payloads."""
    pages = pages if pages is not None else _pages_ok()
    phone = phone if phone is not None else {"code": 1, "msg": "成功", "data": "189****5678"}
    draw_responses = list(draw or [])
    rem_responses = list(remaining or [])
    bal_responses = list(balance or [])

    def getsingle(method, url, headers, data, json_data, kwargs):
        return Response(200, {}, f"<ResultCode>0000</ResultCode><Ticket>{_FAKE_TICKET_HEX}</Ticket>".encode(), url)

    def pages_handler(method, url, headers, data, json_data, kwargs):
        payload = pages(method, url, headers) if callable(pages) else pages
        if isinstance(payload, Response):
            return payload
        resp = _json(payload, headers={"Set-Cookie": "SESSION=V1.0FAKESESSION; Path=/mas-pub-web; HttpOnly"})
        return resp

    def phone_handler(method, url, headers, data, json_data, kwargs):
        payload = phone(method, url, headers) if callable(phone) else phone
        return _json(payload)

    def next_handler(bucket, default):
        def handler(method, url, headers, data, json_data, kwargs):
            item = bucket.pop(0) if bucket else default
            if isinstance(item, Response):
                return item
            payload = item(method, url, headers) if callable(item) else item
            return _json(payload)
        return handler

    return [
        ("clientXML", getsingle),
        ("setRedisPagesJson", pages_handler),
        ("getUserPhone", phone_handler),
        ("prizeRemainingTimes", next_handler(rem_responses, {"msg": "success", "code": "1", "data": "0"})),
        ("queryType=goldenBeans", next_handler(bal_responses, {"code": 1, "msg": "成功", "data": "0"})),
        ("lotteryActivity/lottery", next_handler(
            draw_responses, {"code": "1", "data": {"goodsName": "1.66元话费"}})),
    ]


def _account(phone=_PHONE, token="V1.0FAKETOKEN"):
    return telecom.TelecomAccount(
        index=1, phone=phone, app_token=token, uid="1000000001",
        target_id="fake0000", sign="", password="")


def _store_patch(testcase, store, *, confirmed=True, events=None):
    """Patch Hyll Redis state, lock and clock to an in-memory store."""
    account_key = _PHONE
    redis_key, _state_file = telecom._hyll_state_keys(account_key, _DAY)

    def fake_load(key):
        return True, json.loads(json.dumps(store.get(key, {})))

    def fake_save(key, state_file, state):
        if events is not None:
            events.append(("save", key, json.loads(json.dumps(state))))
        if confirmed:
            store[key] = json.loads(json.dumps(state))
        return True, confirmed

    def _fake_cas(command):
        # command == ["EVAL", script, "2", lock_key, redis_key, owner, payload, ttl]
        payload = json.loads(command[6])
        if events is not None:
            events.append(("save", command[4], payload))
        if confirmed:
            store[command[4]] = payload
            # local mirror write is best-effort in production; skip in tests
            return True, {"result": 1}
        return True, {"result": 0}

    stack = contextlib.ExitStack()
    stack.enter_context(patch.object(telecom, "_hyll_today", return_value=_DAY))
    stack.enter_context(patch.object(telecom, "HYLL_QUERY_ONLY", False))
    stack.enter_context(patch.object(telecom, "HYLL_DRAW_INTERVAL_SECONDS", 0.0))
    stack.enter_context(patch.object(telecom, "_hyll_redis_configured", return_value=True))
    stack.enter_context(patch.object(telecom, "_hyll_lock_acquire", return_value=("acquired", "owner1")))
    stack.enter_context(patch.object(telecom, "_hyll_lock_release"))
    stack.enter_context(patch.object(telecom, "_hyll_lock_owned", return_value=True))
    stack.enter_context(patch.object(telecom, "load_kv_state_strict_remote", side_effect=fake_load))
    stack.enter_context(patch.object(telecom, "save_kv_state", side_effect=fake_save))
    stack.enter_context(patch.object(telecom, "upstash_redis_command", side_effect=lambda command: _fake_cas(command)))
    stack.enter_context(patch.object(telecom, "load_kv_state", return_value={}))
    return stack, redis_key


class HyllLoginTests(unittest.TestCase):
    def test_prepare_auth_chain_harvests_session_cookie(self):
        http = FakeHttp(_routes())
        client = telecom.TelecomClient(_account(), http)
        with patch.object(telecom, "_hyll_today", return_value=_DAY), \
             patch.object(telecom, "load_kv_state", return_value={}), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.assertTrue(client.hyll_prepare_auth())
        self.assertEqual(client._hyll_ticket, "V1.0FAKETICKET")
        self.assertEqual(client._hyll_session, "V1.0FAKESESSION")
        hosts = [u.split("/")[2] for c in http.calls for u in [c["url"]]]
        self.assertTrue(all(h in ("appgologinsz.189.cn", "wapmas.189.cn") for h in hosts))
        self.assertFalse(any("iepose" in u or "lcmovie" in u for c in http.calls for u in [c["url"]]))
        # getSingle XML uses the same skeleton as nstars and posts the app token.
        xml = next(c["data"] for c in http.calls if "clientXML" in c["url"])
        self.assertTrue(xml.startswith("<Request>"))
        self.assertIn("<Token>V1.0FAKETOKEN</Token>", xml)
        self.assertIn("<TargetId>fake0000</TargetId>", xml)
        # Every wapmas call after setRedisPagesJson carries ticket + SESSION cookie.
        wap_calls = [c for c in http.calls if "wapmas.189.cn" in c["url"]]
        self.assertEqual(len(wap_calls), 2)
        self.assertTrue(all(c["headers"].get("ticket") == "V1.0FAKETICKET" for c in wap_calls))
        for c in wap_calls[1:]:
            self.assertEqual(c["headers"].get("Cookie"), "SESSION=V1.0FAKESESSION")

    def test_get_single_xml_url_targets_activity_page(self):
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome")
        xml = telecom._build_hyll_getsingle_xml("V1.0FAKETOKEN", "1000000001", "fake0000", "20261230100000")
        import re
        from Crypto.Cipher import DES3
        from Crypto.Util.Padding import unpad
        enc = re.search(r"<Url>(.*?)</Url>", xml).group(1)
        plain = unpad(DES3.new(telecom.KEY_3DES, DES3.MODE_CBC, telecom.IV_3DES).decrypt(bytes.fromhex(enc)), 8)
        self.assertEqual(plain.decode(), telecom.HYLL_TICKET_TARGET_URL)
        self.assertTrue(plain.decode().endswith("&ticket=$ticket$&isshare=0"))
        self.assertIn("<UserLoginName>1000000001;</UserLoginName>", xml)

    def test_auth_validation_failures_stop_before_draw(self):
        cases = [
            ("wrong_activity_id", {"pages": _pages_ok(activityId="ACTIVITY_OTHER")}, "活动 ID"),
            ("not_login", {"pages": _pages_ok(isLogin="false")}, "活动登录态"),
            ("wrong_date", {"pages": _pages_ok(currentTime="2026-12-29 10:00:00")}, "日期"),
            ("wrong_rules", {"pages": {**_pages_ok(), "components": {"text": "旧活动"}}}, "活动规则"),
            ("wrong_phone", {"phone": {"code": 1, "msg": "成功", "data": "189****0000"}}, "号码"),
        ]
        for name, kwargs, expected in cases:
            with self.subTest(case=name):
                http = FakeHttp(_routes(**kwargs))
                client = telecom.TelecomClient(_account(), http)
                with patch.object(telecom, "_hyll_today", return_value=_DAY), \
                     patch.object(telecom, "load_kv_state", return_value={}), \
                     patch("sys.stdout", new_callable=io.StringIO):
                    ok = client.hyll_prepare_auth()
                self.assertFalse(ok)
                self.assertIn(expected, client._hyll_error)
                self.assertFalse(any("lotteryActivity/lottery" in c["url"] for c in http.calls))

    def test_missing_token_fails_without_network(self):
        http = FakeHttp(_routes())
        client = telecom.TelecomClient(_account(token=""), http)
        with patch.object(telecom, "_hyll_today", return_value=_DAY), \
             patch.object(telecom, "load_kv_state", return_value={}):
            self.assertFalse(client.hyll_prepare_auth())
        self.assertEqual(http.calls, [])
        self.assertIn("Token", client._hyll_error)

    def test_transport_failure_marks_retryable_except_401(self):
        def fail(method, url, headers, data, json_data, kwargs):
            return Response(-1, {}, b"", url)
        http = FakeHttp([("clientXML", fail)])
        client = telecom.TelecomClient(_account(), http)
        with patch.object(telecom, "load_kv_state", return_value={}):
            self.assertFalse(client.hyll_prepare_auth())
        self.assertTrue(client._hyll_transport_failure)

        client2 = telecom.TelecomClient(_account(), FakeHttp([]))
        client2._hyll_ticket = "V1.0FAKETICKET"
        resp401 = Response(401, {}, b"", "https://wapmas.189.cn")
        with patch.object(client2.http, "request", return_value=resp401):
            ok, _body, code, _msg, transport = client2.hyll_call("/component/getUserPhone")
        self.assertFalse(ok)
        self.assertEqual(code, "HTTP401")
        self.assertFalse(transport)

    def test_hyll_call_rejects_unlisted_path(self):
        http = FakeHttp(_routes())
        client = telecom.TelecomClient(_account(), http)
        ok, _body, code, _msg, transport = client.hyll_call("/lotteryActivity/unknown")
        self.assertFalse(ok)
        self.assertEqual(code, "ENDPOINT")
        self.assertFalse(transport)
        self.assertEqual(http.calls, [])

    def test_hyll_int_rejects_non_integer_and_out_of_range(self):
        self.assertEqual(telecom._hyll_int("3", "剩余次数", 3), 3)
        self.assertEqual(telecom._hyll_int(0, "剩余次数", 3), 0)
        for bad in (True, 3.0, -1, "x", None, 4, "3.5"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    telecom._hyll_int(bad, "剩余次数", 3)

    def test_save_session_never_persists_hyll_ticket_or_cookie(self):
        client = telecom.TelecomClient(_account(), FakeHttp([]))
        client._hyll_ticket = "V1.0FAKETICKET"
        client._hyll_session = "V1.0FAKESESSION"
        saved = {}
        with patch.object(telecom, "save_kv_state",
                          side_effect=lambda key, f, state: (saved.update(state) or True, True)):
            client.save_session()
        blob = json.dumps(saved, ensure_ascii=False)
        self.assertNotIn("V1.0FAKETICKET", blob)
        self.assertNotIn("V1.0FAKESESSION", blob)
        self.assertNotIn("hyll", blob.lower())

    def test_hyll_call_redacts_pii_before_truncate(self):
        client = telecom.TelecomClient(_account(), FakeHttp([]))
        client._hyll_ticket = "V1.0FAKETICKET"
        long_msg = "x" * 70 + " 18912345678 tail"
        resp = _json({"code": "0", "msg": long_msg})
        with patch.object(client.http, "request", return_value=resp):
            ok, _body, _code, msg, _transport = client.hyll_call(
                "/component/queryType", {"queryType": "goldenBeans"})
        self.assertFalse(ok)
        self.assertNotIn("18912345678", msg)
        self.assertIn("*******", msg)


class HyllRunFlowTests(unittest.TestCase):
    def _after(self, http, *, remaining, balance, store=None, confirmed=True, events=None,
               account_key=_PHONE):
        client = telecom.TelecomClient(_account(), http)
        store = {} if store is None else store
        account = _account()
        with patch.object(telecom, "_account_key", return_value=account_key):
            stack, _key = _store_patch(self, store, confirmed=confirmed, events=events)
            with stack, patch("sys.stdout", new_callable=io.StringIO) as out:
                ok, detail = telecom._hyll_after_read(
                    client, account_key, _DAY, remaining, balance)
        return ok, detail, out.getvalue(), store

    def test_remaining_zero_is_success_without_draw_or_redis(self):
        http = FakeHttp(_routes())
        with patch.object(telecom, "_hyll_today", return_value=_DAY), \
             patch.object(telecom, "HYLL_QUERY_ONLY", False), \
             patch.object(telecom, "_hyll_redis_configured", return_value=False), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            ok, _detail = telecom._hyll_after_read(
                telecom.TelecomClient(_account(), http), _PHONE, _DAY, 0, 30702)
        self.assertTrue(ok)
        text = out.getvalue()
        self.assertIn("今日次数已用完", text)
        self.assertIn("• 好运连连剩余: 【0】", text)
        self.assertIn("• 资产: 金豆 【30702】", text)
        self.assertEqual(http.calls, [])

    def test_query_only_reads_without_submitting_or_state(self):
        http = FakeHttp(_routes(draw=[Response(-1, {}, b"", "https://wapmas.189.cn")]))
        with patch.object(telecom, "_hyll_today", return_value=_DAY), \
             patch.object(telecom, "HYLL_QUERY_ONLY", True), \
             patch.object(telecom, "_hyll_redis_configured") as red, \
             patch.object(telecom, "_hyll_lock_acquire") as lock, \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            ok, _detail = telecom._hyll_after_read(
                telecom.TelecomClient(_account(), http), _PHONE, _DAY, 3, 100)
        self.assertTrue(ok)
        self.assertIn("剩余 3 次，金豆 100", out.getvalue())
        self.assertEqual(http.calls, [])
        red.assert_not_called()
        lock.assert_not_called()

    def test_insufficient_beans_and_missing_redis_block_draw(self):
        http = FakeHttp(_routes())
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            ok, detail = telecom._hyll_after_read(
                telecom.TelecomClient(_account(), http), _PHONE, _DAY, 3, 9)
        self.assertFalse(ok)
        self.assertIn("金豆不足", detail)
        self.assertIn("❌ 好运连连失败", out.getvalue())
        self.assertEqual(http.calls, [])

        with patch.object(telecom, "HYLL_QUERY_ONLY", False), \
             patch.object(telecom, "_hyll_redis_configured", return_value=False), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            ok, detail = telecom._hyll_after_read(
                telecom.TelecomClient(_account(), http), _PHONE, _DAY, 3, 100)
        self.assertFalse(ok)
        self.assertIn("未配置权威状态存储", detail)
        self.assertEqual(http.calls, [])

    def test_three_draws_save_pending_before_submit_and_confirm_decrease(self):
        events = []
        draws = [
            {"code": "1", "data": {"goodsName": "1.66元话费"}},
            {"code": "1", "data": {"goodsName": "0.5元话费"}},
            {"code": "1", "data": {"goodsName": "谢谢参与"}},
        ]
        remaining = [{"code": "1", "data": "2"}, {"code": "1", "data": "1"}, {"code": "1", "data": "0"}]
        balance = [{"code": 1, "data": "90"}, {"code": 1, "data": "80"}, {"code": 1, "data": "70"}]
        http = FakeHttp(_routes(remaining=remaining, balance=balance, draw=draws))

        # Wrap handlers to record draw ordering relative to saves.
        original_request = http.request
        def recording_request(method, url, **kwargs):
            if "lotteryActivity/lottery" in url:
                events.append(("draw", None, None))
            return original_request(method, url, **kwargs)
        http.request = recording_request

        ok, detail, out, store = self._after(http, remaining=3, balance=100, events=events)
        self.assertTrue(ok, detail)
        draw_calls = [c for c in http.calls if "lotteryActivity/lottery" in c["url"]]
        self.assertEqual(len(draw_calls), 3)
        self.assertTrue(all(c["kwargs"].get("retries") == 1 for c in draw_calls))
        self.assertIn("1.66元话费", out)
        self.assertIn("0.5元话费", out)
        self.assertIn("谢谢参与", out)
        self.assertIn("今日次数已用完", out)
        self.assertIn("• 好运连连剩余: 【0】", out)
        self.assertIn("• 资产: 金豆 【70】", out)
        # First save precedes first draw and records a pending attempt.
        save_idx = next(i for i, e in enumerate(events) if e[0] == "save")
        draw_idx = next(i for i, e in enumerate(events) if e[0] == "draw")
        self.assertLess(save_idx, draw_idx)
        pending_save = events[save_idx][2]
        self.assertEqual(pending_save["attempts"][-1]["status"], "pending")
        redis_key, _ = telecom._hyll_state_keys(_PHONE, _DAY)
        final_state = store[redis_key]
        self.assertEqual([a["status"] for a in final_state["attempts"]], ["success"] * 3)
        self.assertEqual(final_state["halt"], "")
        # State key hides the raw phone number.
        self.assertNotIn(_PHONE, redis_key)

    def test_unconfirmed_pending_save_blocks_submit(self):
        http = FakeHttp(_routes())
        ok, detail, out, _store = self._after(http, remaining=3, balance=100, confirmed=False)
        self.assertFalse(ok)
        self.assertIn("好运进度写入未确认", detail)
        self.assertIn("❌ 好运连连失败", out)
        self.assertFalse(any("lotteryActivity/lottery" in c["url"] for c in http.calls))

    def test_transport_failure_after_draw_is_unknown_and_blocks_same_day_retry(self):
        store = {}
        http = FakeHttp(_routes(draw=[Response(-1, {}, b"", "https://wapmas.189.cn")]))
        ok, detail, out, _store = self._after(http, remaining=3, balance=100, store=store)
        self.assertFalse(ok)
        self.assertIn("抽奖结果待核验", detail)
        self.assertIn("❌ 好运连连失败", out)
        self.assertEqual(sum(1 for c in http.calls if "lotteryActivity/lottery" in c["url"]), 1)
        redis_key, _ = telecom._hyll_state_keys(_PHONE, _DAY)
        state = store[redis_key]
        self.assertEqual(state["halt"], "unknown")
        self.assertEqual(state["attempts"][-1]["status"], "unknown")

        # Next run sees the blocked journal and must not submit again.
        http2 = FakeHttp(_routes(draw=[{"code": "1", "data": {"goodsName": "不应出现"}}]))
        ok2, detail2, out2, _ = self._after(http2, remaining=3, balance=100, store=store)
        self.assertFalse(ok2)
        self.assertIn("待核验", detail2)
        self.assertIn("待核验", out2)
        self.assertFalse(any("lotteryActivity/lottery" in c["url"] for c in http2.calls))

    def test_business_rejection_marks_rejected_and_stops(self):
        http = FakeHttp(_routes(draw=[{"code": "0", "msg": "次数不足"}]))
        store = {}
        ok, detail, out, store = self._after(http, remaining=3, balance=100, store=store)
        self.assertFalse(ok)
        self.assertIn("抽奖被拒", detail)
        self.assertIn("❌ 好运连连失败", out)
        redis_key, _ = telecom._hyll_state_keys(_PHONE, _DAY)
        self.assertEqual(store[redis_key]["halt"], "rejected")
        self.assertEqual(len([c for c in http.calls if "lottery" in c["url"]]), 1)

    def test_missing_prize_name_is_unknown_not_success(self):
        http = FakeHttp(_routes(draw=[{"code": "1", "data": {}}]))
        store = {}
        ok, detail, out, store = self._after(http, remaining=3, balance=100, store=store)
        self.assertFalse(ok)
        self.assertIn("缺少奖品名称", detail)
        self.assertNotIn("• 好运连连: 【", out)
        redis_key, _ = telecom._hyll_state_keys(_PHONE, _DAY)
        self.assertEqual(store[redis_key]["halt"], "unknown")

    def test_remaining_not_decreased_halts_after_one_draw(self):
        draws = [{"code": "1", "data": {"goodsName": "1.66元话费"}}]
        remaining = [{"code": "1", "data": "3"}]
        http = FakeHttp(_routes(remaining=remaining, draw=draws))
        store = {}
        ok, detail, out, store = self._after(http, remaining=3, balance=100, store=store)
        self.assertFalse(ok)
        self.assertIn("未减少", detail)
        self.assertIn("1.66元话费", out)
        self.assertEqual(sum(1 for c in http.calls if "lotteryActivity/lottery" in c["url"]), 1)
        redis_key, _ = telecom._hyll_state_keys(_PHONE, _DAY)
        self.assertEqual(store[redis_key]["halt"], "remaining_not_decreased")

    def test_remaining_anomaly_uses_fresh_count_not_stale(self):
        draws = [{"code": "1", "data": {"goodsName": "1.66元话费"}}]
        remaining = [{"code": "1", "data": "3"}]
        http = FakeHttp(_routes(remaining=remaining, draw=draws))
        ok, detail, out, store = self._after(http, remaining=2, balance=100, store={})
        self.assertFalse(ok)
        self.assertIn("未减少", detail)
        self.assertIn("• 好运连连剩余: 【3】", out)
        self.assertNotIn("• 好运连连剩余: 【2】", out)

    def test_success_path_clears_verify_halt_after_decrease_confirmed(self):
        # Events should show a success save carrying halt=verify_pending before
        # the remaining read, then a cleared halt on the final successful state.
        events = []
        draws = [{"code": "1", "data": {"goodsName": "1.66元话费"}}]
        remaining = [{"code": "1", "data": "2"}]
        balance = [{"code": 1, "data": "90"}]
        http = FakeHttp(_routes(remaining=remaining, balance=balance, draw=draws))
        ok, detail, out, store = self._after(http, remaining=3, balance=100, events=events)
        self.assertTrue(ok, detail)
        saves = [e[2] for e in events if e[0] == "save"]
        self.assertTrue(any(st["halt"] == "verify_pending" and st["attempts"][-1]["status"] == "success" for st in saves))
        redis_key, _ = telecom._hyll_state_keys(_PHONE, _DAY)
        self.assertEqual(store[redis_key]["halt"], "")

    def test_date_recheck_after_lock_owned_blocks_submit(self):
        http = FakeHttp(_routes())
        # loop-top date ok, pre-append date ok, post-lock-owned date rolls over.
        with patch.object(telecom, "_hyll_today", side_effect=[_DAY, _DAY, "2026-12-31"]), \
             patch.object(telecom, "HYLL_QUERY_ONLY", False), \
             patch.object(telecom, "HYLL_DRAW_INTERVAL_SECONDS", 0.0), \
             patch.object(telecom, "_hyll_redis_configured", return_value=True), \
             patch.object(telecom, "_hyll_lock_acquire", return_value=("acquired", "owner1")), \
             patch.object(telecom, "_hyll_lock_release"), \
             patch.object(telecom, "_hyll_lock_owned", return_value=True), \
             patch.object(telecom, "load_kv_state_strict_remote", return_value=(True, {})), \
             patch.object(telecom, "upstash_redis_command", return_value=(True, {"result": 1})), \
             patch.object(telecom, "save_kv_state", return_value=(True, True)), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            ok, detail = telecom._hyll_after_read(
                telecom.TelecomClient(_account(), http), _PHONE, _DAY, 3, 100)
        self.assertFalse(ok)
        self.assertTrue("跨日" in detail)
        self.assertFalse(any("lotteryActivity/lottery" in c["url"] for c in http.calls))

    def test_success_then_remaining_read_500_stops_without_extra_draw(self):
        draws = [{"code": "1", "data": {"goodsName": "1.66元话费"}},
                 {"code": "1", "data": {"goodsName": "不应抽第二次"}}]
        remaining = [Response(500, {}, b"", "https://wapmas.189.cn")]
        http = FakeHttp(_routes(remaining=remaining, draw=draws))
        store = {}
        ok, detail, out, store = self._after(http, remaining=3, balance=100, store=store)
        self.assertFalse(ok)
        self.assertIn("回查失败", detail)
        self.assertIn("1.66元话费", out)
        self.assertNotIn("• 好运连连剩余: 【3】", out)
        self.assertNotIn("• 资产: 金豆 【100】", out)
        self.assertEqual(sum(1 for c in http.calls if "lotteryActivity/lottery" in c["url"]), 1)
        redis_key, _ = telecom._hyll_state_keys(_PHONE, _DAY)
        self.assertEqual(store[redis_key]["attempts"][0]["status"], "success")
        self.assertEqual(store[redis_key]["halt"], "verify_pending")

    def test_day_rollover_after_pending_save_cancels_submit(self):
        http = FakeHttp(_routes())
        store = {}
        # first call passes the loop-top guard, second call detects rollover.
        with patch.object(telecom, "_hyll_today", side_effect=[_DAY, "2026-12-31"]), \
             patch.object(telecom, "HYLL_QUERY_ONLY", False), \
             patch.object(telecom, "HYLL_DRAW_INTERVAL_SECONDS", 0.0), \
             patch.object(telecom, "_hyll_redis_configured", return_value=True), \
             patch.object(telecom, "_hyll_lock_acquire", return_value=("acquired", "owner1")), \
             patch.object(telecom, "_hyll_lock_release"), \
             patch.object(telecom, "_hyll_lock_owned", return_value=True), \
             patch.object(telecom, "load_kv_state_strict_remote",
                          side_effect=lambda key: (True, store.get(key, {}))), \
             patch.object(telecom, "save_kv_state",
                          side_effect=lambda key, f, st: (store.__setitem__(key, json.loads(json.dumps(st))) or True, True)), \
             patch.object(telecom, "upstash_redis_command",
                          side_effect=lambda cmd: (store.__setitem__(cmd[4], json.loads(cmd[6])) or True, {"result": 1})), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            ok, detail = telecom._hyll_after_read(
                telecom.TelecomClient(_account(), http), _PHONE, _DAY, 3, 100)
        self.assertFalse(ok)
        self.assertTrue("跨日" in detail)
        self.assertFalse(any("lotteryActivity/lottery" in c["url"] for c in http.calls))
        redis_key, _ = telecom._hyll_state_keys(_PHONE, _DAY)
        if redis_key in store:
            self.assertEqual(store[redis_key]["attempts"], [])

    def test_blocked_state_replays_committed_prizes_without_draw(self):
        redis_key, _ = telecom._hyll_state_keys(_PHONE, _DAY)
        store = {redis_key: {
            "activity_id": telecom.HYLL_ACTIVITY_ID, "day": _DAY,
            "attempts": [{"status": "success", "prize": "1.66元话费"}],
            "halt": "unknown",
        }}
        http = FakeHttp(_routes(draw=[{"code": "1", "data": {"goodsName": "不应出现"}}]))
        ok, detail, out, _ = self._after(http, remaining=2, balance=80, store=store)
        self.assertFalse(ok)
        self.assertIn("1.66元话费", out)
        self.assertIn("待核验", detail)
        self.assertFalse(any("lotteryActivity/lottery" in c["url"] for c in http.calls))

    def test_corrupt_state_fails_closed(self):
        redis_key, _ = telecom._hyll_state_keys(_PHONE, _DAY)
        store = {redis_key: {"activity_id": "OTHER", "day": _DAY, "attempts": [], "halt": ""}}
        http = FakeHttp(_routes())
        ok, detail, _out, _ = self._after(http, remaining=3, balance=100, store=store)
        self.assertFalse(ok)
        self.assertIn("结构不匹配", detail)
        self.assertFalse(any("lotteryActivity/lottery" in c["url"] for c in http.calls))


    def test_remaining_zero_with_blocked_journal_is_failure(self):
        redis_key, _ = telecom._hyll_state_keys(_PHONE, _DAY)
        store = {redis_key: {
            "activity_id": telecom.HYLL_ACTIVITY_ID, "day": _DAY,
            "attempts": [{"status": "unknown", "detail": "网络异常"}],
            "halt": "unknown",
        }}
        http = FakeHttp(_routes())
        ok, detail, out, _ = self._after(http, remaining=0, balance=100, store=store)
        self.assertFalse(ok)
        self.assertIn("待核验", detail)
        self.assertIn("❌ 好运连连失败", out)
        self.assertNotIn("• 好运连连状态: 【今日次数已用完】", out)

    def test_lock_held_or_unavailable_blocks_submit(self):
        for status in ("held", "unavailable"):
            with self.subTest(status=status):
                http = FakeHttp(_routes())
                with patch.object(telecom, "_hyll_today", return_value=_DAY), \
                     patch.object(telecom, "HYLL_QUERY_ONLY", False), \
                     patch.object(telecom, "HYLL_DRAW_INTERVAL_SECONDS", 0.0), \
                     patch.object(telecom, "_hyll_redis_configured", return_value=True), \
                     patch.object(telecom, "_hyll_lock_acquire", return_value=(status, "")), \
                     patch.object(telecom, "_hyll_lock_release"), \
                     patch("sys.stdout", new_callable=io.StringIO) as out:
                    ok, detail = telecom._hyll_after_read(
                        telecom.TelecomClient(_account(), http), _PHONE, _DAY, 3, 100)
                self.assertFalse(ok)
                self.assertTrue("执行实例" in detail or "执行锁" in detail)
                self.assertIn("❌ 好运连连失败", out.getvalue())
                self.assertEqual(http.calls, [])

    def test_calendar_invalid_window_rejected(self):
        with patch.object(telecom, "HYLL_START_DAY", "2026-02-30"), \
             patch.object(telecom, "HYLL_END_DAY", "2026-12-31"), \
             patch.object(telecom, "load_all_accounts") as load, \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = telecom.run_hyll_mode()
        self.assertEqual(rc, 1)
        load.assert_not_called()
        self.assertIn("日期配置无效", out.getvalue())


class HyllRunnerTests(unittest.TestCase):
    def test_run_account_401_is_not_transport_failure_no_next_candidate(self):
        class Endpoint:
            url = "socks5://127.0.0.1:9999"
            display_name = "坏出口"

        http = FakeHttp(_routes(pages=Response(401, {}, b"", "https://wapmas.189.cn")))
        calls = []

        def http_factory(**kwargs):
            calls.append(kwargs)
            return http

        acc = _account()
        with patch.object(telecom, "Http", side_effect=http_factory), \
             patch.object(telecom, "_get_candidate_proxies", return_value=[Endpoint()]), \
             patch.object(telecom, "_hyll_today", return_value=_DAY), \
             patch.object(telecom, "load_kv_state", return_value={}), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            ok, _detail = telecom._hyll_run_account(acc)
        self.assertFalse(ok)
        self.assertEqual(len(calls), 1)
        self.assertFalse(calls[0]["infer_proxy"])
        self.assertIn("❌ 好运连连失败", out.getvalue())

    def test_run_account_rotates_after_mint_transport_failure(self):
        class Endpoint:
            url = "socks5://127.0.0.1:9999"
            display_name = "备用出口"

        def fail(method, url, headers, data, json_data, kwargs):
            return Response(-1, {}, b"", url)
        bad_http = FakeHttp([("clientXML", fail)])
        good_http = FakeHttp(_routes(remaining=[{"code": "1", "data": "0"}], balance=[{"code": 1, "data": "500"}]))
        constructed = []

        def http_factory(**kwargs):
            constructed.append(kwargs)
            return bad_http if len(constructed) == 1 else good_http

        with patch.object(telecom, "Http", side_effect=http_factory), \
             patch.object(telecom, "_get_candidate_proxies", return_value=[Endpoint()]), \
             patch.object(telecom, "_hyll_today", return_value=_DAY), \
             patch.object(telecom, "load_kv_state", return_value={}), \
             patch.object(telecom, "HYLL_QUERY_ONLY", False), \
             patch.object(telecom, "_hyll_redis_configured", return_value=False), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            ok, _detail = telecom._hyll_run_account(_account())
        self.assertTrue(ok, out.getvalue())
        self.assertEqual(len(constructed), 2)
        self.assertFalse(constructed[0]["infer_proxy"])
        self.assertTrue(constructed[1]["infer_proxy"])
        self.assertIn("今日次数已用完", out.getvalue())

    def test_draw_transport_failure_does_not_rotate_egress_or_resubmit(self):
        class Endpoint:
            url = "socks5://127.0.0.1:9999"
            display_name = "备用出口"

        http = FakeHttp(_routes(
            remaining=[{"code": "1", "data": "3"}],
            balance=[{"code": 1, "data": "100"}],
            draw=[Response(-1, {}, b"", "https://wapmas.189.cn")],
        ))
        constructed = []

        def http_factory(**kwargs):
            constructed.append(kwargs)
            return http

        store = {}
        account = _account()
        stack, _key = _store_patch(self, store)
        with stack, \
             patch.object(telecom, "Http", side_effect=http_factory), \
             patch.object(telecom, "_get_candidate_proxies", return_value=[Endpoint()]), \
             patch.object(telecom, "load_kv_state", return_value={}), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            ok, _detail = telecom._hyll_run_account(account)
        self.assertFalse(ok)
        self.assertEqual(len(constructed), 1)
        self.assertEqual(sum(1 for c in http.calls if "lotteryActivity/lottery" in c["url"]), 1)
        self.assertIn("抽奖结果待核验", out.getvalue())

    def test_out_of_window_exits_zero_before_loading_accounts(self):
        with patch.object(telecom, "_hyll_today", return_value="2026-12-27"), \
             patch.object(telecom, "load_all_accounts") as load, \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = telecom.run_hyll_mode()
        self.assertEqual(rc, 0)
        load.assert_not_called()
        self.assertIn("当前不在活动期", out.getvalue())

    def test_end_day_is_still_in_window(self):
        with patch.object(telecom, "_hyll_today", return_value="2026-12-31"), \
             patch.object(telecom, "load_all_accounts", return_value=[]), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = telecom.run_hyll_mode()
        self.assertEqual(rc, 1)
        self.assertNotIn("当前不在活动期", out.getvalue())
        self.assertIn("未配置电信凭据", out.getvalue())

    def test_invalid_window_config_fails(self):
        with patch.object(telecom, "HYLL_START_DAY", "2026-13-01"), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = telecom.run_hyll_mode()
        self.assertEqual(rc, 1)
        self.assertIn("日期配置无效", out.getvalue())

    def test_stale_owner_journal_save_is_blocked_by_cas(self):
        # Runner A pauses after the ownership check; runner B acquires the
        # expired lease. A's later _hyll_save_state must not overwrite B's journal.
        store = {}
        redis_key, _ = telecom._hyll_state_keys(_PHONE, _DAY)

        def cas(command):
            # command == ["EVAL", script, "2", lock_key, redis_key, owner, payload, ttl]
            if command[5] == "ownerA":
                return True, {"result": 0}
            store[command[4]] = json.loads(command[6])
            return True, {"result": 1}

        state = {"activity_id": telecom.HYLL_ACTIVITY_ID, "day": _DAY,
                 "attempts": [{"status": "success", "prize": "B的奖品"}], "halt": ""}
        with patch.object(telecom, "upstash_redis_command", side_effect=cas), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok = telecom._hyll_save_state(_PHONE, _DAY, state, "ownerA")
        self.assertFalse(ok)
        self.assertNotIn(redis_key, store)

    def test_run_account_journal_identity_uses_validated_client_phone(self):
        # Token-only account without a configured phone: after auth restores
        # the phone from cache, the journal key must follow client.phone,
        # not the pre-auth index fallback.
        class Endpoint:
            url = "socks5://127.0.0.1:9999"
            display_name = "备用出口"

        http = FakeHttp(_routes(
            remaining=[{"code": "1", "data": "0"}],
            balance=[{"code": 1, "data": "500"}],
        ))
        seen_keys = []

        def capture_after_read(client, account_key, day, remaining, balance):
            seen_keys.append(account_key)
            return True, ""

        acc = _account(phone="")
        with patch.object(telecom, "Http", return_value=http), \
             patch.object(telecom, "_get_candidate_proxies", return_value=[]), \
             patch.object(telecom, "_hyll_today", return_value=_DAY), \
             patch.object(telecom, "load_kv_state",
                          return_value={"phone": _PHONE}), \
             patch.object(telecom, "_hyll_after_read", side_effect=capture_after_read), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, _detail = telecom._hyll_run_account(acc)
        self.assertTrue(ok)
        self.assertEqual(seen_keys, [_PHONE])

    def test_multi_account_summary_and_exit_code(self):
        accs = [_account("18912345678"), _account("18912345679")]
        with patch.object(telecom, "_hyll_today", return_value=_DAY), \
             patch.object(telecom, "load_all_accounts", return_value=accs), \
             patch.object(telecom, "_hyll_run_account", side_effect=[(True, ""), (False, "x")]), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = telecom.run_hyll_mode()
        self.assertEqual(rc, 1)
        self.assertIn("成功 1/2", out.getvalue())


class HyllRegistryAndReportTests(unittest.TestCase):
    def test_registry_entry(self):
        from task_registry import TASKS
        cfg = TASKS["telecom-hyll"]
        self.assertEqual(cfg["script"], "telecom.py")
        self.assertEqual(cfg["result"], "telecom-hyll.json")
        self.assertEqual(cfg["env"], {"TELECOM_MODE": "hyll"})
        self.assertTrue(cfg["no_auto_suspend"])

    def test_report_extracts_prizes_status_and_failure(self):
        out = (
            "【中国电信 好运连连大转盘】\n"
            "👤 用户: 【*******5678】\n"
            "  🌐 正在通过 [直连出网] 执行好运连连任务...\n"
            "• 好运连连: 【1.66元话费】\n"
            "• 好运连连: 【谢谢参与】\n"
            "• 好运连连: 【谢谢参与，明天再来】\n"
            "• 好运连连: 【未中奖！】\n"
            "• 好运连连状态: 【今日次数已用完】\n"
            "• 好运连连剩余: 【0】\n"
            "• 资产: 金豆 【30702】\n"
            "👤 用户: 【*******1111】\n"
            "❌ 好运连连失败：抽奖结果待核验（服务超时）\n"
            "• 好运连连剩余: 【2】\n"
        )
        r = extract_for("telecom.py", out)
        self.assertEqual(len(r["lines"]), 2)
        self.assertIn("好运连连: 1.66元话费", r["lines"][0])
        self.assertIn("好运连连: 今日次数已用完", r["lines"][0])
        self.assertIn("好运连连剩余 0", r["lines"][0])
        self.assertIn("金豆 30702", r["lines"][0])
        rewards = [t for k, t in r["badges"] if k == "reward"]
        self.assertIn("好运连连 1.66元话费", rewards)
        self.assertFalse(any("谢谢参与" in t or "未中奖" in t for t in rewards))
        self.assertTrue(any("待核验" in e for e in r["error_lines"]))
        self.assertIn("好运连连剩余 2", r["lines"][1])


if __name__ == "__main__":
    unittest.main()
