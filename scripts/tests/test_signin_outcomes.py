#!/usr/bin/env python3
"""Sign-in outcome must come from the server reply, never from a default.

Covers alipan and juejin: a failed or empty server reply has to fail the task,
and only a confirmed reply may report a sign-in.
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import alipan  # noqa: E402
import juejin  # noqa: E402

# Synthetic credential: never a real token.
FAKE_REFRESH_TOKEN = "V1.0FAKE-alipan-refresh-token"
FAKE_JUEJIN_COOKIE = "sid_guard=V1.0FAKE; aid=2608; uuid=7000000000000000000"


class _Resp:
    def __init__(self, code: int, body: dict | None = None):
        self.code = code
        self._body = body

    def json(self, default=None):
        return self._body if self._body is not None else default


def _http(responses):
    """Build an Http stand-in whose request() routes on URL substrings.

    An URL that matches no marker raises: a mistyped endpoint must fail the
    test loudly instead of falling through to a neutral default reply.
    """
    http = MagicMock()
    http.jar = None

    def request(method, url, **kwargs):
        for marker, resp in responses.items():
            if marker in url:
                return resp() if callable(resp) else resp
        raise AssertionError(f"unexpected request: {method} {url}")

    http.request.side_effect = request
    return http


def _token_ok():
    return _Resp(200, {"access_token": "V1.0FAKE-access", "refresh_token": FAKE_REFRESH_TOKEN})


class TestAlipan(unittest.TestCase):
    def _run(self, responses):
        http = _http(responses)
        with patch.object(alipan, "Http", return_value=http), \
             patch.object(alipan, "load_kv_state", return_value={}), \
             patch.object(alipan, "save_kv_state"):
            return alipan._run_account(FAKE_REFRESH_TOKEN, 1, 1)

    def test_confirmed_sign_in_reports_success(self):
        ok, desc = self._run({
            "/account/token": _Resp(200, {
                "access_token": "V1.0FAKE-access", "refresh_token": FAKE_REFRESH_TOKEN,
                "user_name": "13800000000", "nick_name": "synthetic",
            }),
            "/activity/sign_in_info": _Resp(200, {
                "success": True, "code": 200,
                "result": {"signInDay": 7, "rewards": [{"type": "dailySignIn", "name": "空间"}]},
            }),
        })
        self.assertTrue(ok)
        self.assertEqual(desc, "成功")

    def test_sign_in_info_http_error_fails(self):
        with self.assertRaises(RuntimeError):
            self._run({
                "/account/token": _token_ok(),
                "/activity/sign_in_info": _Resp(401, {"success": False, "code": 401}),
            })

    def test_sign_in_info_success_false_fails(self):
        with self.assertRaises(RuntimeError):
            self._run({
                "/account/token": _token_ok(),
                "/activity/sign_in_info": _Resp(200, {"success": False, "code": 400}),
            })

    def test_sign_in_info_non_json_body_fails(self):
        with self.assertRaises(RuntimeError):
            self._run({
                "/account/token": _token_ok(),
                "/activity/sign_in_info": _Resp(200, None),
            })

    def test_missing_sign_in_day_is_not_reported_as_one(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            ok, _ = self._run({
                "/account/token": _token_ok(),
                "/databox/get_personal_info": _Resp(200, {}),
                "/activity/sign_in_info": _Resp(200, {"success": True, "result": {}}),
            })
        self.assertTrue(ok)
        self.assertIn("本月累计签到: 【未知】天", buf.getvalue())
        self.assertNotIn("【1】天", buf.getvalue())


class TestJuejin(unittest.TestCase):
    def _run(self, responses):
        http = _http(responses)
        with patch.object(juejin, "Http", return_value=http), \
             patch.object(juejin, "load_kv_state", return_value={}), \
             patch.object(juejin, "save_kv_state"):
            return juejin._run_one(FAKE_JUEJIN_COOKIE, 1, 1)

    def test_confirmed_sign_in_reports_success(self):
        ok, _ = self._run({
            "/check_in": _Resp(200, {"err_no": 0, "data": {"incr_point": 10}}),
        })
        self.assertTrue(ok)

    def test_empty_body_with_status_confirmed_is_already_signed(self):
        ok, desc = self._run({
            "/check_in": _Resp(200, None),
            "/get_today_status": _Resp(200, {"err_no": 0, "data": {"check_in_done": True}}),
        })
        self.assertTrue(ok)
        self.assertIn("已签", desc)

    def test_empty_body_and_status_not_confirmed_fails(self):
        with self.assertRaises(RuntimeError):
            self._run({
                "/check_in": _Resp(200, None),
                "/get_today_status": _Resp(200, {"err_no": 0, "data": {"check_in_done": False}}),
            })

    def test_empty_body_and_status_request_failed_fails(self):
        with self.assertRaises(RuntimeError):
            self._run({
                "/check_in": _Resp(200, None),
                "/get_today_status": _Resp(500, None),
            })

    def test_error_code_fails(self):
        with self.assertRaises(RuntimeError):
            self._run({"/check_in": _Resp(200, {"err_no": 15002, "err_msg": "system busy"})})


if __name__ == "__main__":
    unittest.main()
