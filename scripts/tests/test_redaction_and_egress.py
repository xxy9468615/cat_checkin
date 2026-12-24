#!/usr/bin/env python3
"""Failure detail is redacted, the login state key is a digest, and NodeSeek
submits once per egress.
"""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import ai_router  # noqa: E402
import common  # noqa: E402
import nodeseek  # noqa: E402

# Synthetic values only. Neither the token nor the mailbox belongs to anyone.
FAKE_TOKEN = "V1.0FAKE" + "A" * 56
FAKE_MAIL = "user13800138000@example.com"
LEAKY_REPLY = f"Authorization: Bearer {FAKE_TOKEN} rejected; contact {FAKE_MAIL}"


class _Resp:
    def __init__(self, code: int, text: str = "", body=None):
        self.code = code
        self.text = text
        self._body = body

    def json(self, default=None):
        return self._body if self._body is not None else default


class TestFailureDetailIsRedacted(unittest.TestCase):
    """A failure reply may echo the credential it was called with."""

    QSTASH_ENV = {"QSTASH_URL": "https://qstash.example.invalid", "QSTASH_TOKEN": "V1.0FAKE-TOKEN"}

    def _request_returning(self, resp):
        http = MagicMock()
        http.request.return_value = resp
        return patch.object(common, "Http", return_value=http)

    def test_redis_failure_detail_is_redacted(self):
        with self._request_returning(_Resp(401, LEAKY_REPLY)):
            _ok, detail = common._upstash_redis_request("https://example.invalid", "V1.0FAKE-TOKEN", "[]")
        self.assertNotIn(FAKE_TOKEN, detail)
        self.assertNotIn(FAKE_MAIL, detail)
        self.assertIn("HTTP 401", detail)

    def test_qstash_failure_detail_is_redacted(self):
        with patch.dict(os.environ, self.QSTASH_ENV, clear=True), \
             self._request_returning(_Resp(401, LEAKY_REPLY)):
            _ok, detail = common.qstash_publish("https://example.invalid/hook", "{}")
        self.assertNotIn(FAKE_TOKEN, detail)
        self.assertNotIn(FAKE_MAIL, detail)
        self.assertIn("HTTP 401", detail)

    def test_ai_router_body_is_redacted_before_truncation(self):
        # A token placed past the cut must still be removed.
        tail_leak = "x" * 90 + " Bearer " + FAKE_TOKEN
        out = ai_router._safe_body(tail_leak, 100)
        self.assertNotIn(FAKE_TOKEN, out)
        self.assertLessEqual(len(out), 160)


class TestLoginStateKey(unittest.TestCase):
    def test_key_hides_the_account_name(self):
        self.assertNotIn(FAKE_MAIL, ai_router._login_key(FAKE_MAIL))
        self.assertTrue(ai_router._login_key(FAKE_MAIL).startswith("login:"))
        self.assertNotEqual(ai_router._login_key("a@example.com"), ai_router._login_key("b@example.com"))

    def test_legacy_entry_is_migrated_and_removed(self):
        state = {f"login:{FAKE_MAIL}": "rt_legacy"}
        self.assertEqual(ai_router._take_login_token(state, FAKE_MAIL), "rt_legacy")
        self.assertNotIn(f"login:{FAKE_MAIL}", state)
        self.assertEqual(state[ai_router._login_key(FAKE_MAIL)], "rt_legacy")
        self.assertFalse(any(FAKE_MAIL in key for key in state))

    def test_digest_entry_wins_over_a_stale_legacy_entry(self):
        state = {ai_router._login_key(FAKE_MAIL): "rt_newer", f"login:{FAKE_MAIL}": "rt_legacy"}
        self.assertEqual(ai_router._take_login_token(state, FAKE_MAIL), "rt_newer")
        self.assertNotIn(f"login:{FAKE_MAIL}", state)

    def test_missing_account_returns_empty(self):
        self.assertEqual(ai_router._take_login_token({}, FAKE_MAIL), "")

    def test_set_writes_the_digest_key_and_drops_the_legacy_one(self):
        state = {f"login:{FAKE_MAIL}": "rt_legacy"}
        ai_router._set_login_token(state, FAKE_MAIL, "rt_latest")
        self.assertEqual(state[ai_router._login_key(FAKE_MAIL)], "rt_latest")
        self.assertNotIn(f"login:{FAKE_MAIL}", state)

    def test_loading_accounts_persists_a_migration(self):
        stored = {f"login:{FAKE_MAIL}": "rt_legacy"}
        env = {"AI_ROUTER_EMAIL_1": FAKE_MAIL, "AI_ROUTER_PASSWORD_1": "V1.0FAKE-PASSWORD"}
        saved = []
        with patch.dict(os.environ, env, clear=True), \
             patch.object(ai_router, "_load_state", return_value=dict(stored)), \
             patch.object(ai_router, "_save_state", side_effect=lambda s: saved.append(dict(s))), \
             patch("builtins.print"):
            accounts = ai_router._load_accounts()
        self.assertEqual(accounts[0]["refresh_token"], "rt_legacy")
        self.assertEqual(len(saved), 1)
        self.assertNotIn(f"login:{FAKE_MAIL}", saved[0])

    def test_loading_accounts_does_not_save_when_nothing_migrated(self):
        env = {"AI_ROUTER_REFRESH_TOKEN_1": "rt_from_env"}
        with patch.dict(os.environ, env, clear=True), \
             patch.object(ai_router, "_load_state", return_value={}), \
             patch.object(ai_router, "_save_state") as save, \
             patch("builtins.print"):
            ai_router._load_accounts()
        save.assert_not_called()


class TestNodeseekSubmitsOncePerEgress(unittest.TestCase):
    """A failed egress is tried once; the orchestrator owns the retry."""

    DEAD = "http://203.0.113.9:7890"
    ALIVE = "http://203.0.113.10:7890"
    COOKIE = "sessionId=V1.0FAKE-session; bbs_sid=V1.0FAKE; _uid=12345"

    def _run(self, behaviour):
        calls = []

        def fake_request(h, url, headers, proxy):
            calls.append(proxy)
            outcome = behaviour(proxy)
            if isinstance(outcome, Exception):
                raise outcome
            # A fresh response per call: a shared object would be mutated by
            # an earlier egress and make the later one pass for the wrong reason.
            return _Resp(outcome.code, outcome.text, outcome._body)

        with patch.object(nodeseek, "_proxy_candidates", return_value=[self.DEAD, self.ALIVE]), \
             patch.object(nodeseek, "Http") as http_cls, \
             patch.object(nodeseek, "_request_attendance", side_effect=fake_request), \
             patch("time.sleep") as sleep, \
             patch("builtins.print"):
            nodeseek._run_account(1, 1, self.COOKIE, self.DEAD, False)
        return calls, http_cls, sleep

    def test_dead_egress_is_tried_once_then_next_is_used(self):
        def behaviour(proxy):
            if proxy == self.DEAD:
                return OSError("connection reset")
            return _Resp(200, body={"success": True, "gain": 1, "current": 10, "message": "ok"})

        calls, _http_cls, sleep = self._run(behaviour)
        self.assertEqual(calls, [self.DEAD, self.ALIVE])
        sleep.assert_not_called()

    def test_each_candidate_is_constructed_once_with_explicit_inference(self):
        def behaviour(proxy):
            if proxy == self.DEAD:
                return OSError("connection reset")
            return _Resp(200, body={"success": True, "gain": 1, "current": 10})

        _calls, http_cls, _sleep = self._run(behaviour)
        passed = [call.kwargs.get("infer_proxy") for call in http_cls.call_args_list]
        # One Http per egress, no more. A named proxy is explicit on its own;
        # the direct candidate is covered by the next test.
        self.assertEqual(len(passed), 2)
        self.assertEqual(passed, [True, True])

    def test_direct_candidate_opts_out_of_inference(self):
        with patch.object(nodeseek, "_proxy_candidates", return_value=[]), \
             patch.object(nodeseek, "Http") as http_cls, \
             patch.object(nodeseek, "_request_attendance",
                          return_value=_Resp(200, body={"success": True, "gain": 1, "current": 10})), \
             patch("builtins.print"):
            nodeseek._run_account(1, 1, self.COOKIE, "", False)
        self.assertIs(http_cls.call_args.kwargs.get("infer_proxy"), False)

    def test_all_egresses_down_raises(self):
        def behaviour(_proxy):
            return OSError("connection reset")

        with self.assertRaises(RuntimeError):
            self._run(behaviour)


if __name__ == "__main__":
    unittest.main()
