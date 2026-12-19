#!/usr/bin/env python3
"""Star Member Day (starday) unit tests. Synthetic credentials only (V1.0FAKE)."""
from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from urllib.parse import urlsplit

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import telecom
from common import BJT, Response
from report_fields import extract_for

# DES3(KEY_3DES, IV_3DES, pad(b"V1.0FAKETICKET")).hex() (same fixture as
# test_telecom_nstars.py; precomputed to avoid a weak-crypto call in tests).
_FAKE_TICKET_HEX = "ef000f678df87bf4f839819b6ae88d1b"
_FAKE_START = "2026-01-01"
_FAKE_END = "2099-12-31"


def _host(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except Exception:
        return ""


def _envelope(data, code="0000", msg=""):
    return Response(200, {"Content-Type": "application/json"},
                    json.dumps({"errCode": code, "errMsg": msg, "data": data}).encode(), "https://x")


def _home(code, tasks=None, game_id=None):
    if tasks is None:
        tasks = [{"taskType": "VIEW_PAGE_STARDAY", "isFinished": False},
                 {"taskType": "VIEW_PAGE_IAGE", "isFinished": False},
                 {"taskType": "VIEW_PAGE_HAOWU", "isFinished": False},
                 {"taskType": "YUNZHI_LOGIN", "isFinished": False}]
    return {"activeCode": code, "gameId": game_id or telecom.STARDAY_GAME_ID_LOW,
            "taskList": tasks}


def _frozen_clock(run_day, later_day):
    """Return a datetime stand-in that reads `run_day` first, then `later_day`."""
    real_datetime = telecom.datetime
    days = iter([run_day])

    class FrozenDateTime(real_datetime):
        @classmethod
        def now(cls, tz=None):
            day = next(days, later_day)
            base = real_datetime.strptime(f"{day} 00:00:00", "%Y-%m-%d %H:%M:%S")
            return base.replace(tzinfo=tz) if tz else base

    return FrozenDateTime


def _game_info(activity_id=None, start="2026-01-01 00:00:00", expire="2099-12-31 00:00:00"):
    return {"gameData": {"gameInfo": {
        "activityId": activity_id or telecom.STARDAY_GAME_ACTIVITY_ID,
        "isJfPay": 0, "price": 0, "status": 1,
        "startDate": start, "expireDay": expire,
    }}}


class FakeHttp:
    """Minimal Http stand-in recording calls and routing by URL substring."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []
        self.retries = []
        self.jar = []
        self.impersonate = ""

    def request(self, method, url, *, headers=None, data=None, json_data=None,
                form=None, timeout=60, **kwargs):
        self.calls.append((method, url, headers, json_data))
        self.retries.append(kwargs.get("retries"))
        for needle, handler in self.routes:
            if needle in url:
                return handler(method, url, headers or {}, json_data)
        return Response(404, {}, b"{}", url)


class StardayFakeRoutes:
    """Stateful fake for the Star Member Day endpoints."""

    def __init__(self, code=None, free_count=2, draw_results=None,
                 complete_ok=True, must_province="31", star_level=4):
        self.code = code or telecom.datetime.now(BJT).strftime("%Y%m%d")
        self.free_count = free_count
        self.draw_results = list(draw_results or [{"rewardId": 0, "productName": "谢谢参与"}])
        self.complete_ok = complete_ok
        self.done = set()
        self.must_province = must_province
        self.star_level = star_level
        self.complete_calls = []
        self.lottery_calls = 0

    def handler(self, method, url, headers, json_data):
        if "/nstars/api/account/userinfo" in url:
            return _envelope({"userInfo": {"loginName": "189****5678"}})
        if "/mallactive/api/account/must" in url:
            return _envelope({"deviceNo": "189****5678", "phone": "189****5678",
                              "provinceId": self.must_province,
                              "starLevel": self.star_level})
        if "/mallactive/api/v917/activity/home" in url:
            tasks = []
            for row in _home(self.code)["taskList"]:
                row = dict(row)
                if row["taskType"] in self.done:
                    row["isFinished"] = 1
                tasks.append(row)
            return _envelope(_home(self.code, tasks=tasks))
        if "/mallactive/api/v917/complete" in url:
            task = (json_data or {}).get("taskType")
            self.complete_calls.append(task)
            if self.complete_ok:
                self.done.add(task)
            return _envelope(None)
        if "/mallactive/api/game/gameInfo" in url:
            return _envelope(_game_info())
        if "/mallactive/api/game/freeCount" in url:
            return _envelope(self.free_count)
        if "/mallactive/api/game/lottery" in url:
            self.lottery_calls += 1
            self.free_count = max(0, self.free_count - 1)
            result = self.draw_results.pop(0) if self.draw_results else {"rewardId": 0, "productName": "谢谢参与"}
            if isinstance(result, tuple):
                return _envelope(None, code=result[0], msg=result[1])
            return _envelope(result)
        if "/mallactive/api/v917/getSkillId" in url:
            return _envelope(None)
        if "/mallactive/api/coupon/usedcoupon" in url:
            return _envelope([])
        return _envelope(None)

    def routes(self):
        return [("/mallactive/", self.handler), ("/nstars/", self.handler)]


class StardayClientTests(unittest.TestCase):
    def _client(self, routes):
        acc = telecom.TelecomAccount(index=1, phone="18912345678",
                                     app_token="V1.0FAKETOKEN", uid="1000000001",
                                     target_id="fake0000")
        client = telecom.TelecomClient(acc, FakeHttp(routes))
        client._nstars_cookie = "V1.0FAKECOOKIE"
        client._nstars_channel = "HGOKHD"
        client._starday_info = {"provinceId": "31", "starLevel": 4}
        return client

    def test_call_rejects_unlisted_endpoint(self):
        http = FakeHttp([("/mallactive/", StardayFakeRoutes().handler)])
        client = telecom.TelecomClient(telecom.TelecomAccount(index=1), http)
        ok, _data, code, _msg, _t = client.starday_call("GET", "/mallactive/api/game/extra")
        self.assertFalse(ok)
        self.assertEqual(code, "ENDPOINT")
        self.assertEqual(http.calls, [])
        ok, _data, code, _msg, _t = client.starday_call("POST", "/mallactive/api/game/freeCount")
        self.assertFalse(ok)
        self.assertEqual(code, "ENDPOINT")
        self.assertEqual(http.calls, [])

    def test_call_non_json_200_is_transport_failure(self):
        client = self._client([
            ("/nstars/api/account/userinfo", lambda m, u, h, j: Response(200, {}, b"<html>WAF</html>", u)),
        ])
        ok, _data, code, _msg, transport = client.starday_call(
            "GET", "/nstars/api/account/userinfo")
        self.assertFalse(ok)
        self.assertEqual(code, "BAD_BODY")
        self.assertTrue(transport)

    def test_call_requires_err_code_and_http_200(self):
        client = self._client([
            ("/nstars/api/account/userinfo", lambda m, u, h, j: _envelope(None, code="1001", msg="繁忙")),
            ("/mallactive/api/account/must", lambda m, u, h, j: Response(500, {}, b"{}", u)),
        ])
        ok, _data, code, _msg, transport = client.starday_call(
            "GET", "/nstars/api/account/userinfo")
        self.assertFalse(ok)
        self.assertEqual(code, "1001")
        self.assertFalse(transport)
        ok, _data, _code, _msg, transport = client.starday_call(
            "GET", "/mallactive/api/account/must")
        self.assertFalse(ok)
        self.assertTrue(transport)

    def test_call_disables_http_retry_for_mutations(self):
        routes = StardayFakeRoutes()
        client = self._client(routes.routes())
        client.starday_call("GET", "/mallactive/api/game/freeCount",
                            params=telecom._starday_game_params(client))
        client.starday_call("GET", "/mallactive/api/game/lottery",
                            params=telecom._starday_game_params(client))
        client.starday_call("POST", "/mallactive/api/v917/complete",
                            json_data={"activityId": "20261217", "taskType": "VIEW_PAGE_STARDAY"})
        self.assertEqual(client.http.retries, [None, 1, 1])

    def test_call_412_and_429_are_transport_failures(self):
        for status in (412, 429):
            with self.subTest(status=status):
                client = self._client([
                    ("/nstars/api/account/userinfo",
                     lambda m, u, h, j, s=status: Response(s, {}, b"{}", u)),
                ])
                ok, _data, _code, _msg, transport = client.starday_call(
                    "GET", "/nstars/api/account/userinfo")
                self.assertFalse(ok)
                self.assertTrue(transport)

    def test_prepare_auth_skips_cache_from_other_app_token(self):
        routes = StardayFakeRoutes()
        client = self._client(routes.routes())
        client.uid = ""
        calls = []

        def kv(redis_key, state_file, *args, **kwargs):
            calls.append(redis_key)
            if redis_key == client.redis_key:
                return {"phone": "18900000000", "app_token": "V1.0FAKEOLD"}
            return {}

        with patch.object(telecom, "load_kv_state", side_effect=kv), \
             patch.object(telecom.TelecomClient, "nstars_login", return_value=False), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.assertFalse(client.starday_prepare_auth())
        self.assertNotIn("18900000000", str(client.phone))
        self.assertEqual(routes.lottery_calls, 0)

    def test_prepare_auth_rotated_token_restores_phone_metadata_only(self):
        routes = StardayFakeRoutes()
        acc = telecom.TelecomAccount(index=1, phone="", app_token="V1.0FAKENEW",
                                     uid="1000000001", target_id="fake0000")
        client = telecom.TelecomClient(acc, FakeHttp(routes.routes()))

        def kv(redis_key, state_file, *args, **kwargs):
            if redis_key == client.redis_key:
                return {"phone": "18912345678", "app_token": "V1.0FAKEOLD",
                        "uid": "1000000001", "cookie": "V1.0FAKEOLDCOOKIE",
                        "sign": "V1.0FAKEOLDSIGN"}
            return {}

        with patch.object(telecom, "load_kv_state", side_effect=kv), \
             patch.object(telecom.TelecomClient, "nstars_login", return_value=False), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.assertFalse(client.starday_prepare_auth())
        self.assertEqual(client.phone, "18912345678")
        self.assertEqual(client.cookie, "")
        self.assertEqual(client.sign, "")

    def test_starday_identity_key_uses_verified_fields_not_local_phone(self):
        routes = StardayFakeRoutes()
        client = self._client(routes.routes())
        self.assertEqual(client.starday_identity_key(), "")
        client._nstars_info = {"userInfo": {"loginName": "189****5678"}}
        client._starday_info = {"deviceNo": "189****5678", "phone": "189****5678"}
        key = client.starday_identity_key()
        self.assertTrue(key.startswith("verified:uid:"))
        self.assertNotIn("18912345678", key)
        self.assertNotIn("189****5678", key)
        # The server-returned mask is an identity gate only: with a configured
        # uid, re-masking or omitting must fields cannot fork the ledger.
        client._starday_info = {"deviceNo": "189****5678"}
        self.assertEqual(client.starday_identity_key(), key)
        client._starday_info = {"deviceNo": "18*********8", "phone": "18*********8"}
        self.assertEqual(client.starday_identity_key(), key)
        client._nstars_info = {"userInfo": {"loginName": "18*********8"}}
        self.assertEqual(client.starday_identity_key(), key)
        # Even a fully re-masked pair on the same uid keeps one ledger key.
        client._nstars_info = {"userInfo": {"loginName": "1***********8"}}
        client._starday_info = {"deviceNo": "1***********8", "phone": "1***********8"}
        self.assertEqual(client.starday_identity_key(), key)
        # Local Cloud189 phone fallback must not change the ledger identity.
        client.phone = "18999999999"
        self.assertEqual(client.starday_identity_key(), key)
        # Masked display values are still required before any key exists.
        client._nstars_info = {}
        client._starday_info = {}
        self.assertEqual(client.starday_identity_key(), "")
        client._nstars_info = {"userInfo": {"loginName": "189****5678"}}
        client._starday_info = {"deviceNo": "189****5678", "phone": "189****5678"}
        # Rotating app_token for the same uid keeps the same ledger (pending
        # hold and daily count survive credential renewal).
        rotated = self._client(routes.routes())
        rotated.app_token = "V1.0FAKEOTHERTOKEN"
        rotated._nstars_info = {"userInfo": {"loginName": "189****5678"}}
        rotated._starday_info = {"deviceNo": "189****5678", "phone": "189****5678"}
        self.assertEqual(rotated.starday_identity_key(), key)
        # A different uid keeps colliding masks isolated.
        other = self._client(routes.routes())
        other.uid = "1000000099"
        other._nstars_info = {"userInfo": {"loginName": "189****5678"}}
        other._starday_info = {"deviceNo": "189****5678", "phone": "189****5678"}
        self.assertNotEqual(other.starday_identity_key(), key)
        # Without a configured uid the verified mask plus app_token digest is
        # the preserved fallback; no credential leaves a mask-only key.
        legacy = self._client(routes.routes())
        legacy.uid = ""
        legacy._nstars_info = {"userInfo": {"loginName": "189****5678"}}
        legacy._starday_info = {"deviceNo": "189****5678", "phone": "189****5678"}
        legacy_key = legacy.starday_identity_key()
        self.assertTrue(legacy_key.startswith("verified:189****5678|cred:"))
        legacy.app_token = ""
        self.assertEqual(legacy.starday_identity_key(), "verified:189****5678")

    def test_validate_requires_both_masked_matches(self):
        routes = StardayFakeRoutes()
        client = self._client(routes.routes())
        self.assertTrue(client.starday_validate())
        bad = self._client([
            ("/nstars/api/account/userinfo", lambda m, u, h, j: _envelope({"userInfo": {"loginName": "189****0000"}})),
            ("/mallactive/api/account/must", lambda m, u, h, j: _envelope({"deviceNo": "189****5678"})),
        ])
        self.assertFalse(bad.starday_validate())
        bad2 = self._client([
            ("/nstars/api/account/userinfo", lambda m, u, h, j: _envelope({"userInfo": {"loginName": "189****5678"}})),
            ("/mallactive/api/account/must", lambda m, u, h, j: _envelope({"deviceNo": "189****0000", "phone": "1"})),
        ])
        self.assertFalse(bad2.starday_validate())

    def test_prepare_auth_uses_cached_cookie_without_login(self):
        routes = StardayFakeRoutes()
        client = self._client(routes.routes())
        owner = client.nstars_owner_digest()
        with patch.object(telecom, "load_kv_state",
                          return_value={"phone": "18912345678",
                                        "app_token": "V1.0FAKETOKEN",
                                        "nstars_cookie": "V1.0FAKECOOKIE",
                                        "nstars_channel": "HGOKHD",
                                        "nstars_owner": owner}), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.assertTrue(client.starday_prepare_auth())
        hosts = {_host(u) for _m, u, _h, _j in client.http.calls}
        self.assertEqual(hosts, {"apps.telefen.com"})

    def test_prepare_auth_rejects_cached_cookie_without_matching_owner(self):
        routes = StardayFakeRoutes()
        client = self._client(routes.routes())
        with patch.object(telecom, "load_kv_state",
                          return_value={"phone": "18912345678",
                                        "app_token": "V1.0FAKETOKEN",
                                        "nstars_cookie": "V1.0FAKEOLDCOOKIE",
                                        "nstars_channel": "HGOKHD",
                                        "nstars_owner": "0000000000000000"}), \
             patch.object(telecom.TelecomClient, "nstars_login", return_value=False), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.assertFalse(client.starday_prepare_auth())
        self.assertEqual(client.http.calls, [])

    def test_nstars_prepare_auth_adopts_legacy_cache_without_owner(self):
        routes = StardayFakeRoutes()
        client = self._client(routes.routes())
        with patch.object(telecom, "load_kv_state",
                          return_value={"phone": "18912345678",
                                        "app_token": "V1.0FAKETOKEN",
                                        "uid": "1000000001",
                                        "nstars_cookie": "V1.0FAKELEGACY",
                                        "nstars_channel": "HGOKHD"}), \
             patch.object(telecom.TelecomClient, "nstars_login", return_value=False) as login, \
             patch("sys.stdout", new_callable=io.StringIO):
            self.assertTrue(client.nstars_prepare_auth())
            self.assertFalse(login.called)
            # Legacy cache stays unowned so stricter consumers still require a
            # fresh owner-bound session.
            self.assertEqual(client._nstars_owner, "")
            self.assertFalse(client.starday_prepare_auth())

    def test_nstars_prepare_auth_rejects_foreign_owner_cache(self):
        routes = StardayFakeRoutes()
        client = self._client(routes.routes())
        with patch.object(telecom, "load_kv_state",
                          return_value={"phone": "18912345678",
                                        "nstars_cookie": "V1.0FAKEOLD",
                                        "nstars_channel": "HGOKHD",
                                        "nstars_owner": "0000000000000000"}), \
             patch.object(telecom.TelecomClient, "nstars_login", return_value=False) as login, \
             patch("sys.stdout", new_callable=io.StringIO):
            self.assertFalse(client.nstars_prepare_auth())
        self.assertTrue(login.called)
        self.assertEqual(client.http.calls, [])

    def test_nstars_login_records_owner_digest(self):
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome 库，跳过测试")
        routes = StardayFakeRoutes()

        def getsingle(method, url, headers, json_data):
            return Response(200, {}, f"<Ticket>{_FAKE_TICKET_HEX}</Ticket>".encode(), url)

        def tparse(method, url, headers, json_data):
            return Response(302, {"Location": "https://apps.telefen.com/nstars/iage?channel=HGOKHD",
                                  "Set-Cookie": "newmallsession=V1.0FAKELOGIN; Path=/"}, b"", url)

        def landing(method, url, headers, json_data):
            return Response(200, {}, b"<html>ok</html>", url)

        client = self._client([("clientXML", getsingle), ("/home/tparse", tparse),
                               ("/nstars/iage", landing)] + routes.routes())
        with patch("sys.stdout", new_callable=io.StringIO):
            self.assertTrue(client.nstars_login())
        self.assertEqual(client._nstars_owner, client.nstars_owner_digest())

    def test_prepare_auth_falls_back_to_official_login_chain(self):
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome 库，跳过测试")
        routes = StardayFakeRoutes()
        route_list = routes.routes()

        def getsingle(method, url, headers, json_data):
            return Response(200, {}, f"<Ticket>{_FAKE_TICKET_HEX}</Ticket>".encode(), url)

        def tparse(method, url, headers, json_data):
            return Response(302, {"Location": "https://apps.telefen.com/nstars/iage?channel=HGOKHD",
                                  "Set-Cookie": "newmallsession=V1.0FAKELOGIN; Path=/"}, b"", url)

        def tparse_landing(method, url, headers, json_data):
            return Response(200, {}, b"<html>ok</html>", url)

        http_routes = [("clientXML", getsingle), ("/home/tparse", tparse),
                       ("/nstars/iage", tparse_landing)] + route_list
        client = self._client(http_routes)
        with patch.object(telecom, "load_kv_state", return_value={}), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.assertTrue(client.starday_prepare_auth())
        hosts = {_host(u) for _m, u, _h, _j in client.http.calls}
        self.assertTrue(hosts <= {"apps.telefen.com", "appgologinsz.189.cn"}, hosts)
        forbidden = {"iepose.cn", "qzz.io"}
        self.assertFalse({h for h in hosts
                          if any(h == d or h.endswith("." + d) for d in forbidden)}, hosts)


_REDIS_ENV = {"UPSTASH_REDIS_REST_URL": "https://r.example",
              "UPSTASH_REDIS_REST_TOKEN": "V1.0FAKE"}


class StardayFlowTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.dict(telecom.os.environ, _REDIS_ENV)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _client(self, routes):
        acc = telecom.TelecomAccount(index=1, phone="18912345678",
                                     app_token="V1.0FAKETOKEN", uid="1000000001",
                                     target_id="fake0000")
        client = telecom.TelecomClient(acc, FakeHttp(routes))
        client._nstars_cookie = "V1.0FAKECOOKIE"
        client._nstars_channel = "HGOKHD"
        client._starday_info = {"provinceId": "31", "starLevel": 4}
        return client

    def test_home_rejects_mismatched_structure(self):
        for home in (
            {"activeCode": "19990101", "gameId": telecom.STARDAY_GAME_ID_LOW, "taskList": []},
            {"activeCode": "20261217", "gameId": "OTHER", "taskList": []},
            {"activeCode": "20261217", "gameId": telecom.STARDAY_GAME_ID_LOW, "taskList": "x"},
        ):
            with self.subTest(home=home):
                code = telecom.datetime.now(BJT).strftime("%Y%m%d")
                client = self._client([
                    ("/mallactive/api/v917/activity/home", lambda m, u, h, j, d=home: _envelope(d))])
                with self.assertRaises(telecom.StardayError):
                    telecom._starday_home(client, code)

    def test_home_game_id_follows_star_level(self):
        code = telecom.datetime.now(BJT).strftime("%Y%m%d")
        for star, expected, other in (
            (4, telecom.STARDAY_GAME_ID_LOW, telecom.STARDAY_GAME_ID_HIGH),
            (5, telecom.STARDAY_GAME_ID_HIGH, telecom.STARDAY_GAME_ID_LOW),
            (7, telecom.STARDAY_GAME_ID_HIGH, telecom.STARDAY_GAME_ID_LOW),
        ):
            with self.subTest(star=star):
                home = _home(code, game_id=expected)
                client = self._client([
                    ("/mallactive/api/v917/activity/home",
                     lambda m, u, h, j, d=home: _envelope(d))])
                client._starday_info = {"provinceId": "31", "starLevel": star}
                self.assertEqual(telecom._starday_home(client, code), home)
                wrong = _home(code, game_id=other)
                client = self._client([
                    ("/mallactive/api/v917/activity/home",
                     lambda m, u, h, j, d=wrong: _envelope(d))])
                client._starday_info = {"provinceId": "31", "starLevel": star}
                with self.assertRaises(telecom.StardayError):
                    telecom._starday_home(client, code)

    def test_game_id_requires_valid_star_level(self):
        client = self._client([("/mallactive/", StardayFakeRoutes().handler)])
        for info in ({}, {"starLevel": "x"}, {"starLevel": 0}, {"starLevel": 8}):
            with self.subTest(info=info):
                client._starday_info = info
                with self.assertRaises(telecom.StardayError):
                    telecom._starday_game_id(client)

    def test_game_id_falls_back_to_nested_star_info(self):
        """No top-level starLevel: fall back to starInfo.starLevel (shape caveat)."""
        client = self._client([("/mallactive/", StardayFakeRoutes().handler)])
        client._starday_info = {"starInfo": {"starLevel": 6}}
        self.assertEqual(telecom._starday_game_id(client),
                         telecom.STARDAY_GAME_ID_HIGH)

    def test_game_params_use_star_level_app_id(self):
        routes = StardayFakeRoutes()
        client = self._client(routes.routes())
        for star, expected in ((3, telecom.STARDAY_GAME_ID_LOW),
                               (5, telecom.STARDAY_GAME_ID_HIGH)):
            with self.subTest(star=star):
                client._starday_info = {"starLevel": star}
                params = telecom._starday_game_params(client)
                self.assertEqual(params["appId"], expected)
                self.assertEqual(params["mchId"], "0")
                self.assertEqual(params["noload"], "true")

    def test_home_without_game_check_accepts_no_game_id(self):
        code = telecom.datetime.now(BJT).strftime("%Y%m%d")
        home = {"activeCode": code, "taskList": []}
        client = self._client([
            ("/mallactive/api/v917/activity/home", lambda m, u, h, j: _envelope(home))])
        self.assertEqual(telecom._starday_home(client, code, require_game=False), home)

    def test_complete_rejects_unknown_task_type(self):
        client = self._client([("/mallactive/", StardayFakeRoutes().handler)])
        with self.assertRaises(telecom.StardayError):
            telecom._starday_complete(client, "OTHER", "20261217")

    def test_draw_free_persists_pending_before_lottery_and_confirms_count(self):
        routes = StardayFakeRoutes(free_count=2, draw_results=[
            {"rewardId": 11, "productName": "5元话费券"},
            {"rewardId": 0, "productName": "谢谢参与"},
        ])
        client = self._client(routes.routes())
        state = {}
        saved = []
        events = []

        def fake_save(account_key, st, owner=""):
            saved.append(json.loads(json.dumps(st)))
            events.append(("save", st.get("pending") is not None))
            return True

        orig_sh = routes.handler

        def handler_with_events(method, url, headers, json_data):
            if "/mallactive/api/game/lottery" in url:
                events.append(("lottery", state.get("pending") is not None))
            return orig_sh(method, url, headers, json_data)

        routes.routes = lambda: [("/mallactive/", handler_with_events), ("/nstars/", handler_with_events)]
        client = self._client(routes.routes())
        with patch.object(telecom, "_starday_save_state", side_effect=fake_save):
            prizes, remaining, hold, warnings, failed = telecom._starday_draw_free(client, state, "acct")
        self.assertEqual(prizes, ["5元话费券", "谢谢参与"])
        self.assertEqual(remaining, 0)
        self.assertIsNone(hold)
        self.assertEqual(warnings, [])
        self.assertFalse(failed)
        self.assertEqual(len(saved), 6)
        self.assertIsNone(state.get("pending"))
        self.assertEqual(events, [("save", True), ("lottery", True), ("save", True), ("save", False),
                                  ("save", True), ("lottery", True), ("save", True), ("save", False)])

    def test_draw_free_stops_on_existing_pending(self):
        routes = StardayFakeRoutes(free_count=2)
        client = self._client(routes.routes())
        today = telecom.datetime.now(BJT).strftime("%Y-%m-%d")
        with patch.object(telecom, "_starday_save_state", return_value=True):
            prizes, remaining, hold, warnings, failed = telecom._starday_draw_free(
                client, {"pending": {"day": today}}, "acct")
        self.assertEqual(prizes, [])
        self.assertEqual(remaining, 2)
        self.assertIn("待核对", hold)
        self.assertTrue(failed)
        self.assertEqual(routes.lottery_calls, 0)

    def test_draw_free_clears_pending_from_previous_day(self):
        routes = StardayFakeRoutes(free_count=1, draw_results=[
            {"rewardId": 11, "productName": "5元话费券"}])
        client = self._client(routes.routes())
        state = {"pending": {"day": "2020-01-01", "before": 1}}
        with patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, remaining, hold, warnings, failed = telecom._starday_draw_free(client, state, "acct")
        self.assertEqual(prizes, ["5元话费券"])
        self.assertEqual(remaining, 0)
        self.assertIsNone(hold)
        self.assertFalse(failed)
        self.assertIsNone(state.get("pending"))
        self.assertTrue(any("过期" in w for w in warnings))

    def test_draw_free_game_rule_stop_replays_committed_prizes(self):
        def game_info(method, url, headers, json_data):
            return _envelope(_game_info(activity_id="99999"))
        routes = StardayFakeRoutes(free_count=3)
        client = self._client([("/mallactive/api/game/gameInfo", game_info)] + routes.routes())
        today = telecom.datetime.now(BJT).strftime("%Y-%m-%d")
        state = {"days": {today: {"attempts": 1, "prizes": ["5元话费券"]}}}
        with patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, remaining, hold, _warnings, failed = telecom._starday_draw_free(
                client, state, "acct")
        self.assertEqual(prizes, ["5元话费券"])
        self.assertIsNone(remaining)
        self.assertIn("停抽", hold)
        self.assertFalse(failed)

    def test_free_game_activity_id_rule_follows_star_level(self):
        now = telecom.datetime.now(BJT)
        for star, activity_id, expected in (
            (4, "52745", True),
            (4, "99999", False),
            (5, "99999", True),
            (5, "52745", True),
            (5, "not-a-number", False),
        ):
            with self.subTest(star=star, activity_id=activity_id):
                client = self._client([
                    ("/mallactive/api/game/gameInfo",
                     lambda m, u, h, j, a=activity_id: _envelope(_game_info(activity_id=a)))])
                client._starday_info = {"provinceId": "31", "starLevel": star}
                ready, note = telecom._starday_verify_free_game(client, now)
                self.assertEqual(ready, expected)
                self.assertEqual(note, "" if expected else "星盒免费规则或有效期不匹配，本轮停抽")

    def test_free_game_requires_jf_free_and_active_game(self):
        now = telecom.datetime.now(BJT)
        base = {"activityId": "52745", "isJfPay": 0, "price": 0, "status": 1,
                "startDate": "2026-01-01 00:00:00", "expireDay": "2099-12-31 00:00:00"}
        for field, value in (("isJfPay", 1), ("price", 1), ("status", 0)):
            with self.subTest(field=field):
                game = dict(base, **{field: value})
                client = self._client([
                    ("/mallactive/api/game/gameInfo",
                     lambda m, u, h, j, d=_envelope({"gameData": {"gameInfo": game}}): d)])
                ready, _note = telecom._starday_verify_free_game(client, now)
                self.assertFalse(ready)

    def test_draw_free_clean_rerun_replays_committed_prizes(self):
        routes = StardayFakeRoutes(free_count=0)
        client = self._client(routes.routes())
        today = telecom.datetime.now(BJT).strftime("%Y-%m-%d")
        state = {"days": {today: {"attempts": 1, "prizes": ["5元话费券"]}}}
        with patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, remaining, hold, _warnings, failed = telecom._starday_draw_free(
                client, state, "acct")
        self.assertEqual(prizes, ["5元话费券"])
        self.assertEqual(remaining, 0)
        self.assertIsNone(hold)
        self.assertFalse(failed)

    def test_draw_free_pending_replays_committed_prizes(self):
        routes = StardayFakeRoutes(free_count=2)
        client = self._client(routes.routes())
        today = telecom.datetime.now(BJT).strftime("%Y-%m-%d")
        state = {
            "pending": {"day": today, "before": 1},
            "days": {today: {"attempts": 1, "prizes": ["5元话费券"]}},
        }
        with patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, remaining, hold, _warnings, failed = telecom._starday_draw_free(
                client, state, "acct")
        self.assertEqual(prizes, ["5元话费券"])
        self.assertEqual(remaining, 2)
        self.assertIn("待核对", hold)
        self.assertTrue(failed)
        self.assertEqual(routes.lottery_calls, 0)

    def test_draw_free_stops_when_lock_lost_before_lottery(self):
        routes = StardayFakeRoutes(free_count=2)
        client = self._client(routes.routes())
        with patch.object(telecom, "_starday_save_state", return_value=True), \
             patch.object(telecom, "_starday_lock_owned", return_value=False), \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, _remaining, _hold, warnings, failed = telecom._starday_draw_free(
                client, {}, "acct", owner="V1.0FAKEOWNER")
        self.assertEqual(prizes, [])
        self.assertEqual(routes.lottery_calls, 0)
        self.assertTrue(failed)
        self.assertTrue(any("执行锁" in w for w in warnings))

    def test_draw_free_lottery_transport_error_raises_with_pending(self):
        routes = StardayFakeRoutes(free_count=1)

        def lottery_500(method, url, headers, json_data):
            return Response(500, {}, b"{}", url)

        client = self._client([("/mallactive/api/game/lottery", lottery_500)] + routes.routes())
        state = {}
        with patch.object(telecom, "_starday_save_state", return_value=True):
            with self.assertRaises(telecom.StardayError) as ctx:
                telecom._starday_draw_free(client, state, "acct")
        self.assertTrue(ctx.exception.transport)
        self.assertIsNotNone(state.get("pending"))

    def test_draw_free_unconfirmed_save_sends_nothing(self):
        routes = StardayFakeRoutes(free_count=2)
        client = self._client(routes.routes())
        state = {}
        with patch.object(telecom, "_starday_save_state", return_value=False) as save, \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, _remaining, _hold, warnings, failed = telecom._starday_draw_free(client, state, "acct")
        self.assertEqual(prizes, [])
        self.assertEqual(routes.lottery_calls, 0)
        self.assertIsNone(state.get("pending"))
        self.assertTrue(warnings)
        self.assertTrue(failed)
        self.assertGreaterEqual(save.call_count, 2)
        self.assertIsNone(save.call_args_list[-1].args[1].get("pending"))

    def test_draw_free_unconfirmed_count_keeps_pending(self):
        routes = StardayFakeRoutes(free_count=2, draw_results=[
            {"rewardId": 11, "productName": "5元话费券"}])
        routes.handler_orig = routes.handler

        def handler(method, url, headers, json_data):
            if "/mallactive/api/game/lottery" in url:
                routes.lottery_calls += 1
                return _envelope({"rewardId": 11, "productName": "5元话费券"})
            return routes.handler_orig(method, url, headers, json_data)

        client = self._client([("/mallactive/", handler), ("/nstars/", handler)])
        state = {}
        with patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, remaining, _hold, warnings, failed = telecom._starday_draw_free(client, state, "acct")
        self.assertEqual(prizes, [])
        self.assertEqual(remaining, 2)
        self.assertIsNotNone(state.get("pending"))
        self.assertEqual(state["pending"].get("prize"), "5元话费券")
        self.assertTrue(warnings)
        self.assertTrue(failed)

    def test_draw_free_pending_checked_before_game_rule(self):
        def game_info(method, url, headers, json_data):
            return _envelope(_game_info(activity_id="99999"))
        routes = StardayFakeRoutes(free_count=2)
        client = self._client([("/mallactive/api/game/gameInfo", game_info)] + routes.routes())
        today = telecom.datetime.now(BJT).strftime("%Y-%m-%d")
        with patch.object(telecom, "_starday_save_state", return_value=True):
            prizes, _remaining, hold, _warnings, failed = telecom._starday_draw_free(
                client, {"pending": {"day": today}}, "acct")
        self.assertEqual(prizes, [])
        self.assertIn("待核对", hold)
        self.assertTrue(failed)
        self.assertEqual(routes.lottery_calls, 0)

    def test_draw_free_no_prize_business_code_maps_to_loss(self):
        routes = StardayFakeRoutes(free_count=1, draw_results=[("0009", "很遗憾，未中奖")])
        client = self._client(routes.routes())
        state = {}
        with patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, remaining, _hold, warnings, failed = telecom._starday_draw_free(client, state, "acct")
        self.assertEqual(prizes, ["谢谢参与"])
        self.assertEqual(remaining, 0)
        self.assertEqual(warnings, [])
        self.assertFalse(failed)

    def test_draw_free_other_business_code_clears_pending_and_rolls_back(self):
        routes = StardayFakeRoutes(free_count=1, draw_results=[("1010", "活动火爆")])
        client = self._client(routes.routes())
        state = {}
        with patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, _remaining, _hold, warnings, failed = telecom._starday_draw_free(client, state, "acct")
        self.assertEqual(prizes, [])
        self.assertIsNone(state.get("pending"))
        today = telecom.datetime.now(BJT).strftime("%Y-%m-%d")
        self.assertEqual(state["days"][today]["attempts"], 0)
        self.assertTrue(warnings)
        self.assertTrue(failed)

    def test_draw_free_missing_business_code_keeps_pending(self):
        routes = StardayFakeRoutes(free_count=1)

        def lottery_missing_code(method, url, headers, json_data):
            return Response(200, {"Content-Type": "application/json"},
                            json.dumps({"data": None}).encode(), url)

        client = self._client([("/mallactive/api/game/lottery", lottery_missing_code)] + routes.routes())
        state = {}
        with patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, _remaining, _hold, warnings, failed = telecom._starday_draw_free(
                client, state, "acct")
        self.assertEqual(prizes, [])
        self.assertIsNotNone(state.get("pending"))
        self.assertTrue(failed)
        self.assertTrue(warnings)

    def test_draw_free_http_error_with_loss_body_is_not_a_loss(self):
        routes = StardayFakeRoutes(free_count=1)

        def lottery_http_500(method, url, headers, json_data):
            return Response(500, {"Content-Type": "application/json"},
                            json.dumps({"errCode": "0009", "errMsg": "未中奖"}).encode(), url)

        client = self._client([("/mallactive/api/game/lottery", lottery_http_500)] + routes.routes())
        state = {}
        with patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            with self.assertRaises(telecom.StardayError) as ctx:
                telecom._starday_draw_free(client, state, "acct")
        self.assertTrue(ctx.exception.transport)

    def test_draw_free_stops_on_day_rollover(self):
        routes = StardayFakeRoutes(free_count=3)
        client = self._client(routes.routes())
        today = telecom.datetime.now(BJT).strftime("%Y-%m-%d")
        with patch.object(telecom, "_starday_today", side_effect=[today, "2099-01-01"]), \
             patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, _remaining, hold, warnings, failed = telecom._starday_draw_free(
                client, {}, "acct")
        self.assertEqual(prizes, [])
        self.assertIsNone(hold)
        self.assertFalse(failed)
        self.assertEqual(routes.lottery_calls, 0)
        self.assertTrue(any("跨日" in w for w in warnings))

    def test_draw_free_rechecks_day_after_pending_save(self):
        routes = StardayFakeRoutes(free_count=3)
        client = self._client(routes.routes())
        today = telecom.datetime.now(BJT).strftime("%Y-%m-%d")
        with patch.object(telecom, "_starday_today", side_effect=[today, today, "2099-01-01"]), \
             patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, _remaining, _hold, warnings, failed = telecom._starday_draw_free(
                client, {}, "acct")
        self.assertEqual(prizes, [])
        self.assertFalse(failed)
        self.assertEqual(routes.lottery_calls, 0)

    def test_draw_free_stops_when_game_rule_mismatch(self):
        def game_info(method, url, headers, json_data):
            return _envelope(_game_info(activity_id="99999"))
        routes = StardayFakeRoutes(free_count=3)
        client = self._client([("/mallactive/api/game/gameInfo", game_info)] + routes.routes())
        with patch.object(telecom, "_starday_save_state", return_value=True):
            prizes, remaining, hold, warnings, failed = telecom._starday_draw_free(client, {}, "acct")
        self.assertEqual(prizes, [])
        self.assertIsNone(remaining)
        self.assertIn("停抽", hold)
        self.assertFalse(failed)
        self.assertEqual(routes.lottery_calls, 0)

    def test_draw_free_respects_daily_cap(self):
        routes = StardayFakeRoutes(free_count=15)
        routes.draw_results = [{"rewardId": 0, "productName": "谢谢参与"}] * 15
        client = self._client(routes.routes())
        state = {}
        with patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, _remaining, _hold, warnings, failed = telecom._starday_draw_free(client, state, "acct")
        self.assertEqual(len(prizes), telecom.STARDAY_MAX_DAILY_DRAWS)
        self.assertEqual(routes.lottery_calls, telecom.STARDAY_MAX_DAILY_DRAWS)
        self.assertEqual(warnings, [])
        self.assertFalse(failed)

    def test_draw_free_uses_run_day_for_journal_and_pending(self):
        routes = StardayFakeRoutes(free_count=1, draw_results=[
            {"rewardId": 11, "productName": "5元话费券"}])
        client = self._client(routes.routes())
        run_day = "2026-12-18"
        state = {}
        saved = []

        def fake_save(account_key, st, owner=""):
            saved.append(json.loads(json.dumps(st)))
            return True

        def clock(now=None):
            return "2099-01-01" if now is not None else run_day

        with patch.object(telecom, "_starday_today", side_effect=clock), \
             patch.object(telecom, "_starday_save_state", side_effect=fake_save), \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, _remaining, _hold, warnings, failed = telecom._starday_draw_free(
                client, state, "acct", run_day=run_day)
        self.assertEqual(prizes, ["5元话费券"])
        self.assertFalse(failed)
        self.assertEqual(warnings, [])
        self.assertEqual(state["days"][run_day]["attempts"], 1)
        self.assertEqual(state["days"][run_day]["prizes"], ["5元话费券"])
        self.assertNotIn("2099-01-01", state["days"])
        self.assertEqual({s["pending"]["day"] for s in saved if s.get("pending")},
                         {run_day})


class StardayExecuteTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.dict(telecom.os.environ, _REDIS_ENV)
        patcher.start()
        self.addCleanup(patcher.stop)
        start = patch.object(telecom, "STARDAY_START_DAY", _FAKE_START)
        start.start()
        self.addCleanup(start.stop)
        end = patch.object(telecom, "STARDAY_END_DAY", _FAKE_END)
        end.start()
        self.addCleanup(end.stop)

    def _client(self, routes):
        acc = telecom.TelecomAccount(index=1, phone="18912345678")
        client = telecom.TelecomClient(acc, FakeHttp(routes))
        client._nstars_cookie = "V1.0FAKECOOKIE"
        client._nstars_channel = "HGOKHD"
        client._starday_info = {"provinceId": "31", "starLevel": 4}
        return client

    def test_execute_completes_tasks_and_emits_report_lines(self):
        routes = StardayFakeRoutes(free_count=0)
        client = self._client(routes.routes())
        with patch.object(telecom, "STARDAY_YUNZHI_CODE", ""), \
             patch.object(telecom, "STARDAY_COUPON_ID", ""), \
             patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            prizes, remaining, warnings = telecom._starday_execute(client, {}, "acct")
        text = out.getvalue()
        self.assertEqual(prizes, [])
        self.assertEqual(-1 if remaining is None else remaining, 0)
        self.assertEqual(warnings, [])
        self.assertEqual(set(routes.done), set(telecom.STARDAY_TASKS))
        self.assertIn("• 星享: 【每日任务 4/4 · 云智 跳过", text)
        self.assertIn("• 星盒剩余: 【0】", text)
        res = extract_for("telecom.py", f"👤 用户: 【189****5678】\n{text}")
        self.assertTrue(any("星享:" in line for line in res["lines"]))
        self.assertTrue(any("星盒剩余 0" in line for line in res["lines"]))

    def test_execute_warnings_stay_clear_of_error_keywords(self):
        routes = StardayFakeRoutes(free_count=1, complete_ok=False,
                                   draw_results=[("1010", "操作失败：会话失效")])
        client = self._client(routes.routes())
        with patch.object(telecom, "STARDAY_YUNZHI_CODE", ""), \
             patch.object(telecom, "STARDAY_COUPON_ID", ""), \
             patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            with self.assertRaises(telecom.StardayError):
                telecom._starday_execute(client, {}, "acct")
        warn_lines = [ln for ln in out.getvalue().splitlines() if "⚠️" in ln]
        self.assertTrue(warn_lines)
        for ln in warn_lines:
            for kw in ("失败", "失效", "异常", "错误", "401", "403", "超时", "无法", "Traceback"):
                self.assertNotIn(kw, ln)

    def test_execute_unconfirmed_task_raises_failure(self):
        routes = StardayFakeRoutes(free_count=0, complete_ok=False)
        client = self._client(routes.routes())
        with patch.object(telecom, "STARDAY_YUNZHI_CODE", ""), \
             patch.object(telecom, "STARDAY_COUPON_ID", ""), \
             patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            with self.assertRaises(telecom.StardayError) as ctx:
                telecom._starday_execute(client, {}, "acct")
        self.assertFalse(ctx.exception.transport)

    def test_execute_yunzhi_unconfirmed_raises_failure(self):
        routes = StardayFakeRoutes(free_count=0)

        def home(method, url, headers, json_data):
            if "activeCode=202610171" in url:
                return _envelope({"activeCode": "202610171", "taskList": [
                    {"taskType": "YUNZHI_OPEN", "isFinished": 0}]})
            return routes.handler(method, url, headers, json_data)

        def yz_buy(method, url, headers, json_data):
            return _envelope("2")

        client = self._client([("/mallactive/api/v917/activity/home", home),
                               ("/mallactive/api/v917/yzOrderIsBuy", yz_buy)] + routes.routes())
        with patch.object(telecom, "STARDAY_YUNZHI_CODE", "202610171"), \
             patch.object(telecom, "STARDAY_COUPON_ID", ""), \
             patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            with self.assertRaises(telecom.StardayError) as ctx:
                telecom._starday_execute(client, {}, "acct")
        self.assertFalse(ctx.exception.transport)
        self.assertIn("云智 已开通，登记未确认", out.getvalue())

    def test_execute_yunzhi_home_skips_game_check(self):
        routes = StardayFakeRoutes(free_count=0)

        def home(method, url, headers, json_data):
            code = telecom.datetime.now(BJT).strftime("%Y%m%d")
            if "activeCode=202610171" in url:
                return _envelope({"activeCode": "202610171", "taskList": [
                    {"taskType": "YUNZHI_OPEN", "isFinished": 1}]})
            return routes.handler(method, url, headers, json_data)

        client = self._client([("/mallactive/api/v917/activity/home", home)] + routes.routes())
        with patch.object(telecom, "STARDAY_YUNZHI_CODE", "202610171"), \
             patch.object(telecom, "STARDAY_COUPON_ID", ""), \
             patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            telecom._starday_execute(client, {}, "acct")
        self.assertIn("云智 已完成", out.getvalue())

    def test_execute_transport_failure_on_complete_propagates(self):
        routes = StardayFakeRoutes(free_count=0)

        def complete_500(method, url, headers, json_data):
            return Response(500, {}, b"{}", url)

        route_list = [("/mallactive/api/v917/complete", complete_500)] + routes.routes()
        client = self._client(route_list)
        with patch.object(telecom, "STARDAY_YUNZHI_CODE", ""), \
             patch.object(telecom, "STARDAY_COUPON_ID", ""):
            with self.assertRaises(telecom.StardayError) as ctx:
                telecom._starday_execute(client, {}, "acct")
        self.assertTrue(ctx.exception.transport)

    def test_execute_hold_pending_raises_failure(self):
        routes = StardayFakeRoutes(free_count=1)
        client = self._client(routes.routes())
        today = telecom.datetime.now(BJT).strftime("%Y-%m-%d")
        state = {"pending": {"day": today, "before": 1}}
        with patch.object(telecom, "STARDAY_YUNZHI_CODE", ""), \
             patch.object(telecom, "STARDAY_COUPON_ID", ""), \
             patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            with self.assertRaises(telecom.StardayError) as ctx:
                telecom._starday_execute(client, state, "acct")
        self.assertFalse(ctx.exception.transport)
        self.assertEqual(routes.lottery_calls, 0)

    def test_execute_stops_mutations_after_campaign_end(self):
        routes = StardayFakeRoutes(free_count=2)
        client = self._client(routes.routes())
        today = telecom.datetime.now(BJT).strftime("%Y-%m-%d")
        state = {"days": {today: {"attempts": 1, "prizes": ["5元话费券"]}}}
        with patch.object(telecom, "STARDAY_START_DAY", "2020-01-01"), \
             patch.object(telecom, "STARDAY_END_DAY", "2020-01-02"), \
             patch.object(telecom, "STARDAY_YUNZHI_CODE", ""), \
             patch.object(telecom, "STARDAY_COUPON_ID", ""), \
             patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            with self.assertRaises(telecom.StardayError):
                telecom._starday_execute(client, state, "acct")
        self.assertEqual(routes.lottery_calls, 0)
        self.assertEqual(routes.complete_calls, [])
        self.assertIn("• 星盒: 【5元话费券】", out.getvalue())

    def test_execute_replays_committed_prizes_under_entry_day(self):
        run_day = "2026-12-18"
        routes = StardayFakeRoutes(code=run_day.replace("-", ""), free_count=0)
        client = self._client(routes.routes())
        state = {"days": {run_day: {"attempts": 1, "prizes": ["5元话费券"]}}}
        windows = [True] * (1 + 2 * len(telecom.STARDAY_TASKS)) + [False]
        with patch.object(telecom, "datetime", _frozen_clock(run_day, "2026-12-19")), \
             patch.object(telecom, "_starday_within_window", side_effect=windows), \
             patch.object(telecom, "STARDAY_YUNZHI_CODE", ""), \
             patch.object(telecom, "STARDAY_COUPON_ID", ""), \
             patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            with self.assertRaises(telecom.StardayError):
                telecom._starday_execute(client, state, "acct")
        self.assertEqual(routes.lottery_calls, 0)
        self.assertIn("• 星盒: 【5元话费券】", out.getvalue())
        self.assertIn("已超活动期", out.getvalue())

    def test_execute_stops_draw_when_clock_crosses_midnight(self):
        run_day = "2026-12-18"
        routes = StardayFakeRoutes(code=run_day.replace("-", ""), free_count=2,
                                   draw_results=[{"rewardId": 11, "productName": "5元话费券"}])
        client = self._client(routes.routes())
        state = {"days": {run_day: {"attempts": 0, "prizes": []}}}
        with patch.object(telecom, "datetime", _frozen_clock(run_day, "2026-12-19")), \
             patch.object(telecom, "_starday_within_window", return_value=True), \
             patch.object(telecom, "STARDAY_YUNZHI_CODE", ""), \
             patch.object(telecom, "STARDAY_COUPON_ID", ""), \
             patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, _remaining, warnings = telecom._starday_execute(client, state, "acct")
        self.assertEqual(prizes, [])
        self.assertEqual(routes.lottery_calls, 0)
        self.assertTrue(any("跨日" in w for w in warnings))
        self.assertEqual(state["days"][run_day]["attempts"], 0)
        self.assertEqual(state["days"][run_day]["prizes"], [])
        self.assertNotIn("2026-12-19", state["days"])

    def test_execute_rechecks_window_after_lock_before_submit(self):
        routes = StardayFakeRoutes(free_count=0)
        client = self._client(routes.routes())
        # True/False per task: admission window passes, the recheck after the
        # lock GET does not. The final False is the post-loop campaign gate.
        windows = [True, False] * len(telecom.STARDAY_TASKS) + [False, False]
        with patch.object(telecom, "STARDAY_YUNZHI_CODE", ""), \
             patch.object(telecom, "STARDAY_COUPON_ID", ""), \
             patch.object(telecom, "_starday_lock_owned", return_value=True), \
             patch.object(telecom, "_starday_within_window", side_effect=windows), \
             patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            with self.assertRaises(telecom.StardayError):
                telecom._starday_execute(client, {}, "acct", owner="owner")
        self.assertEqual(routes.complete_calls, [])
        warn_lines = [ln for ln in out.getvalue().splitlines() if "⚠️" in ln]
        self.assertTrue(any("已超活动期，未提交" in ln for ln in warn_lines))
        for ln in warn_lines:
            for kw in ("失败", "失效", "异常", "错误", "401", "403", "超时", "无法", "Traceback"):
                self.assertNotIn(kw, ln)

    def test_execute_yunzhi_rechecks_window_after_lock_before_submit(self):
        routes = StardayFakeRoutes(free_count=0)

        def home(method, url, headers, json_data):
            if "activeCode=202610171" in url:
                return _envelope({"activeCode": "202610171", "taskList": [
                    {"taskType": "YUNZHI_OPEN", "isFinished": 0}]})
            return routes.handler(method, url, headers, json_data)

        def yz_buy(method, url, headers, json_data):
            return _envelope("2")

        client = self._client([("/mallactive/api/v917/activity/home", home),
                               ("/mallactive/api/v917/yzOrderIsBuy", yz_buy)] + routes.routes())
        # Admission window passes through the daily loop and the Yunzhi gate;
        # the recheck after the lock GET fails, as does the post-loop gate.
        windows = [True] * (1 + 2 * len(telecom.STARDAY_TASKS) + 1) + [False, False]
        with patch.object(telecom, "STARDAY_YUNZHI_CODE", "202610171"), \
             patch.object(telecom, "STARDAY_COUPON_ID", ""), \
             patch.object(telecom, "_starday_lock_owned", return_value=True), \
             patch.object(telecom, "_starday_within_window", side_effect=windows), \
             patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            with self.assertRaises(telecom.StardayError):
                telecom._starday_execute(client, {}, "acct", owner="owner")
        self.assertNotIn("YUNZHI_OPEN", routes.complete_calls)
        self.assertIn("云智奖励登记：已超活动期，未提交", out.getvalue())
        self.assertIn("云智 已开通，登记未提交", out.getvalue())

    def test_execute_prize_reward_badge_only_for_real_prize(self):
        routes = StardayFakeRoutes(free_count=2, draw_results=[
            {"rewardId": 5, "productName": "2元话费券"},
            {"rewardId": 0, "productName": "谢谢参与"},
        ])
        client = self._client(routes.routes())
        with patch.object(telecom, "STARDAY_YUNZHI_CODE", ""), \
             patch.object(telecom, "STARDAY_COUPON_ID", ""), \
             patch.object(telecom, "_starday_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            telecom._starday_execute(client, {}, "acct")
        res = extract_for("telecom.py", f"👤 用户: 【189****5678】\n{out.getvalue()}")
        rewards = [t for k, t in res["badges"] if k == "reward"]
        self.assertIn("星盒 2元话费券", rewards)
        self.assertFalse(any("谢谢参与" in t for t in rewards))


class StardayModeTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.dict(telecom.os.environ, _REDIS_ENV)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_off_window_is_noop_without_network(self):
        with patch.object(telecom, "STARDAY_START_DAY", "2020-01-01"), \
             patch.object(telecom, "STARDAY_END_DAY", "2020-01-02"), \
             patch.object(telecom, "load_all_accounts") as load, \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = telecom.run_starday_mode()
        self.assertEqual(rc, 0)
        self.assertIn("不在活动期", out.getvalue())
        load.assert_not_called()

    def test_invalid_window_fails_honestly_without_network(self):
        for start, end in (("bad", "2026-12-19"), ("2026-13-01", "2026-12-19"),
                           ("2026-12-19", "2026-12-17")):
            with self.subTest(start=start, end=end):
                with patch.object(telecom, "STARDAY_START_DAY", start), \
                     patch.object(telecom, "STARDAY_END_DAY", end), \
                     patch.object(telecom, "load_all_accounts") as load, \
                     patch("sys.stdout", new_callable=io.StringIO) as out:
                    rc = telecom.run_starday_mode()
                self.assertEqual(rc, 1)
                self.assertIn("❌ 星享任务失败", out.getvalue())
                load.assert_not_called()

    def test_missing_credentials_fails_with_error_line(self):
        with patch.object(telecom, "STARDAY_START_DAY", _FAKE_START), \
             patch.object(telecom, "STARDAY_END_DAY", _FAKE_END), \
             patch.object(telecom, "load_all_accounts", return_value=[]), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = telecom.run_starday_mode()
        self.assertEqual(rc, 1)
        self.assertIn("❌ 星享任务失败：未配置电信凭据", out.getvalue())

    def test_load_state_unconfirmed_remote_read_raises(self):
        with patch.object(telecom, "load_kv_state_strict_remote", return_value=(False, {})), \
             patch.dict(telecom.os.environ, _REDIS_ENV):
            with self.assertRaises(telecom.StardayError):
                telecom._starday_load_state("acct")

    def test_draw_free_query_only_reads_without_redis(self):
        routes = StardayFakeRoutes(free_count=2)
        client = telecom.TelecomClient(telecom.TelecomAccount(index=1, phone="18912345678"),
                                       FakeHttp(routes.routes()))
        client._starday_info = {"starLevel": 4}
        with patch.dict(telecom.os.environ,
                        {"UPSTASH_REDIS_REST_URL": "", "UPSTASH_REDIS_REST_TOKEN": ""}), \
             patch.object(telecom, "STARDAY_QUERY_ONLY", True), \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, remaining, hold, warnings, failed = telecom._starday_draw_free(
                client, {}, "acct")
        self.assertEqual(prizes, [])
        self.assertEqual(remaining, 2)
        self.assertIsNone(hold)
        self.assertEqual(warnings, [])
        self.assertFalse(failed)
        self.assertEqual(routes.lottery_calls, 0)

    def test_draw_free_without_redis_stops_before_network(self):
        routes = StardayFakeRoutes(free_count=2)
        client = telecom.TelecomClient(telecom.TelecomAccount(index=1, phone="18912345678"),
                                       FakeHttp(routes.routes()))
        with patch.dict(telecom.os.environ,
                        {"UPSTASH_REDIS_REST_URL": "", "UPSTASH_REDIS_REST_TOKEN": ""}), \
             patch("sys.stdout", new_callable=io.StringIO):
            prizes, remaining, hold, _warnings, failed = telecom._starday_draw_free(
                client, {}, "acct")
        self.assertEqual(prizes, [])
        self.assertIsNone(remaining)
        self.assertIn("停抽", hold)
        self.assertTrue(failed)
        self.assertEqual(routes.lottery_calls, 0)

    def test_starday_lock_uses_nx_with_ttl_and_compare_delete(self):
        with patch.object(telecom, "redis_set_nx",
                          return_value=("acquired", "OK")) as nx:
            status, owner = telecom._starday_lock_acquire("acct")
        self.assertEqual(status, "acquired")
        self.assertTrue(owner)
        self.assertEqual(nx.call_args.args[0], telecom._starday_lock_key("acct"))
        self.assertEqual(nx.call_args.kwargs["ttl_seconds"],
                         telecom.STARDAY_LOCK_TTL_SECONDS)
        with patch.object(telecom, "redis_compare_and_delete",
                          return_value=(True, 1)) as cad:
            telecom._starday_lock_release("acct", owner)
        cad.assert_called_once_with(telecom._starday_lock_key("acct"), owner)

    def test_run_account_lock_held_fails_before_state_or_execute(self):
        acc = telecom.TelecomAccount(index=1, phone="18912345678")
        with patch.object(telecom, "_get_candidate_proxies", return_value=[]), \
             patch.object(telecom.TelecomClient, "starday_prepare_auth", return_value=True), \
             patch.object(telecom.TelecomClient, "starday_identity_key",
                          return_value="verified:189****5678|cred:fake"), \
             patch.object(telecom.TelecomClient, "nstars_save_session", return_value=True), \
             patch.object(telecom, "_starday_lock_acquire",
                          return_value=("held", "")), \
             patch.object(telecom, "_starday_load_state") as load, \
             patch.object(telecom, "_starday_execute") as execute, \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            ok, detail = telecom._starday_run_account(acc)
        self.assertFalse(ok)
        self.assertIn("另一执行实例", detail)
        self.assertIn("❌ 星享任务失败", out.getvalue())
        load.assert_not_called()
        execute.assert_not_called()

    def test_run_account_lock_unavailable_fails_before_state(self):
        acc = telecom.TelecomAccount(index=1, phone="18912345678")
        with patch.object(telecom, "_get_candidate_proxies", return_value=[]), \
             patch.object(telecom.TelecomClient, "starday_prepare_auth", return_value=True), \
             patch.object(telecom.TelecomClient, "starday_identity_key",
                          return_value="verified:189****5678|cred:fake"), \
             patch.object(telecom.TelecomClient, "nstars_save_session", return_value=True), \
             patch.object(telecom, "_starday_lock_acquire",
                          return_value=("unavailable", "")), \
             patch.object(telecom, "_starday_load_state") as load, \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, detail = telecom._starday_run_account(acc)
        self.assertFalse(ok)
        self.assertIn("执行锁未获确认", detail)
        load.assert_not_called()

    def test_run_account_releases_lock_after_failure(self):
        acc = telecom.TelecomAccount(index=1, phone="18912345678")
        with patch.object(telecom, "_get_candidate_proxies", return_value=[]), \
             patch.object(telecom.TelecomClient, "starday_prepare_auth", return_value=True), \
             patch.object(telecom.TelecomClient, "starday_identity_key",
                          return_value="verified:189****5678|cred:fake"), \
             patch.object(telecom.TelecomClient, "nstars_save_session", return_value=True), \
             patch.object(telecom, "_starday_lock_acquire",
                          return_value=("acquired", "V1.0FAKEOWNER")), \
             patch.object(telecom, "_starday_lock_release") as release, \
             patch.object(telecom, "_starday_load_state", return_value={}), \
             patch.object(telecom, "_starday_execute",
                          side_effect=telecom.StardayError("任务未确认")), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, _detail = telecom._starday_run_account(acc)
        self.assertFalse(ok)
        release.assert_called_once_with("verified:189****5678|cred:fake", "V1.0FAKEOWNER")

    def test_run_account_unreadable_state_fails_without_network(self):
        acc = telecom.TelecomAccount(index=1, phone="18912345678")
        with patch.object(telecom, "_starday_load_state",
                          side_effect=telecom.StardayError("星享进度读取未确认，已停抽")), \
             patch.object(telecom, "_starday_lock_acquire",
                          return_value=("acquired", "V1.0FAKEOWNER")), \
             patch.object(telecom, "_starday_lock_release"), \
             patch.object(telecom, "_get_candidate_proxies", return_value=[]), \
             patch.object(telecom.TelecomClient, "starday_prepare_auth", return_value=True), \
             patch.object(telecom.TelecomClient, "starday_identity_key",
                          return_value="verified:189****5678|cred:fake"), \
             patch.object(telecom.TelecomClient, "nstars_save_session", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            ok, _detail = telecom._starday_run_account(acc)
        self.assertFalse(ok)
        self.assertIn("❌ 星享任务失败", out.getvalue())

    def test_run_account_direct_candidate_uses_infer_proxy_false(self):
        routes = StardayFakeRoutes(free_count=0)
        created = []

        class FakeHttpClass:
            def __init__(self, **kwargs):
                created.append(kwargs)
                self.http = FakeHttp(routes.routes())
                self.jar = self.http.jar
                self.impersonate = ""

            def request(self, *args, **kwargs):
                return self.http.request(*args, **kwargs)

        ep = type("EP", (), {"url": "http://proxy.example:8080",
                             "display_name": "节点A"})()
        acc = telecom.TelecomAccount(index=1, phone="18912345678")

        def fake_prepare_auth(self):
            self._starday_info = {"provinceId": "31", "starLevel": 4}
            return True

        with patch.object(telecom, "_get_candidate_proxies", return_value=[ep]), \
             patch.object(telecom, "Http", FakeHttpClass), \
             patch.object(telecom, "_starday_load_state", return_value={}), \
             patch.object(telecom, "_starday_save_state", return_value=True), \
             patch.object(telecom, "_starday_lock_acquire",
                          return_value=("acquired", "V1.0FAKEOWNER")), \
             patch.object(telecom, "_starday_lock_owned", return_value=True), \
             patch.object(telecom, "_starday_lock_release"), \
             patch.object(telecom, "load_kv_state", return_value={}), \
             patch.object(telecom.TelecomClient, "starday_prepare_auth",
                          autospec=True, side_effect=fake_prepare_auth), \
             patch.object(telecom.TelecomClient, "starday_identity_key",
                          return_value="verified:189****5678|cred:fake"), \
             patch.object(telecom.TelecomClient, "nstars_save_session", return_value=True), \
             patch.object(telecom, "STARDAY_START_DAY", _FAKE_START), \
             patch.object(telecom, "STARDAY_END_DAY", _FAKE_END), \
             patch.object(telecom, "STARDAY_YUNZHI_CODE", ""), \
             patch.object(telecom, "STARDAY_COUPON_ID", ""), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, _detail = telecom._starday_run_account(acc)
        self.assertTrue(ok)
        self.assertEqual(created[0]["infer_proxy"], False)
        self.assertEqual(created[0]["proxy"], "")
        self.assertEqual(created[0]["follow_redirects"], False)

    def test_run_account_proxy_candidate_keeps_infer_proxy(self):
        created = []

        class FakeHttpClass:
            def __init__(self, **kwargs):
                created.append(kwargs)
                self.jar = []
                self.impersonate = ""

            def request(self, *args, **kwargs):
                return Response(200, {}, b"{}", args[1] if len(args) > 1 else "")

        ep = type("EP", (), {"url": "http://proxy.example:8080",
                             "display_name": "节点A"})()
        acc = telecom.TelecomAccount(index=1, phone="18912345678")
        # First candidate (direct) fails auth, proxy candidate succeeds.
        auth_results = iter([False, True])
        with patch.object(telecom, "_get_candidate_proxies", return_value=[ep]), \
             patch.object(telecom, "Http", FakeHttpClass), \
             patch.object(telecom, "_starday_load_state", return_value={}), \
             patch.object(telecom, "_starday_save_state", return_value=True), \
             patch.object(telecom, "_starday_lock_acquire",
                          return_value=("acquired", "V1.0FAKEOWNER")), \
             patch.object(telecom, "_starday_lock_release"), \
             patch.object(telecom.TelecomClient, "starday_prepare_auth",
                          side_effect=lambda: next(auth_results)), \
             patch.object(telecom.TelecomClient, "starday_identity_key",
                          return_value="verified:189****5678|cred:fake"), \
             patch.object(telecom.TelecomClient, "nstars_save_session", return_value=True), \
             patch.object(telecom, "_starday_execute", return_value=([], None, [])), \
             patch.object(telecom, "STARDAY_YUNZHI_CODE", ""), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, _detail = telecom._starday_run_account(acc)
        self.assertTrue(ok)
        self.assertEqual(len(created), 2)
        self.assertEqual(created[1]["infer_proxy"], True)
        self.assertEqual(created[1]["proxy"], "http://proxy.example:8080")

    def test_save_state_owner_uses_compare_and_set_without_key_log(self):
        with tempfile.TemporaryDirectory() as td:
            state_file = os.path.join(td, "state.json")
            with patch.object(telecom, "_starday_state_keys",
                              return_value=("cat_checkin:state:starday_progress:deadbeef",
                                            state_file)), \
                 patch.object(telecom, "upstash_redis_command",
                              return_value=(True, {"result": 1})) as cmd, \
                 patch("sys.stdout", new_callable=io.StringIO) as out:
                ok = telecom._starday_save_state("acct", {}, "V1.0FAKEOWNER")
            self.assertTrue(ok)
            argv = cmd.call_args.args[0]
            self.assertEqual(argv[0], "EVAL")
            self.assertEqual(argv[2:4], ["2", telecom._starday_lock_key("acct")])
            self.assertEqual(argv[5], "V1.0FAKEOWNER")
            self.assertNotIn("starday_progress", out.getvalue())
            self.assertNotIn("deadbeef", out.getvalue())

    def test_save_state_owner_rejected_when_lease_lost(self):
        with tempfile.TemporaryDirectory() as td:
            state_file = os.path.join(td, "state.json")
            with patch.object(telecom, "_starday_state_keys",
                              return_value=("k:state", state_file)), \
                 patch.object(telecom, "upstash_redis_command",
                              return_value=(True, {"result": 0})), \
                 patch("sys.stdout", new_callable=io.StringIO):
                ok = telecom._starday_save_state("acct", {}, "V1.0FAKEOWNER")
        self.assertFalse(ok)

    def test_progress_key_is_not_plain_phone_hash(self):
        phone = "18912345678"
        old = hashlib.sha256(phone.encode("utf-8")).hexdigest()[:16]
        redis_key, state_file = telecom._starday_state_keys(phone)
        self.assertNotIn(old, redis_key)
        self.assertNotIn(old, state_file)

    def test_warn_safe_strips_error_keywords(self):
        line = telecom._starday_warn_safe("抽奖超时 失败 异常 错误 401 403 无法 Traceback")
        for kw in ("失败", "失效", "异常", "错误", "401", "403", "超时", "无法", "Traceback"):
            self.assertNotIn(kw, line)

    def test_report_extractor_parses_starday_lines(self):
        out = (
            "👤 用户: 【189****5678】\n"
            "• 星享: 【每日任务 4/4 · 云智 跳过（未配置本期编码）】\n"
            "• 星盒: 【5元话费券】\n"
            "• 星盒剩余: 【2】\n"
        )
        res = extract_for("telecom.py", out)
        joined = " ".join(res["lines"])
        self.assertIn("星享: 每日任务 4/4", joined)
        self.assertIn("星盒: 5元话费券", joined)
        self.assertIn("星盒剩余 2", joined)
        self.assertTrue(any(k == "reward" and "星盒 5元话费券" in t for k, t in res["badges"]))


if __name__ == "__main__":
    unittest.main()
