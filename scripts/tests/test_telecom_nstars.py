#!/usr/bin/env python3
"""Guangyao Wangling (nstars) unit tests. Synthetic credentials only (V1.0FAKE)."""
from __future__ import annotations

import io
import json
import os
import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import telecom
from common import BJT, Response
from report_fields import extract_for

from urllib.parse import urlsplit

# DES3(KEY_3DES, IV_3DES, pad(b"V1.0FAKETICKET")).hex(), precomputed so the test
# asserts the decrypt path without carrying its own weak-crypto call
# (CodeQL py/weak-cryptographic-algorithm). Re-derive if KEY_3DES/IV_3DES change.
_FAKE_TICKET_HEX = "ef000f678df87bf4f839819b6ae88d1b"


def _host(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except Exception:
        return ""


def _info(age_year=12):
    return {
        "userInfo": {"loginType": "7", "loginName": "189****5678", "provinceID": "31"},
        "prodInfo": {"ageYear": age_year, "age": f"{age_year}年"},
        "starInfo": {"starLevel": 4},
    }


class FakeHttp:
    """Minimal Http stand-in recording calls and routing by URL substring."""

    def __init__(self, routes):
        self.routes = routes  # list of (needle, handler(method, url, kwargs) -> Response)
        self.calls = []
        self.jar = []
        self.impersonate = ""

    def request(self, method, url, *, headers=None, data=None, json_data=None,
                form=None, timeout=60, **kwargs):
        self.calls.append((method, url, headers, json_data))
        for needle, handler in self.routes:
            if needle in url:
                return handler(method, url, headers or {}, json_data)
        return Response(404, {}, b"{}", url)


def _envelope(data, code="0000", msg=""):
    return Response(200, {"Content-Type": "application/json"},
                    json.dumps({"errCode": code, "errMsg": msg, "data": data}).encode(), "https://x")


class NstarsLoginTests(unittest.TestCase):
    def test_login_follows_tparse_and_harvests_cookie(self):
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome 库，跳过测试")
        enc_ticket = _FAKE_TICKET_HEX

        def getsingle(method, url, headers, json_data):
            return Response(200, {}, f"<Request><Ticket>{enc_ticket}</Ticket></Request>".encode(), url)

        hops = {"n": 0}
        def tparse(method, url, headers, json_data):
            hops["n"] += 1
            if hops["n"] == 1:
                return Response(302, {"Location": "https://apps.telefen.com/nstars/iage?channel=HGOKHD",
                                      "Set-Cookie": "newmallsession=V1.0FAKECOOKIE; Path=/"}, b"", url)
            return Response(200, {}, b"<html>ok</html>", url)

        def userinfo(method, url, headers, json_data):
            return _envelope(_info())

        def landing(method, url, headers, json_data):
            return Response(200, {}, b"<html>landing</html>", url)
        http = FakeHttp([
            ("clientXML", getsingle),
            ("/home/tparse", tparse),
            ("/nstars/iage", landing),
            ("/nstars/api/account/userinfo", userinfo),
        ])
        acc = telecom.TelecomAccount(index=1, phone="18912345678",
                                     app_token="V1.0FAKETOKEN", uid="1000000001",
                                     target_id="fake0000")
        client = telecom.TelecomClient(acc, http)
        with patch("sys.stdout", new_callable=io.StringIO):
            ok = client.nstars_login()
        self.assertTrue(ok)
        self.assertEqual(client._nstars_cookie, "V1.0FAKECOOKIE")
        self.assertEqual(client._nstars_channel, "HGOKHD")
        # tparse URL must carry the decrypted ticket, not the encrypted blob.
        tparse_urls = [u for _m, u, _h, _j in http.calls if "/home/tparse" in u]
        self.assertTrue(any("ticket=V1.0FAKETICKET" in u for u in tparse_urls))
        # Exact same-host sequence: tparse -> iage landing -> userinfo.
        seq = [u.split("?")[0] for _m, u, _h, _j in http.calls
               if _host(u) == "apps.telefen.com"]
        self.assertEqual(seq, [
            "https://apps.telefen.com/home/tparse",
            "https://apps.telefen.com/nstars/iage",
            "https://apps.telefen.com/nstars/api/account/userinfo",
        ])
        # The harvested cookie must ride the next hop.
        landing_headers = [h for _m, u, h, _j in http.calls if "/nstars/iage" in u]
        self.assertEqual(landing_headers[0].get("Cookie"),
                         "newmallsession=V1.0FAKECOOKIE")

    def test_login_rejects_foreign_host_redirect(self):
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome 库，跳过测试")
        enc_ticket = _FAKE_TICKET_HEX

        def getsingle(method, url, headers, json_data):
            return Response(200, {}, f"<Ticket>{enc_ticket}</Ticket>".encode(), url)

        def tparse(method, url, headers, json_data):
            return Response(302, {"Location": "https://evil.example/phish"}, b"", url)

        http = FakeHttp([("clientXML", getsingle), ("/home/tparse", tparse)])
        acc = telecom.TelecomAccount(index=1, phone="18912345678",
                                     app_token="V1.0FAKETOKEN", uid="1000000001",
                                     target_id="fake0000")
        client = telecom.TelecomClient(acc, http)
        with patch("sys.stdout", new_callable=io.StringIO):
            self.assertFalse(client.nstars_login())
        self.assertFalse(any(_host(u) == "evil.example" for _m, u, _h, _j in http.calls))

    def test_getsingle_xml_matches_proven_skeleton(self):
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome 库，跳过测试")
        xml = telecom._build_nstars_getsingle_xml(
            "V1.0FAKETOKEN", "1000000001", "fake0000", "20261213120000")
        self.assertIn("<UserLoginName>1000000001;</UserLoginName>", xml)
        self.assertIn("<TargetId>fake0000</TargetId>", xml)
        self.assertIn("<FixedLineAccount></FixedLineAccount><FixedLineToken></FixedLineToken>", xml)
        self.assertIn("<ProvinceCode>600202</ProvinceCode>", xml)
        self.assertNotIn("18912345678", xml)


class NstarsSignTests(unittest.TestCase):
    def _client(self, routes):
        acc = telecom.TelecomAccount(index=1, phone="18912345678",
                                     app_token="V1.0FAKETOKEN", uid="1000000001",
                                     target_id="fake0000")
        client = telecom.TelecomClient(acc, FakeHttp(routes))
        client._nstars_cookie = "V1.0FAKECOOKIE"
        client._nstars_channel = "HGOKHD"
        client._nstars_info = _info()
        return client

    def test_read_sign_status_parses_fields(self):
        def get_sign(method, url, headers, json_data):
            return _envelope({"totalCount": 3, "canSignIn": 0, "signLimit": 0})
        client = self._client([("/nstars/api/active/getSignIn", get_sign)])
        ok, status, _c, _m = client.nstars_read_sign_status()
        self.assertTrue(ok)
        self.assertEqual(status, {"count": 3, "today": False, "limit": 0})

    def test_read_sign_status_rejects_anomaly(self):
        def get_sign(method, url, headers, json_data):
            return _envelope({"totalCount": 99, "canSignIn": 0, "signLimit": 0})
        client = self._client([("/nstars/api/active/getSignIn", get_sign)])
        ok, _s, _c, _m = client.nstars_read_sign_status()
        self.assertFalse(ok)

    def test_read_sign_status_accepts_day_eight(self):
        def get_sign(method, url, headers, json_data):
            return _envelope({"totalCount": 8, "canSignIn": 1, "signLimit": 0})
        client = self._client([("/nstars/api/active/getSignIn", get_sign)])
        ok, status, _c, _m = client.nstars_read_sign_status()
        self.assertTrue(ok)
        self.assertEqual(status["count"], 8)
        self.assertTrue(status["today"])

    def test_sign_in_requires_prepare_pixel(self):
        def userinfo_n(method, url, headers, json_data):
            return _envelope({"userInfo": {"loginName": "189****5678",
                                           "defaultDeviceNo": "V1.0FAKEDEV"}})
        def pixel(method, url, headers, json_data):
            return Response(200, {}, b"", url)
        client = self._client([
            ("/nstars/api/account/userinfoN", userinfo_n),
            ("/weblogtrackfront/1.gif", pixel),
        ])
        self.assertTrue(client.nstars_prepare_sign_in())
        urls = [u for _m, u, _h, _j in client.http.calls]
        self.assertTrue(any("/weblogtrackfront/1.gif" in u and "uid=V1.0FAKEDEV" in u
                            for u in urls))
        pixel_headers = [h for _m, u, h, _j in client.http.calls if "/weblogtrackfront/1.gif" in u]
        self.assertEqual(pixel_headers[0].get("Cookie"), "newmallsession=V1.0FAKECOOKIE")

    def test_sign_submit_reports_order(self):
        def sign_in(method, url, headers, json_data):
            return _envelope({"outOrderId": "V1.0FAKEORDER", "totalCount": 1})
        client = self._client([("/nstars/api/active/signInN", sign_in)])
        outcome, detail, has_order = client.nstars_sign_in()
        self.assertEqual((outcome, has_order), ("signed", True))
        self.assertEqual(detail, "")


class NstarsQualificationTests(unittest.TestCase):
    def _client(self, routes):
        acc = telecom.TelecomAccount(index=1, phone="18912345678",
                                     app_token="V1.0FAKETOKEN", uid="1000000001",
                                     target_id="fake0000")
        client = telecom.TelecomClient(acc, FakeHttp(routes))
        client._nstars_cookie = "V1.0FAKECOOKIE"
        client._nstars_channel = "HGOKHD"
        client._nstars_info = _info()
        return client

    def _usedcoupon(self, claimed_coupon=None):
        def handler(method, url, headers, json_data):
            rows = []
            for cid in telecom.NSTARS_ALL_COUPONS:
                rows.append({
                    "couponId": cid,
                    "userReceivedCount": 1 if cid == claimed_coupon else 0,
                    "userUnusedCount": 0,
                })
            return _envelope(rows)
        return handler

    def test_snapshot_claimed(self):
        coupon = telecom.NSTARS_COUPONS[0]
        def get_record(method, url, headers, json_data):
            return _envelope([])
        def participate(method, url, headers, json_data):
            return _envelope({"buyedNum": 0})
        client = self._client([
            ("/nstars/api/coupon/usedcoupon", self._usedcoupon(coupon)),
            ("/nstars/api/activesxl/getRecord", get_record),
            ("queryUserSeckillParticipate", participate),
        ])
        ok, snap, detail = client.nstars_qualification_snapshot()
        self.assertTrue(ok, detail)
        self.assertTrue(snap["claimed"])

    def test_snapshot_missing_coupon_is_hard_stop(self):
        def usedcoupon(method, url, headers, json_data):
            return _envelope([{"couponId": telecom.NSTARS_COUPONS[0],
                               "userReceivedCount": 0, "userUnusedCount": 0}])
        def get_record(method, url, headers, json_data):
            return _envelope([])
        def participate(method, url, headers, json_data):
            return _envelope({"buyedNum": 0})
        client = self._client([
            ("/nstars/api/coupon/usedcoupon", usedcoupon),
            ("/nstars/api/activesxl/getRecord", get_record),
            ("queryUserSeckillParticipate", participate),
        ])
        ok, _snap, _detail = client.nstars_qualification_snapshot()
        self.assertFalse(ok)

    def test_rush_submit_outcomes(self):
        sold = self._client([("/nstars/api/activesxl/createN",
                              lambda m, u, h, j: _envelope(None, code="1020", msg="已抢光"))])
        self.assertEqual(sold.nstars_rush_submit("265732")[0], "soldout")
        claimed = self._client([("/nstars/api/activesxl/createN",
                                 lambda m, u, h, j: _envelope({"ok": 1}))])
        self.assertEqual(claimed.nstars_rush_submit("265732")[0], "claimed")

    def test_coupon_tiers_by_age(self):
        self.assertEqual(telecom._nstars_coupon_for_age(12)[1], "9选1")
        self.assertEqual(telecom._nstars_coupon_for_age(7)[1], "6选1")
        self.assertEqual(telecom._nstars_coupon_for_age(2)[1], "3选1")
        with self.assertRaises(ValueError):
            telecom._nstars_coupon_for_age(None)


class NstarsScheduledTargetTests(unittest.TestCase):
    def test_lead_window(self):
        near = datetime.now(BJT).replace(hour=9, minute=59, second=0, microsecond=0)
        target = telecom._nstars_scheduled_target(near)
        self.assertIsNotNone(target)
        self.assertEqual((target.hour, target.minute), (10, 0))
        noon = datetime.now(BJT).replace(hour=12, minute=0, second=0, microsecond=0)
        self.assertIsNone(telecom._nstars_scheduled_target(noon))


class NstarsReportTests(unittest.TestCase):
    def test_extract_bullets(self):
        output = (
            "👤 用户: 【189****5678】\n"
            "• 网龄: 【签到成功，累计3/7】\n"
            "• 抢券: 【已确认获得实物资格券，本月停抢\x00NSTARS_CLAIMED\x00】\n"
            "总结：成功 1/1\n"
        )
        res = extract_for("telecom.py", output)
        joined = " ".join(res["lines"])
        self.assertIn("网龄: 签到成功，累计3/7", joined)
        self.assertIn("抢券: 已确认获得实物资格券，本月停抢", joined)
        self.assertNotIn("\x00NSTARS_CLAIMED\x00", joined)
        self.assertTrue(any("光耀网龄" in b[1] for b in res["badges"]))

    def test_diagnostic_text_alone_earns_no_badge(self):
        output = (
            "👤 用户: 【189****5678】\n"
            "• 抢券: 【查询已确认获得的权益失败】\n"
        )
        res = extract_for("telecom.py", output)
        self.assertFalse(any("光耀网龄" in b[1] for b in res["badges"]))



class NstarsPrepareRushTests(unittest.TestCase):
    """_nstars_prepare_rush: server snapshot is authoritative; unconfirmed
    local writes stay retryable and never read as terminal."""

    def _client_and_state(self, claimed=False, buyed=0):
        acc = telecom.TelecomAccount(index=1, phone="18912345678")
        def usedcoupon(method, url, headers, json_data):
            rows = []
            for cid in telecom.NSTARS_ALL_COUPONS:
                rows.append({"couponId": cid,
                             "userReceivedCount": 1 if (claimed and cid == telecom.NSTARS_COUPONS[0]) else 0,
                             "userUnusedCount": 0})
            return _envelope(rows)
        def get_record(method, url, headers, json_data):
            return _envelope([])
        def participate(method, url, headers, json_data):
            return _envelope({"buyedNum": buyed})
        def lit_up(method, url, headers, json_data):
            return _envelope({"receiveCount": 1})
        def limitcoupon(method, url, headers, json_data):
            return _envelope([{"spId": telecom.NSTARS_COUPONS[2], "status": 0}])
        http = FakeHttp([
            ("/nstars/api/coupon/usedcoupon", usedcoupon),
            ("/nstars/api/activesxl/getRecord", get_record),
            ("queryUserSeckillParticipate", participate),
            ("/nstars/api/activesxl/litUpAge", lit_up),
            ("/nstars/api/activesxl/limitcoupon", limitcoupon),
        ])
        client = telecom.TelecomClient(acc, http)
        client._nstars_info = _info(age_year=12)
        return client

    def test_pending_cleared_by_fresh_snapshot(self):
        client = self._client_and_state()
        state = {"rush_pending": True}
        with patch.object(telecom, "_nstars_save_state", return_value=True) as save, \
             patch("sys.stdout", new_callable=io.StringIO):
            ready, coupon, detail = telecom._nstars_prepare_rush(client, state, "acct", timed=True)
        self.assertTrue(ready)
        self.assertFalse(state["rush_pending"])
        self.assertEqual(coupon, telecom.NSTARS_COUPONS[2])

    def test_unconfirmed_claimed_write_is_not_terminal(self):
        client = self._client_and_state(claimed=True)
        state = {}
        with patch.object(telecom, "_nstars_save_state", return_value=False), \
             patch("sys.stdout", new_callable=io.StringIO):
            ready, _coupon, detail = telecom._nstars_prepare_rush(client, state, "acct", timed=True)
        self.assertFalse(ready)
        self.assertNotIn("停抢", detail)
        self.assertNotIn("已确认获得", detail)

    def test_claimed_write_confirmed_is_terminal(self):
        client = self._client_and_state(claimed=True)
        state = {}
        with patch.object(telecom, "_nstars_save_state", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            ready, _coupon, detail = telecom._nstars_prepare_rush(client, state, "acct", timed=True)
        self.assertFalse(ready)
        self.assertIn("停抢", detail)


class NstarsScheduledTargetBoundaryTests(unittest.TestCase):
    def test_opening_instant_and_grace_tail(self):
        opening = datetime.now(BJT).replace(hour=10, minute=0, second=0, microsecond=0)
        self.assertIsNotNone(telecom._nstars_scheduled_target(opening))
        tail = opening + timedelta(seconds=telecom.NSTARS_RUSH_WINDOW_SECONDS)
        self.assertIsNotNone(telecom._nstars_scheduled_target(tail))
        past = tail + timedelta(seconds=1)
        self.assertIsNone(telecom._nstars_scheduled_target(past))
        lead_start = opening - timedelta(minutes=telecom.NSTARS_RUSH_LEAD_MINUTES)
        self.assertIsNotNone(telecom._nstars_scheduled_target(lead_start))
        before = lead_start - timedelta(seconds=1)
        self.assertIsNone(telecom._nstars_scheduled_target(before))


class NstarsEnvelopeClassifyTests(unittest.TestCase):
    """A 200 body without a business code is an unknown write, never a
    confirmed rejection/other (it may have landed server-side)."""

    def _client(self, route):
        acc = telecom.TelecomAccount(index=1, phone="18912345678",
                                     app_token="V1.0FAKETOKEN", uid="1000000001",
                                     target_id="fake0000")
        client = telecom.TelecomClient(acc, FakeHttp([route]))
        client._nstars_cookie = "V1.0FAKECOOKIE"
        client._nstars_channel = "HGOKHD"
        return client

    def test_rush_submit_missing_code_is_unknown(self):
        client = self._client(("/nstars/api/activesxl/createN",
                               lambda m, u, h, j: Response(200, {}, b"{}", u)))
        outcome, _code = client.nstars_rush_submit("265732")
        self.assertEqual(outcome, "unknown")

    def test_sign_in_missing_code_is_unknown(self):
        client = self._client(("/nstars/api/active/signInN",
                               lambda m, u, h, j: Response(200, {}, b"{}", u)))
        outcome, _detail, has_order = client.nstars_sign_in()
        self.assertEqual((outcome, has_order), ("unknown", False))


class NstarsGuardedSubmitTests(unittest.TestCase):
    """_nstars_guarded_submit: reservation gates the POST; a failed pending
    write releases our slot and never sends createN."""

    def _client_state(self):
        acc = telecom.TelecomAccount(index=1, phone="18912345678")
        client = telecom.TelecomClient(acc, FakeHttp([]))
        client._nstars_channel = "HGOKHD"
        return client, {}

    def test_save_failure_releases_slot_and_skips_submit(self):
        client, state = self._client_state()
        target = datetime.now(BJT) + timedelta(seconds=5)
        submitted = []
        client.nstars_inventory_status = lambda coupon, timeout=15: (True, 0, "")
        client.nstars_rush_submit = lambda coupon: submitted.append(coupon) or ("claimed", ("0000", ""))
        def _fail(detail):
            return False, detail, detail
        with patch.object(telecom, "_nstars_load_state_remote", return_value=(False, {})), \
             patch.object(telecom, "_nstars_reserve_slot", return_value=("acquired", "TOK")), \
             patch.object(telecom, "_nstars_save_state", return_value=False), \
             patch.object(telecom, "_nstars_release_slot") as release, \
             patch("sys.stdout", new_callable=io.StringIO):
            kind, payload = telecom._nstars_guarded_submit(
                client, state, "acct", telecom.NSTARS_COUPONS[2], target,
                sign_line="", sign_terminal=True, _fail=_fail)
        self.assertEqual(kind, "result")
        self.assertEqual(submitted, [])
        release.assert_called_once_with("acct", target.strftime("%Y-%m-%d %H:%M"), "TOK")

    def test_verified_no_stock_ends_cleanly_without_submit(self):
        client, state = self._client_state()
        target = datetime.now(BJT) + timedelta(seconds=5)
        submitted = []
        client.nstars_inventory_status = lambda coupon, timeout=15: (True, 2, "")
        client.nstars_rush_submit = lambda coupon: submitted.append(coupon) or ("claimed", ("0000", ""))
        def _fail(detail):
            return False, detail, detail
        with patch.object(telecom, "_nstars_load_state_remote", return_value=(False, {})), \
             patch("sys.stdout", new_callable=io.StringIO):
            kind, payload = telecom._nstars_guarded_submit(
                client, state, "acct", telecom.NSTARS_COUPONS[2], target,
                sign_line="", sign_terminal=True, _fail=_fail)
        self.assertEqual(kind, "result")
        self.assertEqual(payload, (True, "", "开场无可领库存，本场未提交"))
        self.assertEqual(submitted, [])


class NstarsClaimBadgeCarryTests(unittest.TestCase):
    """A claimed state re-emits the badge only on the same (BJT) claim day."""

    def _client(self):
        acc = telecom.TelecomAccount(index=1, phone="18912345678")
        client = telecom.TelecomClient(acc, FakeHttp([]))
        client._nstars_channel = "HGOKHD"
        client._nstars_info = _info(age_year=12)
        return client

    def test_same_day_claim_keeps_marker(self):
        client = self._client()
        today = datetime.now(BJT).strftime("%Y-%m-%d")
        state = {"rush_status": "claimed", "claimed_at": today + "T10:00:01"}
        with patch("sys.stdout", new_callable=io.StringIO):
            ready, _c, detail = telecom._nstars_prepare_rush(client, state, "acct", timed=True)
        self.assertFalse(ready)
        self.assertIn("\x00NSTARS_CLAIMED\x00", detail)

    def test_prior_day_claim_has_no_marker(self):
        client = self._client()
        state = {"rush_status": "claimed", "claimed_at": "2020-01-01T10:00:01"}
        with patch("sys.stdout", new_callable=io.StringIO):
            ready, _c, detail = telecom._nstars_prepare_rush(client, state, "acct", timed=True)
        self.assertFalse(ready)
        self.assertNotIn("\x00NSTARS_CLAIMED\x00", detail)


class NstarsTwoPhaseRunTests(unittest.TestCase):
    """run_nstars_mode two-phase path must summarize 4-tuple _fail returns
    without an unpacking crash and honour each account's outcome."""

    def test_two_phase_sums_mixed_outcomes(self):
        accs = [telecom.TelecomAccount(index=1, phone="18900000001"),
                telecom.TelecomAccount(index=2, phone="18900000002")]

        def fail4(detail):
            return False, detail, detail, None

        def fake_run(acc, *, timed_target=None, _prepare_only=False):
            ctx = {"client": object(), "state": {}, "account_key": acc.phone,
                   "coupon": telecom.NSTARS_COUPONS[2], "sign_line": "",
                   "sign_terminal": True, "fail": fail4,
                   "display_name": acc.display_name}
            return True, "", "ready", ctx

        outcomes = {
            "18900000001": ("result", (False, "库存核验失败", "库存核验失败", None)),
            "18900000002": ("submitted", ("claimed", ("0000", ""))),
        }
        def fake_guarded(client, state, account_key, coupon, target, **kw):
            return outcomes[account_key]
        def fake_confirm(client, state, account_key, *a, **kw):
            # account 2 confirms a claim but sign terminal -> ok True
            return True, "", "已确认获得实物资格券"
        when = datetime.now(BJT).replace(hour=9, minute=59, second=0, microsecond=0)
        with patch.object(telecom, "_nstars_scheduled_target", return_value=when), \
             patch.object(telecom, "load_all_accounts", return_value=accs), \
             patch.object(telecom, "_nstars_run_account", side_effect=fake_run), \
             patch.object(telecom, "_rights_wait_until"), \
             patch.object(telecom, "_nstars_guarded_submit", side_effect=fake_guarded), \
             patch.object(telecom, "_nstars_confirm_submit", side_effect=fake_confirm), \
             patch.object(telecom, "NSTARS_START_DAY", "2000-01-01"), \
             patch.object(telecom, "NSTARS_END_DAY", "2099-12-31"), \
             patch("sys.stdout", new_callable=io.StringIO):
            rc = telecom.run_nstars_mode()
        # one failed, one succeeded -> not all ok
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
