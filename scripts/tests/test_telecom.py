#!/usr/bin/env python3
"""中国电信签到脚本单元测试。"""
from __future__ import annotations

import io
import http.client
import json
import os
import subprocess
import sys
import time
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import telecom
from report_fields import extract_for


class TestTelecom(unittest.TestCase):
    def test_request_exception_does_not_expose_credentials(self):
        secret = "synthetic-private-ticket"
        url = f"https://user:synthetic-password@wappark.189.cn/jt-sign/ssoHomLogin?ticket={secret}#private-fragment"
        for debug in ("", "1"):
            with self.subTest(debug=debug):
                transport = MagicMock()
                transport.request.side_effect = ValueError(f"failed {url} Cookie: private-cookie")
                client = telecom.TelecomClient(telecom.TelecomAccount(index=1), transport)
                with patch.dict(os.environ, {"DEBUG": debug}), patch("sys.stdout", new_callable=io.StringIO) as out:
                    result = client._req("GET", url)
                self.assertEqual(result, {"code": -1, "msg": "ValueError", "_http_error": True})
                if debug:
                    self.assertIn("https://wappark.189.cn/jt-sign/ssoHomLogin: ValueError", out.getvalue())
                else:
                    self.assertEqual(out.getvalue(), "")
                for value in (secret, "synthetic-password", "private-fragment", "private-cookie"):
                    self.assertNotIn(value, out.getvalue() + json.dumps(result))

    def test_exchange_ticket_urllib_read_failure_is_safe(self):
        # IncompleteRead escapes Http's OSError handling in the urllib backend.
        secret = "synthetic-private-ticket"
        transport = telecom.Http()
        transport.impersonate = None
        response = transport.opener.open = MagicMock()
        response.return_value.__enter__.return_value.read.side_effect = http.client.IncompleteRead(b"partial", 10)
        client = telecom.TelecomClient(telecom.TelecomAccount(index=1, ticket=secret), transport)
        for debug in ("", "1"):
            with self.subTest(debug=debug), patch.dict(os.environ, {"DEBUG": debug}), patch("sys.stdout", new_callable=io.StringIO) as out:
                self.assertFalse(client.exchange_ticket())
                self.assertNotIn(secret, out.getvalue())
                self.assertIn("IncompleteRead", out.getvalue())
        self.assertIn(f"ticket={secret}", response.call_args.args[0].full_url)

    def test_parse_account_key_value(self):
        """键值格式抓包串解析。"""
        raw = "phone=18912345678; sign=a1b2c3d4e5f67890a1b2c3d4e5f67890; authorization=Bearer test_jwt_token"
        acc = telecom._parse_account_config(raw, 1)
        self.assertEqual(acc.index, 1)
        self.assertEqual(acc.phone, "18912345678")
        self.assertEqual(acc.sign, "a1b2c3d4e5f67890a1b2c3d4e5f67890")
        self.assertEqual(acc.authorization, "Bearer test_jwt_token")
        self.assertTrue(acc.has_credentials())
        # 2026-10-31 脱敏增强：手机号只保留末 4 位（不再露出前 3 位号段）
        self.assertIn("*******5678", acc.display_name)

    def test_parse_account_json(self):
        """JSON 格式抓包串解析。"""
        raw = json.dumps({
            "phone": "13398765432",
            "sign": "f0e1d2c3b4a59687f0e1d2c3b4a59687",
            "authorization": "Bearer sample_token",
        })
        acc = telecom._parse_account_config(raw, 2)
        self.assertEqual(acc.index, 2)
        self.assertEqual(acc.phone, "13398765432")
        self.assertEqual(acc.sign, "f0e1d2c3b4a59687f0e1d2c3b4a59687")
        self.assertEqual(acc.authorization, "Bearer sample_token")
        self.assertTrue(acc.has_credentials())

    def test_parse_account_multiline_headers(self):
        """多行 Header 抓包文本解析。"""
        raw = (
            "Host: wappark.189.cn\n"
            "sign: 99887766554433221100aabbccddeeff\n"
            "phone: 18011223344\n"
            "Authorization: Bearer token_multi_header\n"
        )
        acc = telecom._parse_account_config(raw, 3)
        self.assertEqual(acc.phone, "18011223344")
        self.assertEqual(acc.sign, "99887766554433221100aabbccddeeff")
        self.assertEqual(acc.authorization, "Bearer token_multi_header")

    def test_parse_account_shorthand(self):
        """简写格式解析。"""
        raw = "18900112233#sign_secret_token_1234567890123#Bearer my_auth"
        acc = telecom._parse_account_config(raw, 1)
        self.assertEqual(acc.phone, "18900112233")
        self.assertEqual(acc.sign, "sign_secret_token_1234567890123")
        self.assertEqual(acc.authorization, "Bearer my_auth")

    def test_load_all_accounts_from_env(self):
        """环境变量序列加载。"""
        fake_env = {
            "TELECOM_HEADER_1": "phone=18911112222; sign=sign_token_user_one",
            "TELECOM_HEADER_2": "phone=18933334444; sign=sign_token_user_two",
        }
        with patch.dict(os.environ, fake_env, clear=True):
            accounts = telecom.load_all_accounts()
            self.assertEqual(len(accounts), 2)
            self.assertEqual(accounts[0].phone, "18911112222")
            self.assertEqual(accounts[0].sign, "sign_token_user_one")
            self.assertEqual(accounts[1].phone, "18933334444")
            self.assertEqual(accounts[1].sign, "sign_token_user_two")

    def test_load_all_accounts_multiline(self):
        """多行抓包整串应保持单账号而不被按行拆分。"""
        multiline_capture = (
            "HTTP/2 200\n"
            "server: openresty\n"
            "content-type: application/json\n\n"
            '{"userNum":"mock_user_num_aabbccddeeff1122","resoultCode":"0",'
            '"sign":"mock_sign_token_aabbccddeeff1122","accId":"xxx","resoultMsg":"请求成功"}'
        )
        fake_env = {"TELECOM_HEADER_1": multiline_capture}
        with patch.dict(os.environ, fake_env, clear=True):
            accounts = telecom.load_all_accounts()
            self.assertEqual(len(accounts), 1)
            self.assertEqual(accounts[0].sign, "mock_sign_token_aabbccddeeff1122")

    def test_parse_full_http_request_with_cookies(self):
        """完整 HTTP 请求抓包解析（全量虚拟 Mock 数据：Cookie、UA、distinct_id 手机号反解与 sign）。"""
        # MTg5MDAxMjM0NTY= 为虚拟手机号 18900123456 的 Base64
        # UA 中的 MTIzNDU2!#!MTg5MDA 为 18900 与 123456 的分段 Base64
        raw = (
            "POST /jt-sign/webSign/homepage HTTP/2\n"
            "host: wappark.189.cn\n"
            "user-agent: CtClient;13.4.0;Android;9;mock_device;MTIzNDU2!#!MTg5MDA\n"
            "sign: mock_sign_token_aabbccddeeff9988\n"
            "cookie: 3k9kkc0re5ZOO=mock_cookie_val_1\n"
            "cookie: zhizhendata2015jssdkcross=%7B%22distinct_id%22%3A%22MTg5MDAxMjM0NTY%3D%22%7D\n\n"
            '{"para":"mock_payload_data"}'
        )
        acc = telecom._parse_account_config(raw, 1)
        self.assertEqual(acc.sign, "mock_sign_token_aabbccddeeff9988")
        self.assertEqual(acc.phone, "18900123456")
        self.assertIn("CtClient;13.4.0", acc.user_agent)
        self.assertIn("3k9kkc0re5ZOO", acc.cookie)
        self.assertIn("zhizhendata2015jssdkcross", acc.cookie)
        self.assertTrue(acc.has_credentials())

    def test_load_all_accounts_empty(self):
        """缺省无凭证处理。"""
        with patch.dict(os.environ, {}, clear=True):
            accounts = telecom.load_all_accounts()
            self.assertEqual(accounts, [])

    def test_aes_encrypt(self):
        """AES 载荷加密与解密往返。"""
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome 库，跳过测试")
        data = {"phone": "18912345678", "date": 1725700000000}
        enc_hex = telecom._encrypt_aes(data)
        self.assertTrue(len(enc_hex) > 0)
        self.assertEqual(len(enc_hex) % 32, 0)

        from Crypto.Cipher import AES
        from Crypto.Util.Padding import unpad

        cipher = AES.new(telecom.AES_SIGN_KEY, AES.MODE_ECB)
        decrypted = unpad(cipher.decrypt(bytes.fromhex(enc_hex)), 16)
        parsed = json.loads(decrypted.decode("utf-8"))
        self.assertEqual(parsed["phone"], "18912345678")
        self.assertEqual(parsed["date"], 1725700000000)

    def test_rsa_encrypt_chunked_hex(self):
        """RSA 分段加密格式验证。"""
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome 库，跳过测试")
        data = {"phone": "18912345678", "shopId": "20001"}
        enc_hex = telecom._encrypt_rsa(data)
        self.assertTrue(len(enc_hex) >= 256)
        self.assertEqual(len(enc_hex) % 256, 0)
        self.assertRegex(enc_hex, r"^[0-9a-f]+$")

    def test_candidate_proxies_fallback(self):
        """CN 代理出口复用调度。"""
        fake_env = {
            "SMZDM_PROXY": "socks5://user:pass@114.114.114.114:1080#测试-CN出口",
        }
        with patch.dict(os.environ, fake_env, clear=True):
            proxies = telecom._get_candidate_proxies()
            self.assertTrue(len(proxies) >= 1)
            self.assertIn("测试-CN出口", proxies[0].name)
            self.assertEqual(proxies[0].protocol, "socks5")

    def test_execute_telecom_task_success(self):
        """业务流程执行模拟。"""
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome 库，跳过测试")

        acc = telecom.TelecomAccount(
            index=1,
            phone="18912345678",
            sign="dummy_sign_token_1234567890123456",
            authorization="Bearer test_token",
        )
        mock_http = MagicMock()
        client = telecom.TelecomClient(acc, mock_http)

        def fake_req(method, url, headers=None, json_data=None, data=None, timeout=15):
            if "webSign/sign" in url:
                return {"code": 0, "msg": "签到成功 +10 金豆"}
            if "api/home/userStatusInfo" in url:
                return {"code": 0, "data": {"signDay": 7}}
            if "webSign/continueSignDays" in url:
                return {"code": 0, "data": {"continueSignDays": 15}}
            if "webSign/exchangePrize" in url:
                return {"code": 0, "msg": "成功领取连签奖励"}
            if "queryTurnTable" in url:
                return {"code": 0, "biz": {"wzTurntable": {"code": "act_turntable_001"}}}
            if "detail/check" in url:
                return {"code": 0, "biz": {"resultInfo": {"userMaximum": 1, "userCount": 0}}}
            if "golden/api/lottery" in url:
                return {"code": 0, "biz": {"prizeName": "100M全国流量日包"}}
            if "webSign/homepage" in url:
                return {"code": 0, "data": {"biz": {"adItems": [{"taskId": "t1", "taskState": "0", "contentOne": "18"}]}}}
            if "webSign/polymerize" in url:
                return {"code": 0, "msg": "任务完成成功"}
            if "paradise/food" in url:
                return {"code": 0, "resoultMsg": "喂食成功，已达今日上限"}
            if "paradise/getParadiseInfo" in url:
                return {"code": 0, "data": {"coin": 2580}}
            return {}

        client._req = MagicMock(side_effect=fake_req)
        with patch.object(client, "restore_cached_session", return_value=True), \
             patch.object(client, "save_session", return_value=None), \
             patch("sys.stdout", new_callable=io.StringIO):
            outcome = telecom.execute_telecom_task(client)

        self.assertEqual(outcome["status"], "成功")
        self.assertEqual(outcome["gain_bean"], 10)
        self.assertEqual(outcome["streak_days"], 7)
        self.assertEqual(outcome["lottery_res"], "100M全国流量日包")
        self.assertEqual(outcome["task_res"], "完成1项")
        self.assertEqual(outcome["food_res"], "喂食1次")
        self.assertEqual(outcome["total_bean"], "2580")

    def test_execute_telecom_task_expired_session(self):
        """401 未授权访问或会话失效时必须明确报错失败，绝不冒充完成。"""
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome 库，跳过测试")

        acc = telecom.TelecomAccount(
            index=1,
            phone="18912345678",
            sign="expired_sign_token_123456789012345",
        )
        mock_http = MagicMock()
        client = telecom.TelecomClient(acc, mock_http)
        client._req = MagicMock(return_value={"code": "401", "msg": "未授权访问"})

        with patch.object(client, "restore_cached_session", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            outcome = telecom.execute_telecom_task(client)

        self.assertEqual(outcome["status"], "失败")
        self.assertIn("会话已失效", outcome["error"])
        self.assertIn("未授权访问", outcome["error"])

    def test_execute_telecom_task_network_http_error(self):
        """网络异常或 WAF 412 时必须判定失败，触发代理重试或报错。"""
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome 库，跳过测试")

        acc = telecom.TelecomAccount(
            index=1,
            phone="18912345678",
            sign="mock_sign_token_1234567890123456",
        )
        mock_http = MagicMock()
        client = telecom.TelecomClient(acc, mock_http)
        client._req = MagicMock(return_value={"code": 412, "msg": "HTTP 412", "_http_error": True})

        with patch.object(client, "restore_cached_session", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            outcome = telecom.execute_telecom_task(client)

        self.assertEqual(outcome["status"], "失败")
        self.assertIn("网络请求异常", outcome["error"])

    def test_run_account_proxy_rotation(self):
        """主代理网络失败时应轮换到下一个候选代理并成功。"""
        acc = telecom.TelecomAccount(
            index=1,
            phone="18912345678",
            sign="mock_sign_token_1234567890123456",
        )
        ep1 = MagicMock()
        ep1.display_name = "主出口"
        ep1.url = "socks5://1.1.1.1:1080"
        ep2 = MagicMock()
        ep2.display_name = "备用出口"
        ep2.url = "socks5://2.2.2.2:1080"

        calls = []
        def fake_exec(client):
            calls.append(client.http)
            if len(calls) == 1:
                return {"status": "失败", "error": "网络请求异常（HTTP -1）"}
            return {
                "status": "成功",
                "gain_bean": 10,
                "streak_days": 1,
                "lottery_res": "",
                "task_res": "",
                "food_res": "",
                "total_bean": "100",
                "error": "",
            }

        with patch.object(telecom, "_get_candidate_proxies", return_value=[ep1, ep2]), \
             patch.object(telecom, "execute_telecom_task", side_effect=fake_exec), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, outcome = telecom._run_account(acc)

        self.assertTrue(ok)
        self.assertEqual(len(calls), 2)
        self.assertEqual(outcome["status"], "成功")

    def test_run_account_rotates_on_mint_network_failure(self):
        """现签因出口网络失败未取得 sign 时，必须轮换下一代理而非放弃。"""
        acc = telecom.TelecomAccount(index=1, phone="18912345678")
        ep1 = MagicMock()
        ep1.display_name = "主出口"
        ep1.url = "socks5://1.1.1.1:1080"
        ep2 = MagicMock()
        ep2.display_name = "备用出口"
        ep2.url = "socks5://2.2.2.2:1080"

        calls = []
        def fake_exec(client):
            calls.append(client.http)
            if len(calls) == 1:
                return {"status": "失败",
                        "error": "网络请求异常（现签未取得 sign：出口连接失败或被 WAF 拦截）"}
            return {"status": "成功", "gain_bean": 10, "streak_days": 1,
                    "lottery_res": "", "task_res": "", "food_res": "",
                    "total_bean": "100", "error": ""}

        with patch.object(telecom, "_get_candidate_proxies", return_value=[ep1, ep2]), \
             patch.object(telecom, "execute_telecom_task", side_effect=fake_exec), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, outcome = telecom._run_account(acc)

        self.assertTrue(ok)
        self.assertEqual(len(calls), 2)
        self.assertEqual(outcome["status"], "成功")

    def test_run_account_no_rotation_on_real_missing_credentials(self):
        """真正缺少凭据（prepare_auth 失败）仍应直接放弃，不轮换烧尝试次数。"""
        acc = telecom.TelecomAccount(index=1, phone="18912345678")
        ep1 = MagicMock()
        ep1.display_name = "主出口"
        ep1.url = "socks5://1.1.1.1:1080"

        calls = []
        def fake_exec(client):
            calls.append(client.http)
            return {"status": "失败", "error": "缺少 App 抓包凭据（请在 TELECOM_HEADER_1 配置抓包整串）"}

        with patch.object(telecom, "_get_candidate_proxies", return_value=[ep1]), \
             patch.object(telecom, "execute_telecom_task", side_effect=fake_exec), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, outcome = telecom._run_account(acc)

        self.assertFalse(ok)
        self.assertEqual(len(calls), 1)
        self.assertIn("缺少 App 抓包凭据", outcome["error"])

    def test_mint_network_failure_flag_on_timeout(self):
        """mint 遇到连接超时/-1 响应时必须置 mint_network_failure 标记。"""
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome 库，跳过测试")
        from common import Response

        acc = telecom.TelecomAccount(
            index=1, phone="13800138000",
            app_token="V1.0ABC", uid="1000000001", target_id="fake0000",
        )
        mock_http = MagicMock()
        mock_http.request = MagicMock(return_value=Response(-1, None, b"", "url"))
        client = telecom.TelecomClient(acc, mock_http)
        with patch("sys.stdout", new_callable=io.StringIO):
            ok = client.mint_ticket_with_token()
        self.assertFalse(ok)
        self.assertTrue(client.mint_network_failure)

    def test_is_credential_desc_patterns(self):
        """密码类硬错误关键词判定（正向/负向）。"""
        self.assertTrue(telecom._is_credential_desc("用户密码错误，请重新输入"))
        self.assertTrue(telecom._is_credential_desc("弱密码，请点击“忘记密码”重置您的密码后登录"))
        self.assertTrue(telecom._is_credential_desc("密码已被锁定，请24小时后再试"))
        self.assertTrue(telecom._is_credential_desc("账号不存在"))
        self.assertFalse(telecom._is_credential_desc("登录未成功"))
        self.assertFalse(telecom._is_credential_desc("网络超时，请稍后重试"))
        self.assertFalse(telecom._is_credential_desc(""))
        self.assertFalse(telecom._is_credential_desc(None))

    def test_login_credential_error_flagged(self):
        """userLoginNormal 返回密码类硬错误时必须打上 credential_error 标记。"""
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome 库，跳过测试")

        from common import Response
        acc = telecom.TelecomAccount(index=1, phone="18912345678", password="000000")
        mock_http = MagicMock()
        body = json.dumps({
            "responseData": {
                "resultCode": "8105",
                "resultDesc": "弱密码，请点击“忘记密码”重置您的密码后登录",
                "data": None,
            }
        }).encode("utf-8")
        mock_http.request = MagicMock(return_value=Response(200, None, body, "url"))
        client = telecom.TelecomClient(acc, mock_http)
        with patch("sys.stdout", new_callable=io.StringIO):
            ok = client.login_with_password()
        self.assertFalse(ok)
        self.assertIn("弱密码", client.credential_error)

    def test_execute_blocks_retry_after_credential_error(self):
        """credential_error 置位后 execute_telecom_task 必须直接失败且不再触发登录。"""
        acc = telecom.TelecomAccount(
            index=1, phone="18912345678", sign="mock_sign_token_1234567890123456", password="000000",
        )
        client = telecom.TelecomClient(acc, MagicMock())
        client.credential_error = "用户密码错误"
        with patch.object(client, "prepare_auth", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            outcome = telecom.execute_telecom_task(client)
        self.assertEqual(outcome["status"], "失败")
        self.assertIn("服务密码凭证错误", outcome["error"])
        self.assertIn("用户密码错误", outcome["error"])

    def test_run_account_trips_breaker_on_credential_error(self):
        """密码类硬错误必须立即熔断当日重试（防服务密码连错锁定 24h）。"""
        acc = telecom.TelecomAccount(
            index=1, phone="18912345678", sign="mock_sign_token_1234567890123456", password="000000",
        )
        with patch.object(telecom, "_get_candidate_proxies", return_value=[]), \
             patch.object(telecom, "execute_telecom_task",
                          return_value={"status": "失败",
                                        "error": "服务密码凭证错误（用户密码错误）——已停止当日重试"}), \
             patch.object(telecom, "trip_circuit_breaker") as mock_trip, \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, _ = telecom._run_account(acc)
        self.assertFalse(ok)
        mock_trip.assert_called_once()
        self.assertEqual(mock_trip.call_args.args[0], "telecom")
        self.assertIn("服务密码凭证错误", mock_trip.call_args.kwargs.get("reason", ""))

    def test_token_only_account_passes_credential_filter(self):
        """仅持 token 三件套的账号必须被 load_all_accounts/has_credentials 认可（CI 回归）。"""
        acc = telecom._parse_account_config(
            "phone=13800138000; "
            "token=V1.0FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE; "
            "uid=1000000001; target=deadbeefcafebabe0123456789abcdef00",
            1,
        )
        self.assertTrue(acc.has_credentials())

    def test_parse_token_triple(self):
        """App 长效 Token 三件套（token/uid/target）解析。"""
        acc = telecom._parse_account_config(
            "phone=13800138000; "
            "token=V1.0FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE; "
            "uid=1000000001; "
            "target=deadbeefcafebabe0123456789abcdef00",
            1,
        )
        self.assertEqual(acc.phone, "13800138000")
        self.assertTrue(acc.app_token.startswith("V1.0"))
        self.assertEqual(acc.uid, "1000000001")
        self.assertEqual(acc.target_id, "deadbeefcafebabe0123456789abcdef00")
        # token 不得被误吞为 authorization
        self.assertEqual(acc.authorization, "")

    def test_build_getsingle_xml(self):
        """getSingle XML 模板必须与 App 抓包结构一致（UserLoginName 带尾分号）。"""
        xml = telecom._build_getsingle_xml("V1.0ABC", "1000000001", "fake0000", "20260919020000")
        self.assertIn("<Code>getSingle</Code>", xml)
        self.assertIn("<Timestamp>20260919020000</Timestamp>", xml)
        self.assertIn("<Token>V1.0ABC</Token>", xml)
        self.assertIn("<UserLoginName>1000000001;</UserLoginName>", xml)
        self.assertIn("<TargetId>fake0000</TargetId>", xml)
        self.assertIn("<SourcePassword>Sid98s</SourcePassword>", xml)

    def test_mint_ticket_with_token(self):
        """Token 现签：解析 Ticket（3DES）并经 ssoHomLogin 换 sign 的完整链路。"""
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome 库，跳过测试")

        from Crypto.Cipher import DES3
        from Crypto.Util.Padding import pad
        from common import Response

        plain_ticket = "48cb5b01testticketplaintext0123456789abcdef"
        des = DES3.new(telecom.KEY_3DES, DES3.MODE_CBC, telecom.IV_3DES)
        ticket_hex = des.encrypt(pad(plain_ticket.encode(), DES3.block_size)).hex()
        xml_resp = (
            '<Response><HeaderInfos><Code>0000</Code><Reason>成功</Reason></HeaderInfos>'
            f'<ResponseData><ResultCode>0000</ResultCode><Data><Ticket>{ticket_hex}</Ticket>'
            '</Data></ResponseData></Response>'
        )

        acc = telecom.TelecomAccount(
            index=1, phone="13800138000",
            app_token="V1.0ABC", uid="1000000001", target_id="fake0000",
        )
        mock_http = MagicMock()
        mock_http.request = MagicMock(return_value=Response(200, None, xml_resp.encode(), "url"))
        client = telecom.TelecomClient(acc, mock_http)
        client._req = MagicMock(return_value={"resoultCode": "0", "sign": "f" * 32})
        with patch("sys.stdout", new_callable=io.StringIO):
            ok = client.mint_ticket_with_token()
        self.assertTrue(ok)
        self.assertEqual(client.ticket, plain_ticket)
        self.assertEqual(client.sign, "f" * 32)

    def test_prepare_auth_mints_fresh_session_over_stale_cache(self):
        """持有 Token 三件套时必须先现签：陈旧缓存 sign 不得抢跑（wappark 对死会话 412 短路）。"""
        acc = telecom.TelecomAccount(
            index=1, phone="13800138000",
            app_token="V1.0ABC", uid="1000000001", target_id="fake0000",
        )
        client = telecom.TelecomClient(acc, MagicMock())
        client.sign = "stale_sign_from_2_days_ago_12345678"
        client.cookie = "acw_sc__v2=stale_clearance"
        client._cookie_from_cache = True
        with patch.object(client, "restore_cached_session", return_value=True), \
             patch.object(client, "mint_ticket_with_token", return_value=True) as m_mint, \
             patch.object(client, "exchange_ticket", return_value=True) as m_exchange, \
             patch.object(client, "login_with_password", return_value=False) as m_pwd, \
             patch("sys.stdout", new_callable=io.StringIO):
            ok = client.prepare_auth()
        self.assertTrue(ok)
        m_mint.assert_called_once()
        m_exchange.assert_not_called()
        m_pwd.assert_not_called()
        self.assertEqual(client.cookie, "")

    def test_prepare_auth_preserves_header_provided_cookie(self):
        """用户 HEADER 抓包提供的 cookie（非缓存来源）不得被清理。"""
        acc = telecom.TelecomAccount(
            index=1, phone="13800138000",
            app_token="V1.0ABC", uid="1000000001", target_id="fake0000",
        )
        client = telecom.TelecomClient(acc, MagicMock())
        client.cookie = "cookie_from_header_capture=1"
        with patch.object(client, "restore_cached_session", return_value=True), \
             patch.object(client, "mint_ticket_with_token", return_value=True), \
             patch.object(client, "exchange_ticket", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok = client.prepare_auth()
        self.assertTrue(ok)
        self.assertEqual(client.cookie, "cookie_from_header_capture=1")

    def test_prepare_auth_falls_back_to_cached_sign_when_mint_fails(self):
        """现签失败（如 Token 过期）时回退缓存 sign，不再重复换票。"""
        acc = telecom.TelecomAccount(
            index=1, phone="13800138000",
            app_token="V1.0ABC", uid="1000000001", target_id="fake0000",
        )
        client = telecom.TelecomClient(acc, MagicMock())
        client.sign = "cached_sign_still_valid_1234567890"
        with patch.object(client, "restore_cached_session", return_value=True), \
             patch.object(client, "mint_ticket_with_token", return_value=False) as m_mint, \
             patch.object(client, "exchange_ticket", return_value=True) as m_exchange, \
             patch("sys.stdout", new_callable=io.StringIO):
            ok = client.prepare_auth()
        self.assertTrue(ok)
        m_mint.assert_called_once()
        m_exchange.assert_not_called()
        self.assertEqual(client.sign, "cached_sign_still_valid_1234567890")

    def test_prepare_auth_uses_cached_ticket_when_mint_fails_without_sign(self):
        """现签失败且无缓存 sign 时，回退缓存 ticket 换票老路。"""
        acc = telecom.TelecomAccount(
            index=1, phone="13800138000",
            app_token="V1.0ABC", uid="1000000001", target_id="fake0000",
        )
        client = telecom.TelecomClient(acc, MagicMock())
        client.ticket = "c" * 256
        with patch.object(client, "restore_cached_session", return_value=True), \
             patch.object(client, "mint_ticket_with_token", return_value=False), \
             patch.object(client, "exchange_ticket", return_value=True) as m_exchange, \
             patch("sys.stdout", new_callable=io.StringIO):
            ok = client.prepare_auth()
        self.assertTrue(ok)
        m_exchange.assert_called_once()

    def test_prepare_auth_without_token_keeps_legacy_order(self):
        """无 Token 三件套的老配置（ticket 路线）不受影响：缓存 ticket 照常换票。"""
        acc = telecom.TelecomAccount(index=1, phone="13800138000")
        client = telecom.TelecomClient(acc, MagicMock())
        client.ticket = "c" * 256
        with patch.object(client, "restore_cached_session", return_value=True), \
             patch.object(client, "exchange_ticket", return_value=True) as m_exchange, \
             patch("sys.stdout", new_callable=io.StringIO):
            ok = client.prepare_auth()
        self.assertTrue(ok)
        m_exchange.assert_called_once()

    def test_restore_cached_session_rejects_truncated_ua(self):
        """状态恢复的截断 UA 必须弃用（wappark WAF 对非完整浏览器 UA 一律 412）。"""
        acc = telecom.TelecomAccount(index=1, phone="13800138000")
        client = telecom.TelecomClient(acc, MagicMock())
        state = {
            "sign": "s" * 32,
            "user_agent": "Mozilla/5.0 (Linux; Android 12; zh-cn)",
            "updated_at": "2026-09-17 07:07:53",
        }
        with patch("telecom.load_kv_state", return_value=state), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok = client.restore_cached_session()
        self.assertTrue(ok)
        self.assertEqual(client.user_agent, "")

    def test_restore_cached_session_accepts_full_ua(self):
        """完整浏览器 UA（Mozilla+AppleWebKit+Safari）应正常恢复采用。"""
        acc = telecom.TelecomAccount(index=1, phone="13800138000")
        client = telecom.TelecomClient(acc, MagicMock())
        ua = ("Mozilla/5.0 (Linux; U; Android 12; zh-cn) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Version/4.0 Mobile Safari/537.36 CtClient;10.4.1")
        state = {
            "sign": "s" * 32,
            "user_agent": ua,
            "updated_at": "2026-09-17 07:07:53",
        }
        with patch("telecom.load_kv_state", return_value=state), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok = client.restore_cached_session()
        self.assertTrue(ok)
        self.assertEqual(client.user_agent, ua)

    def test_candidate_proxies_include_singbox_fallback(self):
        """sing-box 统一出站应作为电信候选兜底（排在 CN 家宽之后）。"""
        env = {
            "TELECOM_PROXY": "http://113.9.9.9:8080#电信家宽",
            "SINGBOX_SOCKS_URL": "socks5://127.0.0.1:1080",
        }
        with patch.dict(os.environ, env, clear=True):
            eps = telecom._get_candidate_proxies()
        urls = [ep.url for ep in eps]
        self.assertEqual(urls[0], "http://113.9.9.9:8080")
        self.assertIn("socks5://127.0.0.1:1080", urls)

    def test_candidate_proxies_dedup_singbox(self):
        """sing-box 出口若与既有候选重复则不重复加入。"""
        env = {
            "TELECOM_PROXY": "socks5://127.0.0.1:1080#同址出口",
            "SINGBOX_SOCKS_URL": "socks5://127.0.0.1:1080",
        }
        with patch.dict(os.environ, env, clear=True):
            eps = telecom._get_candidate_proxies()
        self.assertEqual([ep.url for ep in eps].count("socks5://127.0.0.1:1080"), 1)

    def test_report_fields_extractor(self):
        """报告字段解析器提取验证。"""
        sample_output = """
【中国电信 签到】
[proxy] 已加载境内 CN 代理出口: 电信CN代理#1

👤 用户: 【189****1234】
• 签到: 【成功】 (+10 金豆) 连签天数: 【7】天
• 抽奖: 【100M全国流量日包】
• 任务: 【完成1项】
• 乐园: 【喂食1次】
• 资产: 金豆 【2,580】

总结：成功 1/1
"""
        res = extract_for("telecom.py", sample_output)
        self.assertEqual(len(res["lines"]), 1)
        self.assertIn("189****1234", res["lines"][0])
        self.assertIn("签到成功", res["lines"][0])
        self.assertIn("+10金豆", res["lines"][0])
        self.assertIn("连签 7 天", res["lines"][0])
        self.assertIn("金豆 2,580", res["lines"][0])

        self.assertEqual(res["streak"], 7)
        self.assertIn(("金豆", 10.0), res["gains"])
        self.assertIn(("金豆", 2580.0), res["assets"])
        self.assertIn(("reward", "+10 金豆"), res["badges"])
        self.assertIn(("streak", "连签 7 天"), res["badges"])
        self.assertIn(("reward", "抽奖 100M全国流量日包"), res["badges"])

    def test_report_fields_legacy_goal_line_ignored(self):
        """旧结果缓存（14 天 TTL）残留的「• 目标:」行必须静默忽略，
        不得把下线活动的进度文案带进日报。"""
        sample_output = """
【中国电信 签到】

👤 用户: 【189****1234】
• 签到: 【成功】 (+10 金豆) 连签天数: 【7】天
• 资产: 金豆 【2,580】
• 目标: 【距离【10元话费直充券】(8000金豆) 还差 5420 金豆 (进度: 32.2%)】

总结：成功 1/1
"""
        res = extract_for("telecom.py", sample_output)
        self.assertEqual(len(res["lines"]), 1)
        self.assertNotIn("10元话费直充券", res["lines"][0])
        self.assertNotIn("目标", res["lines"][0])

    def test_report_fields_egress_warnings_stay_out_of_failure_card(self):
        """A candidate that fails while a later one succeeds is not a failure.

        The run below ends with a confirmed sign-in, so the report must carry
        no error line even though two egress notices were printed on the way.
        """
        sample_output = """
【中国电信 签到】
👤 用户: 【189****1234】
  ⚠️ 出口轮换位置未记录（本次仍继续）: OSError
  ⚠️ 直连请求未完成，尝试下一出口
• 签到: 【成功】 (+10 金豆) 连签天数: 【7】天
"""
        res = extract_for("telecom.py", sample_output)
        self.assertEqual(res["error_lines"], [])
        self.assertEqual(res["fail_lines"], [])

    def test_legacy_goal_mechanism_removed(self):
        """10元话费达标兑换机制已下线移除（2026-11-19 用户指令）：
        主链路不得再探测/提示/触发兑换，goal_res 字段与 BEANS 常量不复存在。"""
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome 库，跳过测试")

        self.assertFalse(hasattr(telecom, "TELECOM_EXCHANGE_BEANS"))
        self.assertFalse(hasattr(telecom.TelecomClient, "try_exchange_phone_bill"))

        acc = telecom.TelecomAccount(
            index=1,
            phone="18912345678",
            sign="mock_sign_token_1234567890123456",
        )
        client = telecom.TelecomClient(acc, MagicMock())
        exchange_calls = []

        def fake_req(method, url, headers=None, json_data=None, data=None, timeout=15):
            if "receiverRights" in url or "queryLevelRightInfo" in url:
                exchange_calls.append(url)
            if "webSign/sign" in url:
                return {"resoultCode": "0", "data": {"code": 0}, "resoultMsg": "成功"}
            if "userCoinInfo" in url:
                return {"resoultCode": "0", "totalCoin": 99999}  # 远超旧门槛也不触发
            return {"resoultCode": "0", "resoultMsg": "成功"}

        client._req = MagicMock(side_effect=fake_req)
        with patch.object(client, "restore_cached_session", return_value=True), \
             patch.object(client, "save_session", return_value=None), \
             patch("sys.stdout", new_callable=io.StringIO):
            outcome = telecom.execute_telecom_task(client)

        self.assertEqual(outcome["status"], "成功")
        self.assertNotIn("goal_res", outcome)
        self.assertEqual(exchange_calls, [], "主链路不得触碰等级权益兑换接口")

    def _import_goal_constant(self, extra_env):
        """在独立子进程中导入 telecom，返回 GOAL 常量，隔离模块级 env 解析。"""
        code = (
            "import os, sys\n"
            f"sys.path.insert(0, {str(BASE)!r})\n"
            "import telecom\n"
            "print(telecom.TELECOM_EXCHANGE_GOAL)\n"
        )
        env = {k: v for k, v in os.environ.items() if not k.startswith("TELECOM_")}
        env.update(extra_env)
        proc = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(BASE.parent),
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.strip()

    def test_exchange_env_custom_value(self):
        """自定义兑换目标应被正确读取（0 点场专项任务用）。"""
        goal = self._import_goal_constant({"TELECOM_EXCHANGE_GOAL": "2元话费"})
        self.assertEqual(goal, "2元话费")

    def test_exchange_env_fallback_blank(self):
        """目标空串/纯空白时回退默认「等级权益话费」，不得导入即崩。"""
        for bad in ("", "   "):
            with self.subTest(value=bad):
                goal = self._import_goal_constant({"TELECOM_EXCHANGE_GOAL": bad})
                self.assertEqual(goal, "等级权益话费")


class TestJindouExchange(unittest.TestCase):
    """金豆商城（wapact.189.cn:9001）话费抢兑链路测试。"""

    def _client(self):
        acc = telecom.TelecomAccount(index=1, phone="18912345678")
        return telecom.TelecomClient(acc, MagicMock())

    def test_ensure_bearer_from_existing_ticket(self):
        """authorization 为空 + 现有 ticket 可用：统一登录一次即得 Bearer，不现签。"""
        client = self._client()
        client.ticket = "t" * 256
        with patch.object(client, "jindou_unified_login", return_value="tok" * 40) as m_login, \
             patch.object(client, "mint_ticket_with_token", return_value=True) as m_mint, \
             patch("sys.stdout", new_callable=io.StringIO):
            bearer = client.ensure_jindou_bearer()
        self.assertEqual(bearer, "tok" * 40)
        self.assertEqual(client.authorization, "tok" * 40)
        m_login.assert_called_once()
        m_mint.assert_not_called()

    def test_ensure_bearer_mints_when_ticket_stale(self):
        """ticket 过期（统一登录 502）+ 持有 Token 三件套：现签新 ticket 后重试换取。"""
        acc = telecom.TelecomAccount(index=1, phone="18912345678",
                                     app_token="V1.0ABC", uid="1000000001",
                                     target_id="fake0000")
        client = telecom.TelecomClient(acc, MagicMock())
        client.ticket = "stale" * 64
        observed_tickets: list[str] = []

        def login_side_effect() -> str:
            # 记录每次统一登录时 client 实际持有的 ticket，用于断言重试已换新票
            observed_tickets.append(client.ticket)
            return "" if len(observed_tickets) == 1 else "fresh_bearer"

        def mint_side_effect() -> bool:
            client.ticket = "fresh_ticket"
            return True

        with patch.object(client, "jindou_unified_login",
                          side_effect=login_side_effect) as m_login, \
             patch.object(client, "mint_ticket_with_token",
                          side_effect=mint_side_effect) as m_mint, \
             patch("sys.stdout", new_callable=io.StringIO):
            bearer = client.ensure_jindou_bearer()
        self.assertEqual(bearer, "fresh_bearer")
        self.assertEqual(client.authorization, "fresh_bearer")
        self.assertEqual(m_login.call_count, 2)
        self.assertEqual(observed_tickets, ["stale" * 64, "fresh_ticket"])
        m_mint.assert_called_once()

    def test_ensure_bearer_failure_stays_empty(self):
        """统一登录与现签均失败：返回空串且不误写 authorization。"""
        acc = telecom.TelecomAccount(index=1, phone="18912345678",
                                     app_token="V1.0ABC", uid="1000000001",
                                     target_id="fake0000")
        client = telecom.TelecomClient(acc, MagicMock())
        client.ticket = "t" * 256
        with patch.object(client, "jindou_unified_login", return_value=""), \
             patch.object(client, "mint_ticket_with_token", return_value=False), \
             patch("sys.stdout", new_callable=io.StringIO):
            bearer = client.ensure_jindou_bearer()
        self.assertEqual(bearer, "")
        self.assertEqual(client.authorization, "")

    def test_ensure_bearer_reuses_existing_authorization(self):
        """已持有 authorization：直接复用，不发任何换取请求。"""
        client = self._client()
        client.authorization = "already_have_bearer"
        with patch.object(client, "jindou_unified_login") as m_login, \
             patch.object(client, "mint_ticket_with_token") as m_mint:
            bearer = client.ensure_jindou_bearer()
        self.assertEqual(bearer, "already_have_bearer")
        m_login.assert_not_called()
        m_mint.assert_not_called()

    # ---------- 转盘 Bearer 自愈（CodeRabbit 评审指认：状态缓存旧 Bearer 失效） ----------

    def test_turntable_auth_reject_refreshes_and_retries_once(self):
        """queryTurnTable 鉴权拒绝：清空 authorization 现场重取，重试一次后成功。"""
        client = self._client()
        calls = []

        def fake_req(method, url, headers=None, **kw):
            calls.append(headers.get("Authorization"))
            if len(calls) == 1:
                return {"code": 401, "msg": "HTTP 401"}   # 旧 Bearer 失效
            return {"code": 0, "message": "成功", "biz": {"wzTurntable": {"code": "act1"}}}

        client.authorization = "stale_bearer"
        with patch.object(client, "ensure_jindou_bearer",
                          side_effect=["stale_bearer", "fresh_bearer"]), \
             patch.object(client, "_req", side_effect=fake_req):
            res = client.jindou_query_turntable()
        self.assertEqual(res.get("code"), 0)
        self.assertEqual(client.authorization, "fresh_bearer")
        self.assertEqual(calls, ["Bearer stale_bearer", "Bearer fresh_bearer"])

    def test_turntable_non_auth_failure_no_retry(self):
        """非鉴权类失败（业务错误）：不重试，单发原路返回。"""
        client = self._client()
        client.authorization = "bearer_ok"
        with patch.object(client, "ensure_jindou_bearer", return_value="bearer_ok"), \
             patch.object(client, "_req",
                          return_value={"code": 5, "msg": "系统错误"}) as m_req:
            res = client.jindou_query_turntable()
        self.assertEqual(res.get("code"), 5)
        m_req.assert_called_once()

    def test_is_auth_reject_detects_transport_status(self):
        """_req 透出的 _http_status（body 带非空 JSON 时 HTTP 状态不丢）可判定鉴权拒绝。"""
        self.assertTrue(telecom.TelecomClient._is_auth_reject(
            {"code": 0, "message": "Unauthorized", "_http_status": 401}))
        self.assertTrue(telecom.TelecomClient._is_auth_reject({"code": 403}))
        self.assertFalse(telecom.TelecomClient._is_auth_reject(
            {"code": 5, "msg": "系统错误", "_http_status": 200}))
        self.assertFalse(telecom.TelecomClient._is_auth_reject({"code": 999999}))

    def test_turntable_no_bearer_short_circuits(self):
        """换取 Bearer 失败：短路返回，不打转盘请求。"""
        client = self._client()
        with patch.object(client, "ensure_jindou_bearer", return_value=""), \
             patch.object(client, "_req") as m_req:
            res = client.jindou_query_turntable()
        self.assertNotEqual(res.get("code"), 0)
        m_req.assert_not_called()

    # ---------- 等级权益话费抢兑（2026-11-19 现行链路）----------

    def _rights(self, cur_level=4):
        """合成 queryLevelRightInfo 响应（V1..V6 话费档 + 干扰项）。"""
        data = {"resoultCode": "0", "currentLevel": cur_level}
        phone = {3: ("1元", "200"), 4: ("2元", "400"), 5: ("3元", "600"), 6: ("5元", "1000")}
        for lv in range(1, 7):
            items = []
            if lv in phone:
                amt, price = phone[lv]
                items.append({
                    "activityId": f"V1.0FAKEright{lv}", "title": f"LV{lv}等级权益{amt}话费",
                    "promotionalPrice": price, "showType": "9003",
                    "showEffect": "8", "isReceive": "false",
                })
            items.append({"activityId": f"V1.0FAKEcoupon{lv}", "title": f"LV{lv}专享优惠券",
                          "promotionalPrice": "10", "showType": "9001", "showEffect": "7"})
            data[f"V{lv}"] = items
        return data

    def test_pick_phone_right_goal_hit(self):
        """显式锁定金额时才按金额精确匹配。"""
        item, note = telecom._pick_phone_right(self._rights(6), "锁定5元话费")
        self.assertIsNotNone(item)
        self.assertEqual(item["title"], "LV6等级权益5元话费")
        self.assertIn("命中", note)

    def test_pick_phone_right_downgrade(self):
        """锁定金额高于当前等级时，降级到当前等级最高可兑档。"""
        item, note = telecom._pick_phone_right(self._rights(4), "锁定5元话费")
        self.assertEqual(item["title"], "LV4等级权益2元话费")
        self.assertIn("降级", note)

    def test_plain_amount_goal_follows_account_level(self):
        """裸金额目标不再锁档：等级升级后自动选更高档（LV5 兑 3 元）。"""
        rights = self._rights(4)
        rights["V5"] = [{"activityId": "lv5", "title": "LV5等级权益3元话费",
                         "promotionalPrice": "600", "showType": "9003",
                         "showEffect": "8", "isReceive": "false"}]
        rights["currentLevel"] = 5
        for goal in ("5元话费", "2元话费", "等级权益话费"):
            item, note = telecom._pick_phone_right(rights, goal)
            self.assertEqual(item["title"], "LV5等级权益3元话费", goal)
            self.assertIn("最高档", note)

    def test_pick_phone_right_auto_max(self):
        item, note = telecom._pick_phone_right(self._rights(4), "等级权益话费")
        self.assertEqual(item["title"], "LV4等级权益2元话费")
        self.assertIn("最高档", note)

    def test_refreshed_level_switch_uses_new_rights_id(self):
        """Level upgrade between directory reads must switch the submitted right.

        The account was LV4 at the precheck read and LV5 at the pre-burst
        refresh. The precheck stock reading is historical (it runs before the
        wait), but receiverRights must use the refreshed LV5 activityId and
        never resubmit the stale LV4 one.
        """
        first_read = {"resoultCode": "0", "currentLevel": 4,
                      "V4": [{"activityId": "V1.0FAKElv4", "title": "LV4等级权益2元话费",
                              "promotionalPrice": "400", "showType": "9003",
                              "showEffect": "8", "isReceive": "false"}]}
        refreshed = {"resoultCode": "0", "currentLevel": 5,
                     "V4": [{"activityId": "V1.0FAKElv4", "title": "LV4等级权益2元话费",
                             "promotionalPrice": "400", "showType": "9003",
                             "showEffect": "8", "isReceive": "false"}],
                     "V5": [{"activityId": "V1.0FAKElv5", "title": "LV5等级权益3元话费",
                             "promotionalPrice": "600", "showType": "9003",
                             "showEffect": "8", "isReceive": "false"}]}
        reads = iter([first_read, refreshed])
        stock_ids = []
        submitted_ids = []
        client = self._rights_client()

        def fake_req(method, url, **kw):
            if "queryLevelRightInfo" in url:
                return next(reads, refreshed)
            para = kw.get("json_data", {}).get("para", "")
            if "querystockNum" in url:
                stock_ids.append(json.loads(para)["id"])
                return {"resoultCode": "0", "stockNum": 5}
            if "receiverRights" in url:
                submitted_ids.append(json.loads(para)["id"])
                return {"resoultCode": "0", "resoultMsg": "兑换成功"}
            return {}

        client._req = MagicMock(side_effect=fake_req)
        fixed_now = datetime(2026, 12, 7, 23, 58, 0, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "_rights_wait_until", lambda *_: None), \
             patch.object(telecom, "RIGHTS_POST_WINDOW_GRACE_MINUTES", 30), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "_encrypt_rsa", lambda d: json.dumps(d, ensure_ascii=False)), \
             patch.object(telecom, "_rights_refresh_session", lambda _c: True), \
             patch.object(telecom, "RIGHTS_FALLBACK_TIERS", 0), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(
                client, "等级权益话费", wait_for_window=True, burst=1)
        self.assertTrue(ok, msg)
        self.assertEqual(stock_ids, ["V1.0FAKElv4"])
        self.assertEqual(submitted_ids, ["V1.0FAKElv5"])

    def test_pick_phone_right_no_level(self):
        item, note = telecom._pick_phone_right({"resoultCode": "0"}, "5元话费")
        self.assertIsNone(item)
        self.assertIn("无法确定账号等级", note)

    def test_pick_phone_right_ignores_coupons(self):
        """showType=9001 优惠券不得被当成话费档。"""
        rights = self._rights(4)
        rights["V4"] = [it for it in rights["V4"] if it["showType"] != "9003"]
        item, _ = telecom._pick_phone_right(rights, "2元话费")
        # V3 1元档仍在（<=4），降级到 1元而非误选优惠券
        self.assertEqual(item["title"], "LV3等级权益1元话费")

    def _rights_client(self):
        client = self._client()
        client.sign = "V1.0FAKEsign"
        client.acc_id = "V1.0FAKEacc"
        return client

    def _run_rights(self, client, rights=None, stock=102, receive_results=None, burst=3):
        rights = rights if rights is not None else self._rights(4)
        seq = list(receive_results or [])

        def fake_req(method, url, **kw):
            if "queryLevelRightInfo" in url:
                return rights
            if "querystockNum" in url:
                return {"resoultCode": "0", "stockNum": stock}
            if "receiverRights" in url:
                return seq.pop(0) if seq else {"resoultCode": "1", "resoultMsg": "系统繁忙"}
            return {}

        client._req = MagicMock(side_effect=fake_req)
        with patch.object(telecom.time, "sleep", lambda *_: None):
            return telecom.run_rights_exchange(
                client, "2元话费", wait_for_window=False, burst=burst)

    def test_rights_exchange_success(self):
        ok, msg = self._run_rights(self._rights_client(), receive_results=[
            {"resoultCode": "0", "resoultMsg": "兑换成功"}])
        self.assertTrue(ok)
        self.assertIn("成功兑换", msg)
        self.assertIn("2元话费", msg)

    def test_rights_exchange_level_insufficient_terminal(self):
        ok, msg = self._run_rights(self._rights_client(), receive_results=[
            {"resoultCode": "1", "resoultMsg": "你还未达到该等级"}])
        self.assertTrue(ok)
        self.assertIn("等级不足", msg)

    def test_rights_exchange_monthly_limit_terminal(self):
        ok, msg = self._run_rights(self._rights_client(), receive_results=[
            {"resoultCode": "1", "resoultMsg": "本月已兑换过话费奖品"}])
        self.assertTrue(ok)
        self.assertIn("本月已兑", msg)

    def test_rights_exchange_already_received_reply_is_monthly_terminal(self):
        """Server reply "您已领取过该权益" must classify as monthly-terminal and carry the marker."""
        ok, msg = self._run_rights(self._rights_client(), receive_results=[
            {"resoultCode": "1", "resoultMsg": "您已领取过该权益"}])
        self.assertTrue(ok)
        self.assertTrue(msg.startswith(telecom._MONTHLY_LIMIT_MARKER))
        self.assertIn("本月已兑/限兑", msg)
        self.assertTrue(telecom._rights_monthly_terminal("您已领取过该权益"))

    def test_rights_exchange_sold_out_terminal(self):
        ok, msg = self._run_rights(self._rights_client(), receive_results=[
            {"resoultCode": "1", "resoultMsg": "奖品已抢光"}])
        self.assertTrue(ok)
        self.assertIn("售罄", msg)

    def test_rights_exchange_already_received_terminal(self):
        rights = self._rights(4)
        for it in rights["V4"]:
            if it["showType"] == "9003":
                it["isReceive"] = "true"
        ok, msg = self._run_rights(self._rights_client(), rights=rights)
        self.assertTrue(ok)
        self.assertIn("本月已兑换", msg)

    def test_rights_exchange_burst_exhausted_transient(self):
        ok, msg = self._run_rights(self._rights_client(), receive_results=[
            {"resoultCode": "1", "resoultMsg": "系统繁忙，再试一次吧"}] * 3)
        self.assertFalse(ok)
        self.assertIn("未成功", msg)

    def test_rights_exchange_429_backoff_then_success(self):
        ok, msg = self._run_rights(self._rights_client(), receive_results=[
            {"resoultCode": "1", "resoultMsg": "", "_http_status": 429},
            {"resoultCode": "0", "resoultMsg": "兑换成功"}])
        self.assertTrue(ok)
        self.assertIn("成功兑换", msg)

    def test_rights_exchange_waf_transient(self):
        ok, msg = self._run_rights(self._rights_client(), receive_results=[
            {"resoultCode": "1", "resoultMsg": "", "_http_status": 412}])
        self.assertFalse(ok)
        self.assertIn("WAF", msg)

    def _run_rights_counting(self, receive_results, burst=8):
        """Run an immediate (no-window) exchange and return (result, submitted URLs)."""
        client = self._rights_client()
        rights = self._rights(4)
        seq = list(receive_results)
        submits = []

        def fake_req(method, url, **kw):
            if "queryLevelRightInfo" in url:
                return rights
            if "querystockNum" in url:
                return {"resoultCode": "0", "stockNum": 102}
            if "receiverRights" in url:
                submits.append(url)
                return seq.pop(0) if seq else {"resoultCode": "1", "resoultMsg": "系统繁忙"}
            return {}

        client._req = MagicMock(side_effect=fake_req)
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "RIGHTS_FALLBACK_TIERS", 0), \
             patch("sys.stdout", new_callable=io.StringIO):
            result = telecom.run_rights_exchange(
                client, "2元话费", wait_for_window=False, burst=burst)
        return result, submits

    def test_rights_exchange_rate_limit_early_stop(self):
        """Two consecutive 操作频繁 replies stop the burst instead of burning all 8."""
        rate = {"resoultCode": "1", "resoultMsg": "操作频繁，请稍后再试"}
        (ok, msg), submits = self._run_rights_counting(
            [dict(rate) for _ in range(8)], burst=8)
        self.assertFalse(ok)
        self.assertEqual(len(submits), 2, "连续两次限频后必须提前停止突发")
        self.assertIn("限频", msg)
        self.assertIn("操作频繁", msg)

    def test_rights_exchange_single_rate_limit_not_early_stop(self):
        """A single transient 操作频繁 followed by normal replies must not stop."""
        results = [
            {"resoultCode": "1", "resoultMsg": "操作频繁，请稍后再试"},
            {"resoultCode": "1", "resoultMsg": "系统繁忙，再试一次吧"},
            {"resoultCode": "0", "resoultMsg": "兑换成功"},
        ]
        (ok, msg), submits = self._run_rights_counting(results, burst=5)
        self.assertTrue(ok, msg)
        self.assertIn("成功兑换", msg)
        self.assertEqual(len(submits), 3)

    def _fixed_window_dt(self):
        fixed_now = datetime(2026, 12, 14, 0, 0, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        return _FixedDT

    def _window_rights_client(self, receive_result, submits):
        client = self._rights_client()
        rights = self._rights(4)

        def fake_req(method, url, **kw):
            if "queryLevelRightInfo" in url:
                return rights
            if "querystockNum" in url:
                return {"resoultCode": "0", "stockNum": 102}
            if "receiverRights" in url:
                submits.append(url)
                return dict(receive_result)
            return {}

        client._req = MagicMock(side_effect=fake_req)
        return client

    def test_rights_exchange_lock_held_submits_nothing(self):
        """The runner that loses the NX race must not send any receiverRights call."""
        submits = []
        client = self._window_rights_client(
            {"resoultCode": "0", "resoultMsg": "兑换成功"}, submits)
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "datetime", self._fixed_window_dt()), \
             patch.object(telecom, "_encrypt_rsa",
                          lambda d: json.dumps(d, ensure_ascii=False)), \
             patch.object(telecom, "redis_set_nx", return_value=("held", "")), \
             patch.object(telecom, "RIGHTS_FALLBACK_TIERS", 0), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            ok, msg = telecom.run_rights_exchange(
                client, "2元话费", wait_for_window=True, burst=3)
        self.assertTrue(ok, msg)
        self.assertEqual(submits, [], "锁丢失者不得发起 receiverRights")
        self.assertIn("另一执行实例", msg)
        self.assertNotIn("❌", out.getvalue())
        self.assertNotIn("失败", msg)

    def test_rights_exchange_burst_success_with_lock_acquired(self):
        """The NX winner fires the burst and releases the lease on success."""
        submits = []
        holder = {}

        def fake_nx(key, value, ttl_seconds=0):
            holder["owner"] = value
            return "acquired", value

        client = self._window_rights_client(
            {"resoultCode": "0", "resoultMsg": "兑换成功"}, submits)
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "datetime", self._fixed_window_dt()), \
             patch.object(telecom, "_encrypt_rsa",
                          lambda d: json.dumps(d, ensure_ascii=False)), \
             patch.object(telecom, "redis_set_nx", side_effect=fake_nx) as nx, \
             patch.object(telecom, "redis_compare_and_delete",
                          return_value=(True, 1)) as cad, \
             patch.object(telecom, "RIGHTS_FALLBACK_TIERS", 0), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(
                client, "2元话费", wait_for_window=True, burst=3)
        self.assertTrue(ok, msg)
        self.assertIn("成功兑换", msg)
        self.assertEqual(len(submits), 1)
        self.assertEqual(nx.call_args.kwargs["ttl_seconds"],
                         telecom.RIGHTS_LOCK_TTL_SECONDS)
        self.assertTrue(holder["owner"])
        cad.assert_called_once_with(
            telecom._rights_lock_key("V1.0FAKEacc", "2026-12-14"),
            holder["owner"])

    def test_rights_exchange_prewindow_lock_key_uses_served_window_day(self):
        """A 23:55 entry must claim the same lease key as a 00:00 entry.

        The key is derived from the served window date (_rights_window_date),
        not the entry wall-clock date: 23:55 on 12-14 serves the 12-15 00:00
        window and must collide with the 12-15 00:00 runner, otherwise both
        fire and the doubled burst re-opens the rate limit.
        """
        submits = []
        holder = {}

        def fake_nx(key, value, ttl_seconds=0):
            holder["key"] = key
            return "acquired", value

        fixed_now = datetime(2026, 12, 14, 23, 55, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        client = self._window_rights_client(
            {"resoultCode": "0", "resoultMsg": "兑换成功"}, submits)
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "_encrypt_rsa",
                          lambda d: json.dumps(d, ensure_ascii=False)), \
             patch.object(telecom, "_rights_wait_until", lambda *_: None), \
             patch.object(telecom, "redis_set_nx", side_effect=fake_nx), \
             patch.object(telecom, "redis_compare_and_delete",
                          return_value=(True, 1)), \
             patch.object(telecom, "RIGHTS_FALLBACK_TIERS", 0), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(
                client, "2元话费", wait_for_window=True, burst=3)
        self.assertTrue(ok, msg)
        self.assertEqual(holder.get("key"),
                         telecom._rights_lock_key("V1.0FAKEacc", "2026-12-15"))

    def test_rights_exchange_burst_exhausted_releases_lock(self):
        """Non-terminal burst outcome must release the lease.

        The 23:55 standby reaches the grace window after the leader's burst;
        a lease held to TTL expiry on the exhausted path would strand that
        fallback burst entirely (no retry is scheduled before tomorrow 23:30).
        """
        submits = []
        released = []

        def fake_nx(key, value, ttl_seconds=0):
            return "acquired", value

        def fake_cad(key, value):
            released.append((key, value))
            return True, 1

        client = self._window_rights_client(
            {"resoultCode": "1", "resoultMsg": "当前抢购人数过多，请稍后再试哦~"},
            submits)
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "datetime", self._fixed_window_dt()), \
             patch.object(telecom, "_encrypt_rsa",
                          lambda d: json.dumps(d, ensure_ascii=False)), \
             patch.object(telecom, "redis_set_nx", side_effect=fake_nx), \
             patch.object(telecom, "_rights_wait_until", lambda *_: None), \
             patch.object(telecom, "redis_compare_and_delete",
                          side_effect=fake_cad), \
             patch.object(telecom, "RIGHTS_FALLBACK_TIERS", 0), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(
                client, "2元话费", wait_for_window=True, burst=2)
        self.assertFalse(ok, msg)
        self.assertEqual(len(submits), 2)
        self.assertEqual(len(released), 1,
                         "burst exhausted must release the single-submitter lease")

    def test_rights_exchange_missing_credentials(self):
        client = self._client()  # 无 sign/accId
        ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=False)
        self.assertFalse(ok)
        self.assertIn("缺少 sign/accId", msg)

    def test_rights_exchange_auth_failure_transient(self):
        client = self._rights_client()
        client._req = MagicMock(return_value={"resoultCode": "1", "resoultMsg": "登录已失效"})
        ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=False)
        self.assertFalse(ok)
        self.assertIn("鉴权失败", msg)

    def test_rights_exchange_no_fake_submitted(self):
        """回归护栏：兑换失败严禁出现旧链路「已提交」假成功文案。"""
        client = self._client()  # 无凭据
        ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=False)
        self.assertFalse(ok)
        self.assertNotIn("已提交", msg)

    def test_rights_exchange_http_500_no_fake_submitted(self):
        """回归护栏（full review）：带凭据的 receiverRights HTTP 500 必须
        如实失败，不得出现「已提交」/「成功兑换」假成功文案。"""
        client = self._rights_client()
        client._req = MagicMock(return_value={
            "code": 500, "msg": "HTTP 500", "_http_error": True})
        with patch.object(telecom.time, "sleep", lambda *_: None):
            ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=False)
        self.assertFalse(ok)
        self.assertNotIn("已提交", msg)
        self.assertNotIn("成功兑换", msg)

    def test_rights_next_window_midnight(self):
        from datetime import datetime as _dt
        # 23:00 → 次日 00:00；00:30 → 再次日 00:00
        w1 = telecom._rights_next_window(_dt(2026, 11, 19, 23, 0, tzinfo=telecom.BJT))
        self.assertEqual((w1.day, w1.hour, w1.minute), (20, 0, 0))
        w2 = telecom._rights_next_window(_dt(2026, 11, 19, 0, 30, tzinfo=telecom.BJT))
        self.assertEqual((w2.day, w2.hour, w2.minute), (20, 0, 0))

    def test_rights_next_due_2330(self):
        """自排程钉在 0 点场前 30 分钟（23:30 BJT）；未开抢场次的暂时性失败
        不得跨过场次（PR #34 评审）。"""
        from datetime import datetime as _dt
        # 22:00 暂时性失败 → 当晚 23:30
        due = telecom._rights_next_due(False, _dt(2026, 11, 19, 22, 0, tzinfo=telecom.BJT))
        self.assertEqual((due.day, due.hour, due.minute), (19, 23, 30))
        # 00:30 终局 → 当晚 23:30（下一个 0 点场是 20 日 00:00）
        due2 = telecom._rights_next_due(True, _dt(2026, 11, 19, 0, 30, tzinfo=telecom.BJT))
        self.assertEqual((due2.day, due2.hour, due2.minute), (19, 23, 30))
        # 23:45 暂时性失败（场次未开抢）→ 立即重试保留场次，不得排到明晚
        t3 = _dt(2026, 11, 19, 23, 45, tzinfo=telecom.BJT)
        due3 = telecom._rights_next_due(False, t3)
        self.assertEqual(due3, t3)
        # 23:59:25 预检抖动（距 0 点 35s）→ 同样立即重试
        t4 = _dt(2026, 11, 19, 23, 59, 25, tzinfo=telecom.BJT)
        self.assertEqual(telecom._rights_next_due(False, t4), t4)
        # 23:45 终局（售罄/限兑）→ 下一场 23:30（次日）
        due5 = telecom._rights_next_due(True, _dt(2026, 11, 19, 23, 45, tzinfo=telecom.BJT))
        self.assertEqual((due5.day, due5.hour, due5.minute), (20, 23, 30))
        # 00:05 暂时性失败（场次已过）→ 下一场 23:30
        due6 = telecom._rights_next_due(False, _dt(2026, 11, 20, 0, 5, tzinfo=telecom.BJT))
        self.assertEqual((due6.day, due6.hour, due6.minute), (20, 23, 30))

    def test_registry_task_is_rolling(self):
        """telecom-exchange 必须注册为 rolling（24h），rolling 检查先于退避检查，
        才能屏蔽心跳半点量化对突发时刻的推移。"""
        from task_registry import TASKS
        cfg = TASKS["telecom-exchange"]
        self.assertEqual(cfg.get("sched", {}).get("type"), "rolling")
        self.assertEqual(float(cfg["sched"].get("period_h")), 24.0)
        self.assertEqual(cfg.get("env", {}).get("TELECOM_MODE"), "exchange")

    def test_rights_schedule_writes_dedicated_rolling_key(self):
        """滚动排程必须写专用 state:rolling: 键 + .rolling_state_ 文件。

        notify 状态键在任务结束后被 orchestrator 整键覆盖——旧实现复用该键
        导致 last_credit_ts 每次运行即被抹掉（2026-11-05 复盘）。
        固定时钟：_rights_next_due 默认读真实 now，CI 在 23:30~00:00 BJT
        窗口内跑时 terminal=False 走「立即重试」分支，断言 23:30 会假红。"""
        captured = {}

        def fake_save(redis_key, state_file, state):
            captured["redis_key"] = redis_key
            captured["state_file"] = state_file
            captured["state"] = state
            return True, True

        from datetime import datetime
        fixed_now = datetime(2026, 11, 19, 22, 0, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        with patch.dict(os.environ, {"CAT_CHECKIN_REDIS_PREFIX": "cat_checkin:"}, clear=False), \
             patch.object(telecom, "save_kv_state", side_effect=fake_save), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch("sys.stdout", new_callable=io.StringIO):
            telecom._rights_schedule_next_run(terminal=False)
        self.assertEqual(captured["redis_key"], "cat_checkin:state:rolling:telecom-exchange")
        self.assertEqual(captured["state_file"], ".rolling_state_telecom-exchange.json")
        next_due = float(captured["state"]["last_credit_ts"]) + 24 * 3600
        due_dt = datetime.fromtimestamp(next_due, telecom.BJT)
        self.assertEqual(due_dt.strftime("%H:%M"), "23:30")
        self.assertEqual(captured["state"].get("monthly_done_ym"), "")

    # ---------- 抢兑主流程出口顺序与会话持久化（2026-11-19 CI 复盘） ----------

    def test_exchange_mode_direct_egress_first(self):
        """0 点抢兑出口队列必须直连优先：CI 实测现签链在所有代理出口失败、
        唯一直连成功；代理先烧 ~60s 超时会侵蚀 23:59:20 预检窗口。"""
        acc = telecom.TelecomAccount(index=1, phone="18912345678")
        observed_labels = []

        def fake_http(task_name=None, proxy=None, **kw):
            observed_labels.append(proxy)
            # 直连候选必须 infer_proxy=False（规则 11）
            if proxy == "":
                self.assertFalse(kw.get("infer_proxy", True))
            return MagicMock()

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime(2026, 12, 3, 23, 30, tzinfo=telecom.BJT)

        with patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "load_all_accounts", return_value=[acc]), \
             patch.object(telecom, "_get_candidate_proxies",
                          return_value=[MagicMock(url="socks5://fake", display_name="代理A")]), \
             patch.object(telecom, "Http", side_effect=fake_http), \
             patch.object(telecom.TelecomClient, "prepare_auth", return_value=True), \
             patch.object(telecom, "run_rights_exchange",
                          return_value=(True, "🎉 成功兑换【LV4等级权益2元话费】")), \
             patch.object(telecom.TelecomClient, "save_session") as m_save, \
             patch.object(telecom, "_rights_schedule_next_run"), \
             patch("sys.stdout", new_callable=io.StringIO):
            rc = telecom.run_exchange_mode()
        self.assertEqual(rc, 0)
        # 首个出口必须是直连（proxy=""），代理仅作兜底
        self.assertEqual(observed_labels[0], "")
        # 终局后会话必须落盘（sign/accId 供下一场复用）
        m_save.assert_called_once()

    def test_exchange_mode_rotates_to_proxy_on_auth_failure(self):
        """直连鉴权类失败 → 轮换代理候选；代理终局后不再继续。"""
        acc = telecom.TelecomAccount(index=1, phone="18912345678")
        ep = MagicMock(url="socks5://fake", display_name="代理A")
        outcomes = [(False, "等级权益查询鉴权失败: 登录已失效"),
                    (True, "🎉 成功兑换【LV4等级权益2元话费】")]

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime(2026, 12, 3, 23, 30, tzinfo=telecom.BJT)

        with patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "load_all_accounts", return_value=[acc]), \
             patch.object(telecom, "_get_candidate_proxies", return_value=[ep]), \
             patch.object(telecom, "Http", return_value=MagicMock()), \
             patch.object(telecom.TelecomClient, "prepare_auth", return_value=True), \
             patch.object(telecom, "run_rights_exchange", side_effect=outcomes) as m_run, \
             patch.object(telecom.TelecomClient, "save_session"), \
             patch.object(telecom, "_rights_schedule_next_run"), \
             patch("sys.stdout", new_callable=io.StringIO):
            rc = telecom.run_exchange_mode()
        self.assertEqual(rc, 0)
        self.assertEqual(m_run.call_count, 2)

    def test_exchange_mode_owned_skip_exits_zero_without_schedule(self):
        """A runner whose slot is owned elsewhere prints a bullet and exits 0.

        It must not save the session or rewrite the rolling state: the owning
        runner writes those, and a late loser write could clear its monthly marker.
        """
        acc = telecom.TelecomAccount(index=1, phone="18912345678")
        owned_msg = (telecom._RIGHTS_OWNED_MARKER
                     + "本场已由另一执行实例发起抢兑，本次未提交")

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime(2026, 12, 14, 0, 0, tzinfo=telecom.BJT)

        with patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "load_all_accounts", return_value=[acc]), \
             patch.object(telecom, "_get_candidate_proxies", return_value=[]), \
             patch.object(telecom, "Http", return_value=MagicMock()), \
             patch.object(telecom.TelecomClient, "prepare_auth", return_value=True), \
             patch.object(telecom, "run_rights_exchange",
                          return_value=(True, owned_msg)), \
             patch.object(telecom.TelecomClient, "save_session") as m_save, \
             patch.object(telecom, "_rights_schedule_next_run") as m_sched, \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = telecom.run_exchange_mode()
        text = out.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("• 抢兑", text)
        self.assertIn("另一执行实例", text)
        self.assertNotIn("❌", text)
        m_save.assert_not_called()
        m_sched.assert_not_called()

    def test_acc_id_roundtrips_through_session_cache(self):
        """accId 必须随 sign 持久化/恢复：缓存 sign 回退档缺 accId 会被
        「缺少 sign/accId」闸门拦死（ticket 一次性，补换大概率失败）。"""
        client = self._rights_client()
        captured = {}

        def fake_save(redis_key, state_file, state):
            captured.update(state)

        with patch.object(telecom, "save_kv_state", side_effect=fake_save), \
             patch("sys.stdout", new_callable=io.StringIO):
            client.save_session()
        self.assertEqual(captured.get("acc_id"), "V1.0FAKEacc")

        fresh = self._client()
        with patch.object(telecom, "load_kv_state", return_value=captured), \
             patch("sys.stdout", new_callable=io.StringIO):
            fresh.restore_cached_session()
        self.assertEqual(fresh.acc_id, "V1.0FAKEacc")
        self.assertEqual(fresh.sign, "V1.0FAKEsign")

    def test_acc_id_not_restored_across_account_switch(self):
        """配置提供新账号 sign 时，不得恢复旧账号缓存的 accId（PR #34 评审）：
        sign/accId 必须同源配对，错配会把兑换打到旧账户。"""
        acc = telecom.TelecomAccount(index=1, phone="18912345678", sign="V1.0FAKEnewsign")
        client = telecom.TelecomClient(acc, MagicMock())
        stale_cache = {"sign": "V1.0FAKEoldsign", "acc_id": "V1.0FAKEoldacc"}
        with patch.object(telecom, "load_kv_state", return_value=stale_cache), \
             patch("sys.stdout", new_callable=io.StringIO):
            client.restore_cached_session()
        self.assertEqual(client.sign, "V1.0FAKEnewsign")
        self.assertEqual(client.acc_id, "", "换账号后旧 accId 不得配到新 sign")

    def test_rights_exchange_negative_success_text_not_terminal(self):
        """「未兑换成功，请稍后重试」含「兑换成功」子串但 rc=1：不得判成功。"""
        ok, msg = self._run_rights(self._rights_client(), receive_results=[
            {"resoultCode": "1", "resoultMsg": "未兑换成功，请稍后重试"}] * 3)
        self.assertFalse(ok)
        self.assertNotIn("成功兑换", msg)

    def test_rights_exchange_stock_service_error_not_terminal(self):
        """「库存服务异常」含「库存」但是故障文案：不得判售罄终局。"""
        ok, msg = self._run_rights(self._rights_client(), receive_results=[
            {"resoultCode": "1", "resoultMsg": "库存服务异常，请稍后重试"}] * 3)
        self.assertFalse(ok)
        self.assertNotIn("售罄", msg)

    def test_rights_exchange_unknown_level_transient(self):
        """协议成功但 currentLevel 缺失：暂时性失败交框架重试，不得终局。"""
        client = self._rights_client()
        client._req = MagicMock(return_value={"resoultCode": "0"})
        with patch.object(telecom.time, "sleep", lambda *_: None):
            ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=False)
        self.assertFalse(ok)
        self.assertIn("无法确定账号等级", msg)

    def test_rights_exchange_limit_query_error_not_terminal(self):
        """「每月限兑次数查询异常」含「每月/限兑」但是故障文案：不得判终局
        （PR #34 第二轮评审）。"""
        ok, msg = self._run_rights(self._rights_client(), receive_results=[
            {"resoultCode": "1", "resoultMsg": "每月限兑次数查询异常，请稍后重试"}] * 3)
        self.assertFalse(ok)
        self.assertNotIn("本月已兑", msg)

    # ---------- 每日签到大转盘（2026-11-19 HAR 逆向接入） ----------

    def _wheel_client(self, remain=3, beans=1000, cost=20):
        client = self._rights_client()
        self._wheel_attr = {"code": 0, "data": {
            "provinceCode": "990001", "province": "测试省",
            "cityCode": "9900100", "city": "测试市",
        }}
        self._wheel_status = {"resoultCode": "0", "data": {
            "remainCount": remain, "userMaximum": "3", "amount": cost,
            "beanAmount": beans, "showEntry": True, "state": "1",
        }}
        self._wheel_submits = []
        return client

    def _wheel_req(self, client, submit_results):
        seq = list(submit_results)

        def fake_req(method, url, **kw):
            if "getAttribution" in url:
                return self._wheel_attr
            if "getWheelStatusAndInfo" in url:
                return self._wheel_status
            if "wheelRewardSubmit" in url:
                self._wheel_submits.append(kw.get("json_data"))
                return seq.pop(0) if seq else {"code": 1, "msg": "系统繁忙"}
            return {}

        client._req = MagicMock(side_effect=fake_req)

    def test_wheel_draws_all_remaining(self):
        """remainCount=3 → 连抽 3 次，奖品汇总；para.phone 必须填 accId。"""
        client = self._wheel_client(remain=3)
        self._wheel_req(client, [
            {"code": 0, "data": {"prizeName": "88金豆", "prizeState": "0"}},
            {"code": 0, "data": {"prizeName": "188金豆", "prizeState": "0"}},
            {"code": 0, "data": {"prizeName": "漫花纸品10元优惠券", "prizeState": "0"}},
        ])
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertEqual(res, "88金豆、188金豆、漫花纸品10元优惠券")
        self.assertEqual(len(self._wheel_submits), 3)

    def test_wheel_respects_server_remain_zero(self):
        """remainCount=0 → 今日已抽，不发任何提交。"""
        client = self._wheel_client(remain=0)
        self._wheel_req(client, [])
        with patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertEqual(res, "今日已抽")
        self.assertEqual(len(self._wheel_submits), 0)

    def test_wheel_stops_on_insufficient_beans(self):
        """余额 < 单抽成本 → 停手不硬抽。"""
        client = self._wheel_client(remain=3, beans=10, cost=20)
        self._wheel_req(client, [])
        with patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertIn("金豆不足", res)
        self.assertEqual(len(self._wheel_submits), 0)

    def test_wheel_server_exhausted_stops(self):
        """服务端裁决次数用尽（「今日已抽完」）→ 停手，不继续提交。"""
        client = self._wheel_client(remain=3)
        self._wheel_req(client, [
            {"code": 0, "data": {"prizeName": "88金豆"}},
            {"code": 1, "resoultMsg": "今日抽奖次数已用完", "data": {}},
        ])
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertEqual(res, "88金豆")
        self.assertEqual(len(self._wheel_submits), 2)

    def test_wheel_timeout_msg_not_reported_as_drawn(self):
        """「抽奖请求已超时，请稍后重试」是传输故障，不得因含「已」「抽」
        误判为「今日已抽」（PR #34 终局评审，规则 9a(1)）。"""
        client = self._wheel_client(remain=3)
        self._wheel_req(client, [
            {"code": 500, "msg": "抽奖请求已超时，请稍后重试", "data": {}},
        ])
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertIn("提交故障", res)
        self.assertIn("超时", res)
        self.assertNotIn("今日已抽", res)
        self.assertEqual(len(self._wheel_submits), 1, "故障后不得继续提交")

    def test_wheel_non_200_with_code0_not_success(self):
        """HTTP 非 200 即使正文带 code:0 + prizeName 也不得判成功
        （网关错误页可能回显业务字段，PR #34 第十三轮评审）。"""
        client = self._wheel_client(remain=3)
        self._wheel_req(client, [
            {"code": 0, "_http_status": 502, "data": {"prizeName": "88金豆"}},
        ])
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertIn("提交故障", res)
        self.assertNotIn("88金豆", res)
        self.assertEqual(len(self._wheel_submits), 1)

    def test_wheel_server_msg_pii_redacted_before_truncate(self):
        """服务端原始 msg 含裸手机号：必须先全文 PII 脱敏再截断，
        不得把完整号码带进公开日志/日报（PR #34 终局自审）。"""
        client = self._wheel_client(remain=3)
        self._wheel_req(client, [
            {"code": 1, "msg": "账号13812345678抽奖失败，请稍后重试", "data": {}},
        ])
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertNotIn("13812345678", res)
        self.assertIn("提交故障", res)

    def test_rights_terminal_msg_pii_redacted(self):
        """等级权益终局文案（售罄/限兑）里的裸手机号同样必须脱敏。"""
        client = self._rights_client()
        ok, msg = self._run_rights(client, receive_results=[
            {"resoultCode": "1", "resoultMsg": "账号13812345678已抢光，请下次再来"},
        ])
        self.assertTrue(ok)
        self.assertNotIn("13812345678", msg)
        self.assertIn("已售罄", msg)

    def test_wheel_mixed_code1_resoult0_not_success(self):
        """提交接口 code=1 + resoultCode="0" 混合响应不得判成功：
        转盘提交成功码只认 code=0（PR #34 第十四轮评审）。"""
        client = self._wheel_client(remain=3)
        self._wheel_req(client, [
            {"code": 1, "resoultCode": "0", "data": {"prizeName": "88金豆"}},
        ])
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertNotIn("88金豆", res)
        self.assertIn("提交故障", res)
        self.assertEqual(len(self._wheel_submits), 1)

    def test_wheel_missing_creds_silent(self):
        """缺 sign/accId → 空串静默跳过（不重复刷屏）。"""
        client = self._client()
        self.assertEqual(client.wheel_daily_draws(), "")

    def test_wheel_para_phone_is_acc_id(self):
        """Verify RSA payloads across getAttribution, getWheelStatusAndInfo, and 5-field submit."""
        client = self._wheel_client(remain=1)
        encrypted_payloads = []

        def fake_encrypt(payload):
            encrypted_payloads.append(dict(payload))
            return "V1.0FAKEcipher"

        self._wheel_req(client, [{"code": 0, "data": {"prizeName": "88金豆"}}])
        with patch.object(telecom, "_encrypt_rsa", side_effect=fake_encrypt), \
             patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertEqual(res, "88金豆")
        self.assertEqual(encrypted_payloads, [
            {"phone": "V1.0FAKEacc"},
            {"phone": "V1.0FAKEacc", "provinceCode": "990001"},
            {
                "phone": "V1.0FAKEacc",
                "provinceCode": "990001",
                "province": "测试省",
                "cityCode": "9900100",
                "city": "测试市",
            },
        ])

    def test_wheel_missing_remain_count_not_reported_as_drawn(self):
        """查询成功但缺 remainCount：字段异常，不得报「今日已抽」
        （PR #34 第三轮评审）。"""
        client = self._wheel_client()
        self._wheel_status = {"resoultCode": "0", "data": {"amount": 20}}
        self._wheel_req(client, [])
        with patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertIn("字段异常", res)
        self.assertNotIn("今日已抽", res)

    def test_wheel_submit_failure_stops_and_reports(self):
        """提交故障（系统繁忙）：立即停手、如实报故障，不得报「未中奖」、
        不得继续盲提交（PR #34 第三轮评审）。"""
        client = self._wheel_client(remain=3)
        self._wheel_req(client, [
            {"code": 0, "data": {"prizeName": "88金豆"}},
            {"code": 1, "msg": "系统繁忙，请稍后再试"},
        ])
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertIn("88金豆", res)
        self.assertIn("提交故障", res)
        self.assertNotIn("未中奖", res)
        self.assertEqual(len(self._wheel_submits), 2, "故障后不得继续提交")

    def test_wheel_all_submit_failure_not_reported_as_no_prize(self):
        """全部提交故障：报故障而非「未中奖」。"""
        client = self._wheel_client(remain=3)
        self._wheel_req(client, [{"code": -1, "msg": "HTTP -1"}])
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertIn("提交故障", res)
        self.assertNotIn("未中奖", res)
        self.assertEqual(len(self._wheel_submits), 1)

    def test_wheel_non_dict_data_no_crash(self):
        """data 非字典（如 [1]）：返回字段异常，不得抛 AttributeError 中断
        已签到账号的后续任务（PR #34 第四轮评审）。"""
        client = self._wheel_client()
        self._wheel_status = {"resoultCode": "0", "data": [1]}
        self._wheel_req(client, [])
        with patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertIn("字段异常", res)

    def test_wheel_submit_beans_insufficient_reason_kept(self):
        """查询余额足够但提交时服务端裁决金豆不足：保留真实拒绝原因，
        不得吞成「今日已抽」（PR #34 第四轮评审）。"""
        client = self._wheel_client(remain=3, beans=1000)
        self._wheel_req(client, [{"code": 1, "resoultMsg": "金豆不足，无法抽奖", "data": {}}])
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertIn("金豆不足", res)
        self.assertNotEqual(res, "今日已抽")
        self.assertEqual(len(self._wheel_submits), 1)

    def test_wheel_attribution_to_submit_http_end_to_end(self):
        """Verify TelecomClient._req sends signed RSA para payloads across all 3 endpoints."""
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome 库，跳过测试")
        from common import Response

        acc = telecom.TelecomAccount(index=1, phone="18900001234", sign="V1.0FAKEsign")
        calls = []

        def fake_http_req(method, url, headers=None, json_data=None, data=None, timeout=15):
            calls.append((method, url, headers, json_data))
            if "getAttribution" in url:
                body = json.dumps({
                    "code": 0,
                    "data": {
                        "provinceCode": "990001",
                        "province": "测试省",
                        "cityCode": "9900100",
                        "city": "测试市",
                    },
                }).encode("utf-8")
            elif "getWheelStatusAndInfo" in url:
                body = json.dumps({
                    "resoultCode": "0",
                    "data": {
                        "remainCount": 1,
                        "userMaximum": "3",
                        "amount": 20,
                        "beanAmount": 100,
                        "showEntry": True,
                        "state": "1",
                    },
                }).encode("utf-8")
            else:
                body = json.dumps({
                    "code": 0,
                    "data": {"prizeName": "88金豆", "prizeState": "0"},
                }).encode("utf-8")
            return Response(200, None, body, url)

        mock_http = MagicMock()
        mock_http.request = MagicMock(side_effect=fake_http_req)
        client = telecom.TelecomClient(acc, mock_http)
        client.acc_id = "V1.0FAKEacc"
        with patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertEqual(res, "88金豆")
        self.assertEqual(
            [c[1] for c in calls],
            [telecom.WHEEL_ATTRIBUTION_URL, telecom.WHEEL_STATUS_URL, telecom.WHEEL_SUBMIT_URL],
        )
        for _, _, headers, json_data in calls:
            self.assertEqual(headers.get("sign"), "V1.0FAKEsign")
            self.assertRegex(json_data.get("para", ""), r"^[0-9a-f]+$")
            self.assertGreaterEqual(len(json_data["para"]), 256)

    def test_wheel_attribution_failure_and_missing_province_code(self):
        """Attribution HTTP/code failure or missing provinceCode must fail honestly with PII redacted."""
        client = self._wheel_client()
        self._wheel_attr = {"code": 1, "message": "账号13812345678归属地失败"}
        self._wheel_req(client, [])
        with patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertIn("转盘归属地查询失败", res)
        self.assertNotIn("13812345678", res)
        self.assertEqual(client._req.call_count, 1)

        client2 = self._wheel_client()
        self._wheel_attr = {"code": 0, "data": {"province": "测试省"}}
        self._wheel_req(client2, [])
        with patch("sys.stdout", new_callable=io.StringIO):
            res2 = client2.wheel_daily_draws()
        self.assertEqual(res2, "转盘归属地查询失败(缺 provinceCode)")
        self.assertEqual(client2._req.call_count, 1)

    def test_wheel_attribution_missing_submit_fields(self):
        """Missing province/cityCode/city aborts submit as field anomaly only when drawing."""
        client = self._wheel_client(remain=2, beans=100, cost=20)
        self._wheel_attr = {"code": 0, "data": {"provinceCode": "990001", "province": "测试省"}}
        self._wheel_req(client, [])
        with patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertEqual(res, "转盘归属地字段异常(缺 cityCode/city)")
        self.assertEqual(len(self._wheel_submits), 0)

        # When remainCount == 0, missing city fields should still report already drawn.
        client_done = self._wheel_client(remain=0)
        self._wheel_attr = {"code": 0, "data": {"provinceCode": "990001"}}
        self._wheel_req(client_done, [])
        with patch("sys.stdout", new_callable=io.StringIO):
            res_done = client_done.wheel_daily_draws()
        self.assertEqual(res_done, "今日已抽")

    def test_wheel_status_http_500_with_resoult0_rejected(self):
        """Non-200 status from getWheelStatusAndInfo must fail even with resoultCode='0'."""
        client = self._wheel_client(remain=3)
        self._wheel_status = {"resoultCode": "0", "_http_status": 500, "data": {"remainCount": 3}}
        self._wheel_req(client, [])
        with patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertIn("转盘查询失败", res)
        self.assertIn("HTTP 500", res)
        self.assertEqual(len(self._wheel_submits), 0)

        # Non-200 status with resoultCode='0' fails with HTTP 500; HTTP 200 missing resoultCode preserves code=0.
        client_c0 = self._wheel_client(remain=3)
        self._wheel_status = {"code": 0, "data": {"remainCount": 3}}
        self._wheel_req(client_c0, [])
        with patch("sys.stdout", new_callable=io.StringIO):
            res_c0 = client_c0.wheel_daily_draws()
        self.assertEqual(res_c0, "转盘查询失败(code=0)")

    def test_wheel_status_state_none_and_zero_amount(self):
        """Omitted state (None) must not mark closed, and amount=0 must not become 20."""
        client = self._wheel_client(remain=1, beans=0, cost=0)
        del self._wheel_status["data"]["state"]
        self._wheel_req(client, [{"code": 0, "data": {"prizeName": "88金豆"}}])
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertEqual(res, "88金豆")
        self.assertEqual(len(self._wheel_submits), 1)

    def test_wheel_status_missing_bean_amount_not_treated_as_zero(self):
        """Omitted beanAmount (None) must not trigger false insufficient-beans skip."""
        client = self._wheel_client(remain=1, beans=None, cost=20)
        del self._wheel_status["data"]["beanAmount"]
        self._wheel_req(client, [{"code": 0, "data": {"prizeName": "88金豆"}}])
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertEqual(res, "88金豆")
        self.assertEqual(len(self._wheel_submits), 1)

    def test_wheel_submit_message_key_extracted(self):
        """wheelRewardSubmit errors carried in 'message' must be surfaced."""
        client = self._wheel_client(remain=1)
        self._wheel_req(client, [{"code": 1, "message": "服务异常，请稍后尝试吧~"}])
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.wheel_daily_draws()
        self.assertEqual(res, "转盘提交故障(服务异常，请稍后尝试吧~)")

    def test_wapact_null_biz_no_crash(self):
        """Null biz/resultInfo or missing code on wapact must fail honestly without crashing."""
        if not telecom.HAS_CRYPTO:
            self.skipTest("缺少 pycryptodome 库，跳过测试")
        acc = telecom.TelecomAccount(
            index=1, phone="18900001234", sign="V1.0FAKEsign", authorization="Bearer V1.0FAKEbearer",
        )
        client = telecom.TelecomClient(acc, MagicMock())

        def fake_req(method, url, **kw):
            if "webSign/sign" in url:
                return {"code": 0, "msg": "签到成功 +10 金豆"}
            if "queryTurnTable" in url:
                return {"code": 0, "biz": {"wzTurntable": {"code": "act1"}}}
            if "detail/check" in url:
                return {"code": 0, "biz": {"resultInfo": {"userMaximum": 1, "userCount": 0}}}
            if "golden/api/lottery" in url:
                return {"code": 500, "biz": None, "message": "服务异常"}
            if "webSign/homepage" in url:
                return {"code": 0, "data": None}
            if "userCoinInfo" in url:
                return {"code": 0, "totalCoin": 100}
            return {"code": 0}

        client._req = MagicMock(side_effect=fake_req)
        with patch.object(client, "restore_cached_session", return_value=True), \
             patch.object(client, "save_session", return_value=None), \
             patch("sys.stdout", new_callable=io.StringIO):
            outcome = telecom.execute_telecom_task(client)
        self.assertEqual(outcome["status"], "成功")
        self.assertEqual(outcome["lottery_res"], "抽奖故障(服务异常)")

        # detail/check returning biz: null must report query anomaly, never "今日已抽".
        def fake_req_null_chk(method, url, **kw):
            if "detail/check" in url:
                return {"code": 0, "biz": None}
            return fake_req(method, url, **kw)

        client._req = MagicMock(side_effect=fake_req_null_chk)
        with patch.object(client, "restore_cached_session", return_value=True), \
             patch.object(client, "save_session", return_value=None), \
             patch("sys.stdout", new_callable=io.StringIO):
            outcome2 = telecom.execute_telecom_task(client)
        self.assertEqual(outcome2["lottery_res"], "抽奖查询异常(缺 resultInfo)")

        # detail/check returning {} (missing code) must fail, never succeed as "今日已抽".
        def fake_req_empty_chk(method, url, **kw):
            if "detail/check" in url:
                return {}
            return fake_req(method, url, **kw)

        client._req = MagicMock(side_effect=fake_req_empty_chk)
        with patch.object(client, "restore_cached_session", return_value=True), \
             patch.object(client, "save_session", return_value=None), \
             patch("sys.stdout", new_callable=io.StringIO):
            outcome3 = telecom.execute_telecom_task(client)
        self.assertIn("抽奖查询失败", outcome3["lottery_res"])

        # golden/api/lottery returning {} (missing code) or code=0 with biz:null must not claim "抽奖完成".
        for bad_draw, expected_frag in (({}, "抽奖故障"), ({"code": 0, "biz": None}, "抽奖响应字段异常")):
            def fake_req_bad_draw(method, url, _bad=bad_draw, **kw):
                if "golden/api/lottery" in url:
                    return _bad
                return fake_req(method, url, **kw)

            client._req = MagicMock(side_effect=fake_req_bad_draw)
            with patch.object(client, "restore_cached_session", return_value=True), \
                 patch.object(client, "save_session", return_value=None), \
                 patch("sys.stdout", new_callable=io.StringIO):
                outcome4 = telecom.execute_telecom_task(client)
            self.assertIn(expected_frag, outcome4["lottery_res"])
            self.assertNotIn("抽奖完成", outcome4["lottery_res"])

        # queryTurnTable business error (HTTP 500 body without transport flag) fails
        # without a reward badge but must not be retried as a network fault.
        with patch.object(client, "jindou_query_turntable", return_value={"code": 500, "msg": "服务已降级"}), \
             patch.object(client, "restore_cached_session", return_value=True), \
             patch.object(client, "save_session", return_value=None), \
             patch("sys.stdout", new_callable=io.StringIO):
            outcome5 = telecom.execute_telecom_task(client)
        self.assertTrue(outcome5["lottery_res"].startswith("抽奖查询失败("))
        self.assertFalse(outcome5["retry_pending"])
        self.assertNotIn("今日已抽", outcome5["lottery_res"])
        rep = extract_for("telecom.py", f"👤 用户: 【189****1234】\n• 抽奖: 【{outcome5['lottery_res']}】\n")
        self.assertEqual([t for k, t in rep["badges"] if k == "reward"], [])

        # queryTurnTable HTTP 200 code=0 without active wzTurntable reports 暂无活动 (no reward badge).
        with patch.object(client, "jindou_query_turntable", return_value={"code": 0, "biz": {}}), \
             patch.object(client, "restore_cached_session", return_value=True), \
             patch.object(client, "save_session", return_value=None), \
             patch("sys.stdout", new_callable=io.StringIO):
            outcome6 = telecom.execute_telecom_task(client)
        self.assertEqual(outcome6["lottery_res"], "暂无活动")
        rep6 = extract_for("telecom.py", f"👤 用户: 【189****1234】\n• 抽奖: 【{outcome6['lottery_res']}】\n")
        self.assertEqual([t for k, t in rep6["badges"] if k == "reward"], [])

    def test_main_prints_wheel_error_after_account_bullets(self):
        """main() must print ❌ 签到大转盘 after • bullets so ex_telecom keeps all bullets."""
        acc = telecom.TelecomAccount(index=1, phone="18900001234", sign="V1.0FAKEsign")
        fake_outcome = {
            "status": "成功",
            "gain_bean": 10,
            "streak_days": 5,
            "lottery_res": "5G流量包；签到大转盘: 转盘提交故障(服务异常)",
            "wheel_error": "转盘提交故障(服务异常)",
            "task_res": "今日已完成",
            "food_res": "今日已喂满",
            "total_bean": "100",
            "error": "",
        }
        with patch.object(telecom, "load_all_accounts", return_value=[acc]), \
             patch.object(telecom, "_run_account", return_value=(True, fake_outcome)), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            telecom.main()
        stdout = out.getvalue()
        self.assertLess(stdout.index("• 签到:"), stdout.index("❌ 签到大转盘:"))
        self.assertLess(stdout.index("• 资产:"), stdout.index("❌ 签到大转盘:"))
        r = extract_for("telecom.py", stdout)
        self.assertEqual(len(r["lines"]), 1)
        self.assertIn("金豆 100", r["lines"][0])
        self.assertEqual(r["assets"], [("金豆", 100.0)])
        self.assertIn(("reward", "抽奖 5G流量包"), r["badges"])
        self.assertTrue(r["error_lines"])

    def test_main_marks_retry_pending_as_failure(self):
        """retry_pending 的账号（签到成功但转盘网络异常）不得计成功，输出 ❌ 失败行。"""
        acc = telecom.TelecomAccount(index=1, phone="18900001234", sign="V1.0FAKEsign")
        fake_outcome = {
            "status": "成功",
            "gain_bean": 10,
            "streak_days": 1,
            "lottery_res": "金豆转盘网络异常，跳过本轮转盘与任务，等待换出口重跑",
            "wheel_error": "金豆转盘网络异常，跳过本轮转盘与任务，等待换出口重跑",
            "task_res": "",
            "food_res": "",
            "total_bean": "",
            "error": "",
            "retry_pending": True,
        }
        with patch.object(telecom, "load_all_accounts", return_value=[acc]), \
             patch.object(telecom, "_run_account", return_value=(False, fake_outcome)), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            with self.assertRaises(SystemExit):
                telecom.main()
        stdout = out.getvalue()
        self.assertIn("❌ 签到失败", stdout)
        self.assertIn("金豆转盘网络异常", stdout)
        self.assertNotIn("• 签到:", stdout)

    def test_run_account_skips_candidate_when_budget_exhausted(self):
        """剩余预算不足以执行候选出口时，不得再发起请求，直接返回 retry_pending。"""
        acc = telecom.TelecomAccount(index=1, phone="18900001234", sign="V1.0FAKEsign")
        fake_ep = MagicMock()
        fake_ep.display_name = "【CN-01】"
        fake_ep.url = "http://127.0.0.1:1"
        with patch.object(telecom, "_get_candidate_proxies", return_value=[fake_ep]), \
             patch.object(telecom, "execute_telecom_task") as exec_mock, \
             patch.object(telecom, "_load_candidate_offset", return_value=0), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, outcome = telecom._run_account(acc, budget=5.0)
        exec_mock.assert_not_called()
        self.assertFalse(ok)
        self.assertTrue(outcome["retry_pending"])
        self.assertIn("预算不足", outcome["error"])

    def test_run_account_skips_when_budget_exhausted_to_zero(self):
        """预算恰好为 0（或负）时同样不得启动候选出口。"""
        acc = telecom.TelecomAccount(index=1, phone="18900001234", sign="V1.0FAKEsign")
        fake_ep = MagicMock()
        fake_ep.display_name = "【CN-01】"
        fake_ep.url = "http://127.0.0.1:1"
        for budget in (0.0, -10.0):
            with patch.object(telecom, "_get_candidate_proxies", return_value=[fake_ep]), \
                 patch.object(telecom, "execute_telecom_task") as exec_mock, \
                 patch.object(telecom, "_load_candidate_offset", return_value=0), \
                 patch("sys.stdout", new_callable=io.StringIO):
                ok, outcome = telecom._run_account(acc, budget=budget)
            exec_mock.assert_not_called()
            self.assertFalse(ok)
            self.assertTrue(outcome["retry_pending"])

    def test_run_account_none_budget_never_blocks(self):
        """budget=None 表示分配未知，不得因为预算跳过候选出口。"""
        acc = telecom.TelecomAccount(index=1, phone="18900001234", sign="V1.0FAKEsign")
        fake_ep = MagicMock()
        fake_ep.display_name = "【CN-01】"
        fake_ep.url = "http://127.0.0.1:1"
        ok_outcome = {
            "status": "成功", "gain_bean": 10, "streak_days": 1,
            "lottery_res": "", "wheel_error": "", "task_res": "",
            "food_res": "", "total_bean": "", "error": "",
            "retry_pending": False, "retry_reason": "",
        }
        with patch.object(telecom, "_get_candidate_proxies", return_value=[fake_ep]), \
             patch.object(telecom, "execute_telecom_task", return_value=ok_outcome) as exec_mock, \
             patch.object(telecom, "_load_candidate_offset", return_value=0), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, _ = telecom._run_account(acc, budget=None)
        self.assertTrue(ok)
        exec_mock.assert_called_once()

    def test_rotate_candidates_reaches_direct_egress(self):
        """轮换必须能轮到直连出口，否则直连可用的账号永远拿不到。"""
        a = MagicMock(display_name="【CN-01】")
        b = MagicMock(display_name="【CN-02】")
        order = lambda off: [c.display_name if c else "直连"
                             for c in telecom._rotate_candidates([a, b, None], off)]
        self.assertEqual(order(0), ["【CN-01】", "【CN-02】", "直连"])
        self.assertEqual(order(1), ["【CN-02】", "直连", "【CN-01】"])
        self.assertEqual(order(2), ["直连", "【CN-01】", "【CN-02】"])
        self.assertEqual(order(3), order(0))

    def test_candidate_offset_is_per_account(self):
        """偏移必须按账号分键：共享一个值会让多个失败账号各推一格后回到原点。"""
        acc1 = telecom.TelecomAccount(index=1, phone="18900000001")
        acc2 = telecom.TelecomAccount(index=2, phone="18900000002")
        key1 = telecom._candidate_offset_keys(telecom._account_key(acc1))
        key2 = telecom._candidate_offset_keys(telecom._account_key(acc2))
        self.assertNotEqual(key1, key2)
        self.assertTrue(key1[1].endswith("_state.json"))

    def test_transport_failure_excludes_auth_rejections(self):
        """401/403 与业务错误码不得被判为传输失败（否则会无谓轮换出口）。"""
        for res, expected in (
            ({"code": -1, "msg": "URLError", "_http_error": True}, True),
            ({"code": 502, "msg": "HTTP 502", "_http_error": True}, True),
            ({"code": 401, "msg": "HTTP 401", "_http_error": True}, False),
            ({"code": 403, "msg": "HTTP 403", "_http_error": True}, False),
            ({"code": 500, "msg": "服务已降级"}, False),
            ({"code": 0, "data": {}}, False),
            ({"code": "x", "_http_error": True}, False),
            # JSON-body HTTP errors carry _http_status without _http_error.
            ({"code": 502, "msg": "网关错误", "_http_status": 502}, True),
            ({"code": 503, "_http_status": 503}, True),
            ({"code": 401, "_http_status": 401}, False),
            ({"code": 403, "_http_status": 403}, False),
            ({"code": 400, "_http_status": 400}, False),
        ):
            self.assertIs(telecom.TelecomClient._is_transport_failure(res), expected, res)

    def test_lottery_transport_failure_returns_pending_immediately(self):
        """金豆转盘传输失败必须立刻返回 pending，不得继续扫任务拖满预算。"""
        acc = telecom.TelecomAccount(
            index=1, phone="18900001234", sign="V1.0FAKEsign",
            authorization="Bearer V1.0FAKEbearer",
        )
        client = telecom.TelecomClient(acc, MagicMock())
        client.jindou_query_turntable = MagicMock(
            return_value={"code": -1, "msg": "URLError", "_http_error": True}
        )
        client._req = MagicMock(return_value={"code": 0, "msg": "签到成功 +10 金豆"})
        with patch.object(client, "restore_cached_session", return_value=True), \
             patch.object(client, "save_session", return_value=None), \
             patch("sys.stdout", new_callable=io.StringIO):
            outcome = telecom.execute_telecom_task(client)
        self.assertTrue(outcome["retry_pending"])
        self.assertIn("网络异常", outcome["lottery_res"])
        self.assertEqual(outcome["task_res"], "")

    def test_main_exits_nonzero_when_any_account_pending(self):
        """任一账号 retry_pending 都必须非零退出，避免整任务被记成功而当天不再重跑。"""
        accs = [
            telecom.TelecomAccount(index=i, phone=f"1890000123{i}", sign="V1.0FAKEsign")
            for i in (1, 2)
        ]
        ok_outcome = {
            "status": "成功", "gain_bean": 10, "streak_days": 1,
            "lottery_res": "", "wheel_error": "", "task_res": "",
            "food_res": "", "total_bean": "", "error": "",
            "retry_pending": False, "retry_reason": "",
        }
        pending_outcome = dict(ok_outcome, status="失败", retry_pending=True,
                              retry_reason="任务预算不足，未完成本次签到",
                              error="任务预算不足，未完成本次签到")
        with patch.object(telecom, "load_all_accounts", return_value=accs), \
             patch.object(telecom, "_run_account",
                          side_effect=[(True, ok_outcome), (False, pending_outcome)]), \
             patch.object(telecom, "PER_ACCOUNT_SPACING_SECONDS", 0), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            with self.assertRaises(SystemExit) as ctx:
                telecom.main()
        self.assertEqual(ctx.exception.code, 1)
        self.assertIn("预算不足", out.getvalue())

    def test_wheel_failure_outcome_is_returned_as_failure(self):
        """签到成功但轮盘传输失败：必须返回失败+pending，且不自动重放同账号（H3）。"""
        acc = telecom.TelecomAccount(
            index=1, phone="18900001234", sign="V1.0FAKEsign",
            authorization="Bearer V1.0FAKEbearer",
        )
        fake_ep = MagicMock()
        fake_ep.display_name = "【CN-01】"
        fake_ep.url = "http://127.0.0.1:1"
        signed = dict(
            telecom.execute_telecom_task.__globals__["_empty_outcome"](),
            status="成功", gain_bean=10, streak_days=1, total_bean="100",
            lottery_res="抽奖故障(URLError)", wheel_error="抽奖故障(URLError)",
        )
        def fake_exec(client):
            client._wheel_network_failure = True
            return signed

        with patch.object(telecom, "_get_candidate_proxies", return_value=[fake_ep]), \
             patch.object(telecom, "execute_telecom_task", side_effect=fake_exec) as exec_mock, \
             patch.object(telecom, "_load_candidate_offset", return_value=0), \
             patch.object(telecom, "_save_candidate_offset") as save_mock, \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, outcome = telecom._run_account(acc)
        self.assertFalse(ok)
        self.assertTrue(outcome["retry_pending"])
        self.assertTrue(outcome["error"])
        # 偏移必须按账号落盘，且指向下一个候选；测试不得写真实 state。
        save_mock.assert_called_once()
        self.assertEqual(save_mock.call_args.args[0], telecom._account_key(acc))
        self.assertEqual(save_mock.call_args.args[1], 1)

    def test_offset_advances_past_the_candidate_that_failed(self):
        """同一次调用里 A 网络失败跳过、B 轮盘失败，偏移必须指向 B 之后。

        只写 ``offset + 1`` 的实现会保存 1（再次回到 B），只有按候选真实下标
        推进才会得到 2——这个用例就是两者的分界。
        """
        acc = telecom.TelecomAccount(
            index=1, phone="18900001234", sign="V1.0FAKEsign",
            authorization="Bearer V1.0FAKEbearer",
        )
        ep_a, ep_b = MagicMock(display_name="【CN-01】"), MagicMock(display_name="【CN-02】")
        ep_a.url, ep_b.url = "http://127.0.0.1:1", "http://127.0.0.1:2"
        calls = []

        def fake_exec(client):
            calls.append(client.http.proxy_endpoint or client.http.has_proxy)
            if len(calls) == 1:
                # A：签到现在网络上就失败，非 pending → 循环继续到 B
                return dict(telecom._empty_outcome(),
                            error="网络请求异常（现签未取得 sign）")
            # B：签到成功但轮盘传输失败 → pending
            client._wheel_network_failure = True
            return dict(telecom._empty_outcome(), status="成功",
                        lottery_res="抽奖故障", wheel_error="抽奖故障")

        with patch.object(telecom, "_get_candidate_proxies", return_value=[ep_a, ep_b]), \
             patch.object(telecom, "execute_telecom_task", side_effect=fake_exec), \
             patch.object(telecom, "_load_candidate_offset", return_value=0), \
             patch.object(telecom, "_save_candidate_offset") as save_mock, \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, outcome = telecom._run_account(acc)
        self.assertFalse(ok)
        self.assertTrue(outcome["retry_pending"])
        self.assertEqual(len(calls), 2, "A 失败后必须继续执行 B")
        self.assertEqual(save_mock.call_args.args[1], 2)

    def test_main_reserve_never_starves_first_account(self):
        """账号多时预留不得把当前账号预算压到 60s 以下（否则永久跳过）。"""
        accs = [
            telecom.TelecomAccount(index=i, phone=f"1890000{i:04d}", sign="V1.0FAKEsign")
            for i in range(1, 19)
        ]
        budgets = []

        def fake_run(_acc, budget=None):
            budgets.append(budget)
            return True, dict(
                telecom.execute_telecom_task.__globals__["_empty_outcome"](),
                status="成功",
            )

        with patch.object(telecom, "load_all_accounts", return_value=accs), \
             patch.object(telecom, "_run_account", side_effect=fake_run), \
             patch.object(telecom, "PER_ACCOUNT_SPACING_SECONDS", 0), \
             patch.object(telecom, "_TASK_STARTED_AT", time.monotonic()), \
             patch.dict(os.environ, {"TASK_TIMEOUT": "540"}), \
             patch("sys.stdout", new_callable=io.StringIO):
            telecom.main()
        self.assertGreaterEqual(budgets[0], telecom.MIN_CANDIDATE_BUDGET)


    # ---------- 0 点场提速/降级回归（2026-11-24 CI 复盘）----------

    def test_rights_precheck_before_long_wait(self):
        """23:30 派发时先查权益/库存，不得跨越 29 分钟长睡后再鉴权。

        旧实现先 sleep 到 23:59 再查询，sign 在等待期失效 → 换出口烧掉
        4 分钟 → 00:04 抢兑，库存早已售罄（2026-11-23/24 CI 实证）。"""
        rights = self._rights(4)
        rights["V3"][0]["isReceive"] = "false"
        client = self._rights_client()
        calls = []

        def fake_req(method, url, **kw):
            calls.append(url.rsplit("/", 1)[-1])
            if "queryLevelRightInfo" in url:
                return rights
            if "querystockNum" in url:
                return {"resoultCode": "0", "stockNum": 102}
            return {"resoultCode": "1", "resoultMsg": "系统繁忙"}

        client._req = MagicMock(side_effect=fake_req)
        fixed_now = datetime(2026, 11, 24, 23, 30, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now

        def fake_sleep(seconds):
            if seconds < 1:
                return
            raise RuntimeError("LONG_WAIT_REACHED")

        with patch.object(telecom.time, "sleep", side_effect=fake_sleep), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "_rights_refresh_session", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            try:
                telecom.run_rights_exchange(client, "2元话费", wait_for_window=True, burst=1)
            except RuntimeError as exc:
                self.assertEqual(str(exc), "LONG_WAIT_REACHED")
        self.assertEqual(calls[0], "queryLevelRightInfo")
        self.assertEqual(calls[1], "querystockNum")

    def test_rights_refresh_recheck_failure_returns_transient(self):
        """开抢前复核鉴权失败必须交还框架换出口，不得用旧 sign 烧 burst（PR #40 评审）。"""
        rights = self._rights(4)
        client = self._rights_client()
        seq = [rights, {"resoultCode": "0", "stockNum": 102},
               {"resoultCode": "1", "resoultMsg": "未授权访问"}]
        calls = []

        def fake_req(method, url, **kw):
            calls.append(url.rsplit("/", 1)[-1])
            return seq.pop(0) if seq else {"resoultCode": "1", "resoultMsg": "x"}

        client._req = MagicMock(side_effect=fake_req)
        # 固定时钟：23:59:29（距 31s），should_refresh=True 且已过 refresh_at；
        # 直接跳过分段等待，复核立即发生（避免固定时钟卡在 _rights_wait_until）。
        fixed_now = datetime(2026, 11, 24, 23, 59, 29, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now

        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "_rights_wait_until", lambda *a, **k: None), \
             patch.object(telecom, "_rights_refresh_session", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=True, burst=2)
        self.assertFalse(ok)
        self.assertIn("复核", msg)
        self.assertNotIn("receiverRights", calls)

    def test_rights_recheck_non_auth_failure_triggers_egress_rotation(self):
        """开抢前复核的非鉴权失败文案必须含「查询失败」以触发出口轮换（PR #40 第五轮评审）。"""
        rights = self._rights(4)
        client = self._rights_client()
        seq = [rights, {"resoultCode": "0", "stockNum": 102},
               {"resoultCode": "1", "resoultMsg": "HTTP 500", "_http_status": 500}]

        def fake_req(method, url, **kw):
            return seq.pop(0) if seq else {"resoultCode": "1", "resoultMsg": "x"}

        client._req = MagicMock(side_effect=fake_req)
        fixed_now = datetime(2026, 11, 24, 23, 59, 29, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now

        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "_rights_wait_until", lambda *a, **k: None), \
             patch.object(telecom, "_rights_refresh_session", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=True, burst=1)
        self.assertFalse(ok)
        self.assertIn("查询失败", msg)

    def test_rights_http_500_body_no_fake_success(self):
        """HTTP 500 正文带 code=0 + 兑换成功 不得判成功（PR #40 评审）。"""
        client = self._rights_client()
        rights = self._rights(4)

        def fake_req(method, url, **kw):
            if "queryLevelRightInfo" in url:
                return rights
            if "querystockNum" in url:
                return {"resoultCode": "0", "stockNum": 12}
            # 仅 receiverRights 返回 HTTP 500 + 假成功正文
            return {"code": 500, "resoultCode": "0",
                    "resoultMsg": "兑换成功", "_http_status": 500}

        client._req = MagicMock(side_effect=fake_req)
        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=False, burst=1)
        self.assertFalse(ok)
        self.assertNotIn("成功兑换", msg)

    def test_rights_fallback_fault_not_reported_sold_out(self):
        """备用档提交故障不得包装成「均已售罄」终局（PR #40 第二轮评审）。"""
        rights = self._rights(4)
        client = self._rights_client()

        def fake_req(method, url, **kw):
            if "queryLevelRightInfo" in url:
                return rights
            if "querystockNum" in url:
                return {"resoultCode": "0", "stockNum": 12}
            para = json.dumps(kw.get("json_data", {}), ensure_ascii=False)
            if "right4" in para:
                return {"resoultCode": "1", "resoultMsg": "奖品已抢光"}
            return {"resoultCode": "1", "resoultMsg": "系统繁忙"}

        client._req = MagicMock(side_effect=fake_req)
        fixed_now = datetime(2026, 11, 25, 0, 30, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now

        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "RIGHTS_POST_WINDOW_GRACE_MINUTES", 30), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "_encrypt_rsa", lambda d: json.dumps(d, ensure_ascii=False)), \
             patch.object(telecom, "RIGHTS_FALLBACK_TIERS", 2), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=True, burst=1)
        self.assertFalse(ok)
        self.assertIn("故障", msg)
        self.assertNotIn("均已售罄", msg)

    def test_rights_all_fallbacks_sold_out_terminal(self):
        """主档与全部备用档均明确 stockNum=0 → 售罄终局（PR #40 第三轮评审）。"""
        rights = self._rights(4)
        client = self._rights_client()
        submitted = []

        def fake_req(method, url, **kw):
            if "queryLevelRightInfo" in url:
                return rights
            if "querystockNum" in url:
                return {"resoultCode": "0", "stockNum": 0}
            if "receiverRights" in url:
                submitted.append(1)
                return {"resoultCode": "1", "resoultMsg": "抱歉，奖品已抢光"}
            return {}

        client._req = MagicMock(side_effect=fake_req)
        fixed_now = datetime(2026, 11, 25, 0, 30, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now

        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "RIGHTS_POST_WINDOW_GRACE_MINUTES", 30), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "_encrypt_rsa", lambda d: json.dumps(d, ensure_ascii=False)), \
             patch.object(telecom, "RIGHTS_FALLBACK_TIERS", 2), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=True, burst=1)
        self.assertTrue(ok)
        self.assertIn("均已售罄", msg)
        self.assertEqual(len(submitted), 1)  # 仅主档突发，备用档库存 0 不提交

    def test_rights_fallback_stock_query_failure_is_transient(self):
        """备用档库存查询失败/字段异常不得误判为售罄终局（PR #40 第三轮评审）。"""
        rights = self._rights(4)
        client = self._rights_client()

        def fake_req(method, url, **kw):
            if "queryLevelRightInfo" in url:
                return rights
            if "querystockNum" in url:
                return {"resoultCode": "1", "resoultMsg": "系统繁忙"}
            if "receiverRights" in url:
                return {"resoultCode": "1", "resoultMsg": "抱歉，奖品已抢光"}
            return {}

        client._req = MagicMock(side_effect=fake_req)
        fixed_now = datetime(2026, 11, 25, 0, 30, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now

        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "RIGHTS_POST_WINDOW_GRACE_MINUTES", 30), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "_encrypt_rsa", lambda d: json.dumps(d, ensure_ascii=False)), \
             patch.object(telecom, "RIGHTS_FALLBACK_TIERS", 2), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=True, burst=1)
        self.assertFalse(ok)
        self.assertNotIn("均已售罄", msg)

    def test_rights_fallback_http_500_zero_stock_not_terminal(self):
        """HTTP 500 正文带 resoultCode=0+stockNum=0 不得判售罄终局（PR #40 第四轮评审）。"""
        rights = self._rights(4)
        client = self._rights_client()

        def fake_req(method, url, **kw):
            if "queryLevelRightInfo" in url:
                return rights
            if "querystockNum" in url:
                return {"resoultCode": "0", "stockNum": 0,
                        "_http_status": 500}
            if "receiverRights" in url:
                return {"resoultCode": "1", "resoultMsg": "抱歉，奖品已抢光"}
            return {}

        client._req = MagicMock(side_effect=fake_req)
        fixed_now = datetime(2026, 11, 25, 0, 30, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now

        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "RIGHTS_POST_WINDOW_GRACE_MINUTES", 30), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "_encrypt_rsa", lambda d: json.dumps(d, ensure_ascii=False)), \
             patch.object(telecom, "RIGHTS_FALLBACK_TIERS", 2), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=True, burst=1)
        self.assertFalse(ok)
        self.assertNotIn("均已售罄", msg)

    def test_rights_fallback_missing_stock_is_field_anomaly(self):
        """备用档缺失/null/空 stockNum 是字段异常，不得当成明确零库存终局（PR #40 第五轮评审）。"""
        rights = self._rights(4)
        client = self._rights_client()

        def fake_req(method, url, **kw):
            if "queryLevelRightInfo" in url:
                return rights
            if "querystockNum" in url:
                return {"resoultCode": "0"}  # 无 stockNum
            if "receiverRights" in url:
                return {"resoultCode": "1", "resoultMsg": "抱歉，奖品已抢光"}
            return {}

        client._req = MagicMock(side_effect=fake_req)
        fixed_now = datetime(2026, 11, 25, 0, 30, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now

        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "RIGHTS_POST_WINDOW_GRACE_MINUTES", 30), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "_encrypt_rsa", lambda d: json.dumps(d, ensure_ascii=False)), \
             patch.object(telecom, "RIGHTS_FALLBACK_TIERS", 2), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=True, burst=1)
        self.assertFalse(ok)
        self.assertNotIn("均已售罄", msg)

    def test_rights_auth_keyword_recognized(self):
        """「未授权访问」必须归类为鉴权失败以触发出口轮换（PR #40 第二轮评审）。"""
        self.assertTrue(telecom._rights_is_auth_error("未授权访问"))
        self.assertTrue(telecom._rights_is_auth_error("登录已失效"))
        self.assertFalse(telecom._rights_is_auth_error("系统繁忙"))

    def test_rights_no_fallback_on_burst_exhaustion(self):
        """主档「系统繁忙」耗尽 burst ≠ 售罄：不得消耗月限去兑低档（PR #40 评审）。"""
        rights = self._rights(4)
        client = self._rights_client()
        submitted = []

        def fake_req(method, url, **kw):
            if "queryLevelRightInfo" in url:
                return rights
            if "querystockNum" in url:
                return {"resoultCode": "0", "stockNum": 12}
            if "receiverRights" in url:
                submitted.append(1)
                return {"resoultCode": "1", "resoultMsg": "系统繁忙"}
            return {}

        client._req = MagicMock(side_effect=fake_req)
        fixed_now = datetime(2026, 11, 25, 0, 30, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now

        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "RIGHTS_POST_WINDOW_GRACE_MINUTES", 30), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "_encrypt_rsa", lambda d: "V1.0FAKEcipher"), \
             patch.object(telecom, "RIGHTS_FALLBACK_TIERS", 2), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=True, burst=2)
        self.assertFalse(ok)
        self.assertIn("未成功", msg)
        self.assertEqual(len(submitted), 2)  # 仅主档 burst，无备用档提交

    def test_rights_fallback_prefers_highest_lower_tier(self):
        """LV5 主档 3元售罄：备用池按金额降序，优先 2元而非 1元（PR #40 评审）。"""
        rights = self._rights(5)
        client = self._rights_client()
        calls = []

        def fake_req(method, url, **kw):
            if "queryLevelRightInfo" in url:
                return rights
            if "querystockNum" in url:
                para = json.dumps(kw.get("json_data", {}), ensure_ascii=False)
                if "right5" in para:
                    return {"resoultCode": "0", "stockNum": 0}
                return {"resoultCode": "0", "stockNum": 5}
            if "receiverRights" in url:
                para = json.dumps(kw.get("json_data", {}), ensure_ascii=False)
                calls.append(para)
                if "right5" in para:
                    return {"resoultCode": "1", "resoultMsg": "奖品已抢光"}
                if "right4" in para:
                    return {"resoultCode": "0", "resoultMsg": "兑换成功"}
                return {"resoultCode": "1", "resoultMsg": "系统繁忙"}
            return {}

        client._req = MagicMock(side_effect=fake_req)
        fixed_now = datetime(2026, 11, 25, 0, 30, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now

        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "RIGHTS_POST_WINDOW_GRACE_MINUTES", 30), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "_encrypt_rsa", lambda d: json.dumps(d, ensure_ascii=False)), \
             patch.object(telecom, "RIGHTS_FALLBACK_TIERS", 1), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(client, "3元话费", wait_for_window=True, burst=1)
        self.assertTrue(ok)
        self.assertIn("2元", msg)
        self.assertNotIn("1元", msg)

    def test_rights_sold_out_primary_falls_back_to_available_tier(self):
        """主档售罄 + 备用档有库存：必须继续抢低档，不得直接判「今日终止」。"""
        rights = self._rights(4)
        client = self._rights_client()
        submitted_ids = []

        def fake_req(method, url, **kw):
            if "queryLevelRightInfo" in url:
                return rights
            if "querystockNum" in url:
                para = kw.get("json_data", {}).get("para", "")
                # 主档 activityId 末位 4；备用档 V3 末位 3
                return {"resoultCode": "0", "stockNum": 0 if "right4" in para else 12}
            if "receiverRights" in url:
                para = kw.get("json_data", {}).get("para", "")
                rid = "main" if "right4" in para else "alt"
                submitted_ids.append(rid)
                if rid == "main":
                    return {"resoultCode": "1", "resoultMsg": "抱歉，奖品已领完"}
                return {"resoultCode": "0", "resoultMsg": "兑换成功"}
            return {}

        client._req = MagicMock(side_effect=fake_req)
        fixed_now = datetime(2026, 11, 25, 0, 30, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now

        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "RIGHTS_POST_WINDOW_GRACE_MINUTES", 30), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "_encrypt_rsa", lambda data: json.dumps(data, ensure_ascii=False)), \
             patch.object(telecom, "RIGHTS_FALLBACK_TIERS", 2), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(
                client, "2元话费", wait_for_window=True, burst=2)
        self.assertTrue(ok)
        self.assertIn("成功兑换", msg)
        self.assertIn("1元", msg)
        self.assertEqual(submitted_ids, ["main", "alt"])



    def test_rights_missed_window_skips_without_submit(self):
        """03:20 BJT 漏跑补跑：已错过 0 点场宽限，不得提交，直接排下一场。"""
        rights = self._rights(4)
        client = self._rights_client()
        calls = []

        def fake_req(method, url, **kw):
            calls.append(url.rsplit("/", 1)[-1])
            if "queryLevelRightInfo" in url:
                return rights
            if "querystockNum" in url:
                return {"resoultCode": "0", "stockNum": 0}
            if "receiverRights" in url:
                return {"resoultCode": "0", "resoultMsg": "兑换成功"}
            return {}

        client._req = MagicMock(side_effect=fake_req)
        fixed_now = datetime(2026, 12, 3, 3, 20, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=True, burst=2)
        self.assertTrue(ok)
        self.assertIn("已错过 0 点场窗口", msg)
        self.assertNotIn("receiverRights", calls)
        self.assertIn("03:20", msg)

    def test_rights_post_window_grace_allows_submit(self):
        """00:21 BJT 仍在宽限窗口内：应允许补抢提交，不得误判错过场次。"""
        rights = self._rights(4)
        client = self._rights_client()
        calls = []

        def fake_req(method, url, **kw):
            calls.append(url.rsplit("/", 1)[-1])
            if "queryLevelRightInfo" in url:
                return rights
            if "querystockNum" in url:
                return {"resoultCode": "0", "stockNum": 12}
            if "receiverRights" in url:
                return {"resoultCode": "0", "resoultMsg": "兑换成功"}
            return {}

        client._req = MagicMock(side_effect=fake_req)
        fixed_now = datetime(2026, 12, 2, 0, 21, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "RIGHTS_POST_WINDOW_GRACE_MINUTES", 30), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=True, burst=2)
        self.assertTrue(ok)
        self.assertIn("成功兑换", msg)
        self.assertIn("receiverRights", calls)

    def test_rights_monthly_terminal_schedules_next_month(self):
        """本月已兑/成功后应排到下月首场前 30 分钟，不在本月继续空跑。"""
        from datetime import datetime as _dt
        now = _dt(2026, 12, 3, 0, 21, tzinfo=telecom.BJT)
        due = telecom._rights_next_due(True, now, monthly_done=True)
        self.assertEqual((due.year, due.month, due.day, due.hour, due.minute), (2026, 12, 31, 23, 30))
        due2 = telecom._rights_next_due(True, _dt(2026, 1, 15, 0, 1, tzinfo=telecom.BJT), monthly_done=True)
        self.assertEqual((due2.year, due2.month, due2.day, due2.hour, due2.minute), (2026, 1, 31, 23, 30))

    def test_rights_monthly_terminal_detection(self):
        self.assertTrue(telecom._rights_monthly_terminal("本月已兑换（每用户每月限兑 1 次话费）"))
        self.assertTrue(telecom._rights_monthly_terminal("🎉 成功兑换【LV4等级权益2元话费】"))
        self.assertTrue(telecom._rights_monthly_terminal("已达兑换上限"))
        self.assertFalse(telecom._rights_monthly_terminal("可能本月已兑或活动下线"))
        self.assertFalse(telecom._rights_monthly_terminal("奖品已抢光"))
        self.assertFalse(telecom._rights_monthly_terminal("奖品已抢光，未能成功兑换，请明天再来"))
        self.assertFalse(telecom._rights_monthly_terminal("抱歉，已抢光，每用户每月限兑1次"))

    def test_exchange_mode_skips_when_monthly_done(self):
        """本地标记命中后仍向服务端复核：isReceive 协议标记确认已兑才跳过并排下月。"""
        captured = {}
        fixed_now = datetime(2026, 12, 5, 23, 30, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        def fake_save(redis_key, state_file, state):
            captured["redis_key"] = redis_key
            captured["state"] = state
            return True, True

        acc = telecom.TelecomAccount(index=1, phone="18900000001")
        identity = telecom._rights_accounts_identity([acc])
        marked = telecom._MONTHLY_SUCCESS_MARKER + "【LV5等级权益3元话费】本月已兑换（每用户每月限兑 1 次话费）"
        with patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "load_kv_state", return_value={
                 "monthly_done_ym": "2026-12",
                 "monthly_account_identity": identity,
             }), \
             patch.object(telecom, "save_kv_state", side_effect=fake_save), \
             patch.object(telecom, "load_all_accounts", return_value=[acc]), \
             patch.object(telecom, "_get_candidate_proxies", return_value=[]), \
             patch.object(telecom, "Http", return_value=MagicMock()), \
             patch.object(telecom.TelecomClient, "prepare_auth", return_value=True), \
             patch.object(telecom.TelecomClient, "save_session"), \
             patch.object(telecom, "run_rights_exchange", return_value=(True, marked)), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = telecom.run_exchange_mode()
        self.assertEqual(rc, 0)
        self.assertIn("向服务端复核", out.getvalue())
        self.assertEqual(captured["state"].get("monthly_done_ym"), "2026-12")
        next_due = float(captured["state"]["last_credit_ts"]) + 24 * 3600
        due_dt = datetime.fromtimestamp(next_due, telecom.BJT)
        self.assertEqual((due_dt.year, due_dt.month, due_dt.day, due_dt.hour, due_dt.minute), (2026, 12, 31, 23, 30))



    def test_exchange_mode_local_marker_rechecks_and_continues_when_lv5_unreceived(self):
        """LV4 已兑标记命中后，LV5 档 isReceive 为假：不写月标记，本场继续抢兑。"""
        captured = {}
        acc = telecom.TelecomAccount(index=1, phone="18900000001")
        fixed_now = datetime(2026, 12, 13, 23, 30, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        def fake_sched(terminal, monthly_done=False, now=None, account_identity="",
                       served_ym=""):
            captured["terminal"] = terminal
            captured["monthly_done"] = monthly_done

        with patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "_rights_load_monthly_done", return_value=True), \
             patch.object(telecom, "load_all_accounts", return_value=[acc]), \
             patch.object(telecom, "_get_candidate_proxies", return_value=[]), \
             patch.object(telecom, "Http", return_value=MagicMock()), \
             patch.object(telecom.TelecomClient, "prepare_auth", return_value=True), \
             patch.object(telecom, "run_rights_exchange",
                          return_value=(True, "【LV5等级权益3元话费】已售罄（奖品已抢光），今日终止")), \
             patch.object(telecom.TelecomClient, "save_session"), \
             patch.object(telecom, "_rights_schedule_next_run", side_effect=fake_sched), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = telecom.run_exchange_mode()
        self.assertEqual(rc, 0)
        self.assertIn("向服务端复核", out.getvalue())
        self.assertFalse(captured["monthly_done"])
        self.assertTrue(captured["terminal"])


    def test_rights_next_due_monthly_only_when_terminal(self):
        """monthly_done 仅在终局时排下月；瞬时失败不得被月标记锁到下月。"""
        from datetime import datetime as _dt
        now = _dt(2026, 12, 3, 3, 20, tzinfo=telecom.BJT)
        # 终局 + 月完成 -> 下月首场前 30 分钟（12-31 23:30）
        due_term = telecom._rights_next_due(True, now, monthly_done=True)
        self.assertEqual((due_term.month, due_term.day, due_term.hour, due_term.minute),
                         (12, 31, 23, 30))
        # 非终局 + 月完成 -> 仍按当日/下一场排程，绝不跳到下月
        due_transient = telecom._rights_next_due(False, now, monthly_done=True)
        self.assertEqual((due_transient.month, due_transient.day), (12, 3))

    def test_rights_schedule_clamps_past_due_to_now(self):
        """月末 23:30 精确时刻不得写出已过期的 due（月边界竞态保护）。"""
        captured = {}

        def fake_save(redis_key, state_file, state):
            captured["state"] = state
            return True, True

        fixed_now = datetime(2026, 12, 31, 23, 30, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        with patch.object(telecom, "save_kv_state", side_effect=fake_save), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch("sys.stdout", new_callable=io.StringIO):
            telecom._rights_schedule_next_run(True, monthly_done=True, now=fixed_now)
        due = float(captured["state"]["last_credit_ts"]) + 24 * 3600
        self.assertGreaterEqual(due, fixed_now.timestamp() - 1)

    def test_exchange_mode_multi_account_does_not_lock_global_month(self):
        """多账号：任一账号月兑都不得写全局月标记（避免锁死其他账号）。"""
        captured = {}
        acc1 = telecom.TelecomAccount(index=1, phone="18900000001")
        acc2 = telecom.TelecomAccount(index=2, phone="18900000002")
        outcomes = [(True, "🎉 成功兑换【LV4等级权益2元话费】"),
                    (False, "等级权益查询失败: HTTP 500")]
        fixed_now = datetime(2026, 12, 3, 0, 21, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        def fake_sched(terminal, monthly_done=False, now=None, account_identity="",
                       served_ym=""):
            captured["terminal"] = terminal
            captured["monthly_done"] = monthly_done

        with patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "_rights_load_monthly_done", return_value=False), \
             patch.object(telecom, "load_all_accounts", return_value=[acc1, acc2]), \
             patch.object(telecom, "_get_candidate_proxies", return_value=[]), \
             patch.object(telecom, "Http", return_value=MagicMock()), \
             patch.object(telecom.TelecomClient, "prepare_auth", return_value=True), \
             patch.object(telecom, "run_rights_exchange", side_effect=outcomes), \
             patch.object(telecom.TelecomClient, "save_session"), \
             patch.object(telecom, "_rights_schedule_next_run", side_effect=fake_sched), \
             patch("sys.stdout", new_callable=io.StringIO):
            rc = telecom.run_exchange_mode()
        self.assertEqual(rc, 1)
        self.assertFalse(captured["monthly_done"])
        self.assertFalse(captured["terminal"])

    def test_exchange_mode_single_account_marks_month(self):
        """单账号：成功兑换后写全局月标记，本月剩余场次跳过。"""
        captured = {}
        acc = telecom.TelecomAccount(index=1, phone="18900000001")
        fixed_now = datetime(2026, 12, 3, 0, 21, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        def fake_sched(terminal, monthly_done=False, now=None, account_identity="",
                       served_ym=""):
            captured["terminal"] = terminal
            captured["monthly_done"] = monthly_done

        with patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "_rights_load_monthly_done", return_value=False), \
             patch.object(telecom, "load_all_accounts", return_value=[acc]), \
             patch.object(telecom, "_get_candidate_proxies", return_value=[]), \
             patch.object(telecom, "Http", return_value=MagicMock()), \
             patch.object(telecom.TelecomClient, "prepare_auth", return_value=True), \
             patch.object(telecom, "run_rights_exchange",
                          return_value=(True, telecom._MONTHLY_SUCCESS_MARKER + "🎉 成功兑换【LV4等级权益2元话费】")), \
             patch.object(telecom.TelecomClient, "save_session"), \
             patch.object(telecom, "_rights_schedule_next_run", side_effect=fake_sched), \
             patch("sys.stdout", new_callable=io.StringIO):
            rc = telecom.run_exchange_mode()
        self.assertEqual(rc, 0)
        self.assertTrue(captured["monthly_done"])
        self.assertTrue(captured["terminal"])



    def test_rights_window_date_serves_next_month_at_month_end(self):
        """Dec 31 23:30 serves Jan 1's 0:00 window, so a Dec marker must not skip it."""
        from datetime import datetime as _dt
        end = _dt(2026, 12, 31, 23, 30, tzinfo=telecom.BJT)
        self.assertEqual(telecom._rights_window_date(end).strftime("%Y-%m"), "2027-01")
        after = _dt(2026, 12, 31, 23, 30, 1, tzinfo=telecom.BJT)
        self.assertEqual(telecom._rights_window_date(after).strftime("%Y-%m"), "2027-01")
        just_after_midnight = _dt(2027, 1, 1, 0, 21, tzinfo=telecom.BJT)
        self.assertEqual(telecom._rights_window_date(just_after_midnight).strftime("%Y-%m"), "2027-01")

    def test_monthly_done_skips_only_served_month(self):
        """Month-end run: current-month marker does not skip the next month's first window."""
        from datetime import datetime as _dt
        acc = telecom.TelecomAccount(index=1, phone="18900000001")
        identity = telecom._rights_accounts_identity([acc])
        state = {"monthly_done_ym": "2026-12", "monthly_account_identity": identity}
        end = _dt(2026, 12, 31, 23, 30, tzinfo=telecom.BJT)
        with patch.object(telecom, "load_kv_state", return_value=state):
            # Serves Jan 1 -> Dec marker must NOT skip.
            self.assertFalse(telecom._rights_load_monthly_done(end, account_identity=identity))
            # A normal December evening serves Dec 3 -> Dec marker skips.
            dec3 = _dt(2026, 12, 2, 23, 30, tzinfo=telecom.BJT)
            self.assertTrue(telecom._rights_load_monthly_done(dec3, account_identity=identity))

    def test_monthly_done_invalidated_when_accounts_change(self):
        """A marker written for a different account set must not skip the new set."""
        acc = telecom.TelecomAccount(index=1, phone="18900000001")
        other_identity = "deadbeef" * 8
        state = {"monthly_done_ym": "2026-12", "monthly_account_identity": other_identity}
        now = datetime(2026, 12, 5, 3, 20, tzinfo=telecom.BJT)
        identity = telecom._rights_accounts_identity([acc])
        with patch.object(telecom, "load_kv_state", return_value=state):
            self.assertFalse(telecom._rights_load_monthly_done(now, account_identity=identity))

    def test_stale_monthly_marker_invalidated_on_account_change(self):
        """A marker + next-month cooldown from another account set is cleared."""
        acc = telecom.TelecomAccount(index=1, phone="18900000001")
        identity = telecom._rights_accounts_identity([acc])
        state = {"monthly_done_ym": "2026-12", "monthly_account_identity": "oldhash",
                 "last_credit_ts": 0}
        captured = {}

        def fake_save(redis_key, state_file, state):
            captured["state"] = state
            return True, True

        fixed_now = datetime(2026, 12, 5, 23, 30, tzinfo=telecom.BJT)
        with patch.object(telecom, "load_kv_state", return_value=state), \
             patch.object(telecom, "save_kv_state", side_effect=fake_save), \
             patch("sys.stdout", new_callable=io.StringIO):
            changed = telecom._rights_invalidate_stale_monthly_marker(identity, fixed_now)
        self.assertTrue(changed)
        self.assertEqual(captured["state"]["monthly_done_ym"], "")
        # Invalidation clears the marker; identity is only written with a marker.
        self.assertEqual(captured["state"]["monthly_account_identity"], "")

    def test_matching_monthly_marker_not_invalidated(self):
        """Same account set keeps its marker (no spurious rewrite)."""
        acc = telecom.TelecomAccount(index=1, phone="18900000001")
        identity = telecom._rights_accounts_identity([acc])
        state = {"monthly_done_ym": "2026-12", "monthly_account_identity": identity,
                 "last_credit_ts": 0}
        fixed_now = datetime(2026, 12, 5, 23, 30, tzinfo=telecom.BJT)
        with patch.object(telecom, "load_kv_state", return_value=state), \
             patch.object(telecom, "save_kv_state") as m_save, \
             patch("sys.stdout", new_callable=io.StringIO):
            changed = telecom._rights_invalidate_stale_monthly_marker(identity, fixed_now)
        self.assertFalse(changed)
        m_save.assert_not_called()

    def test_rights_schedule_uses_completion_time_for_marker(self):
        """The marker uses the completion-time window date, not the start-time one."""
        captured = {}

        def fake_save(redis_key, state_file, state):
            captured["state"] = state
            return True, True

        start = datetime(2026, 12, 31, 23, 30, tzinfo=telecom.BJT)
        completion = datetime(2027, 1, 1, 0, 0, 5, tzinfo=telecom.BJT)
        with patch.object(telecom, "save_kv_state", side_effect=fake_save), \
             patch("sys.stdout", new_callable=io.StringIO):
            telecom._rights_schedule_next_run(True, monthly_done=True, now=completion,
                                              account_identity="abc")
        self.assertEqual(captured["state"]["monthly_done_ym"], "2027-01")
        self.assertEqual(captured["state"]["monthly_account_identity"], "abc")



    def test_rights_monthly_terminal_rejects_transient(self):
        """Transient/query-error texts must never be treated as monthly lock."""
        for msg in ("每月限兑次数查询异常，请稍后重试",
                    "超过兑换次数，请稍后重试",
                    "已达兑换上限，请稍后重试",
                    "本月兑换次数查询失败"):
            with self.subTest(msg=msg):
                self.assertFalse(telecom._rights_monthly_terminal(msg))

    def test_rights_monthly_terminal_accepts_explicit_lock(self):
        self.assertTrue(telecom._rights_monthly_terminal("本月兑换次数已达上限"))

    def test_off_window_checks_before_credentials(self):
        """03:20 off-window must return terminal even without sign/accId."""
        client = self._client()  # no credentials
        fixed_now = datetime(2026, 12, 3, 3, 20, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        with patch.object(telecom, "datetime", _FixedDT), \
             patch("sys.stdout", new_callable=io.StringIO):
            ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=True)
        self.assertTrue(ok)
        self.assertIn("已错过 0 点场窗口", msg)

    def test_account_identity_unknown_without_phone(self):
        """Phone-less configs have no stable identity -> monthly skip disabled."""
        acc = telecom.TelecomAccount(index=1, sign="V1.0FAKEsign")
        self.assertEqual(telecom._rights_accounts_identity([acc]), "")

    def test_monthly_skip_disabled_for_multi_account(self):
        """Multi-account never skips via a pre-existing global marker."""
        acc1 = telecom.TelecomAccount(index=1, phone="18900000001")
        acc2 = telecom.TelecomAccount(index=2, phone="18900000002")
        state = {"monthly_done_ym": "2026-12",
                 "monthly_account_identity": telecom._rights_accounts_identity([acc1, acc2])}
        fixed_now = datetime(2026, 12, 5, 23, 30, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        with patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "load_kv_state", return_value=state), \
             patch.object(telecom, "load_all_accounts", return_value=[acc1, acc2]), \
             patch.object(telecom, "_rights_invalidate_stale_monthly_marker", return_value=False), \
             patch.object(telecom, "run_rights_exchange", return_value=(False, "x")) as m_run, \
             patch.object(telecom.TelecomClient, "prepare_auth", return_value=False), \
             patch.object(telecom, "Http", return_value=MagicMock()), \
             patch.object(telecom, "_rights_schedule_next_run"), \
             patch("sys.stdout", new_callable=io.StringIO):
            rc = telecom.run_exchange_mode()
        self.assertEqual(rc, 1)
        m_run.assert_not_called()



    def test_monthly_marker_uses_served_month_not_completion(self):
        """A run admitted Dec 31 23:59 that completes Jan 1 marks the served month."""
        captured = {}

        def fake_save(redis_key, state_file, state):
            captured["state"] = state
            return True, True

        completion = datetime(2027, 1, 1, 0, 0, 5, tzinfo=telecom.BJT)
        with patch.object(telecom, "save_kv_state", side_effect=fake_save), \
             patch("sys.stdout", new_callable=io.StringIO):
            telecom._rights_schedule_next_run(True, monthly_done=True, now=completion,
                                              account_identity="abc",
                                              served_ym="2026-12")
        self.assertEqual(captured["state"]["monthly_done_ym"], "2026-12")

    def test_rights_exchange_captures_served_month_at_admission(self):
        """run_rights_exchange records the served window month when admitted."""
        client = self._rights_client()
        client._req = MagicMock(return_value={"resoultCode": "1", "resoultMsg": "x"})
        fixed_now = datetime(2026, 12, 31, 23, 30, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        with patch.object(telecom.time, "sleep", lambda *_: None), \
             patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "RIGHTS_POST_WINDOW_GRACE_MINUTES", 30), \
             patch("sys.stdout", new_callable=io.StringIO):
            telecom.run_rights_exchange(client, "2元话费", wait_for_window=True, burst=1)
        self.assertEqual(telecom._RIGHTS_SERVED_YM, "2027-01")

    def test_exchange_mode_off_window_skips_before_auth(self):
        """03:20 run returns 0 before prepare_auth/run_rights_exchange."""
        acc = telecom.TelecomAccount(index=1, phone="18900000001")
        fixed_now = datetime(2026, 12, 3, 3, 20, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        with patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "load_all_accounts", return_value=[acc]), \
             patch.object(telecom, "_rights_window_eligible", return_value=False), \
             patch.object(telecom, "_rights_invalidate_stale_monthly_marker", return_value=False), \
             patch.object(telecom, "TelecomClient") as m_client, \
             patch.object(telecom, "run_rights_exchange") as m_run, \
             patch.object(telecom, "_rights_schedule_next_run") as m_sched, \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = telecom.run_exchange_mode()
        self.assertEqual(rc, 0)
        self.assertIn("已错过 0 点场窗口", out.getvalue())
        m_client.assert_not_called()
        m_run.assert_not_called()
        m_sched.assert_called_once()

    def test_monthly_terminal_uses_protocol_success_marker(self):
        """Protocol-confirmed success marks monthly even before display truncation."""
        self.assertTrue(telecom._rights_monthly_terminal(
            telecom._MONTHLY_SUCCESS_MARKER + "🎉 成功兑换【LV4等级权益2元话费"))




    def test_unknown_identity_keeps_daily_schedule(self):
        """No account identity -> no monthly marker and daily (not next-month) due."""
        captured = {}

        def fake_save(redis_key, state_file, state):
            captured["state"] = state
            return True, True

        now = datetime(2026, 12, 5, 23, 0, tzinfo=telecom.BJT)
        with patch.object(telecom, "save_kv_state", side_effect=fake_save), \
             patch("sys.stdout", new_callable=io.StringIO):
            telecom._rights_schedule_next_run(True, monthly_done=True, now=now,
                                              account_identity="")
        self.assertEqual(captured["state"]["monthly_done_ym"], "")
        due = float(captured["state"]["last_credit_ts"]) + 24 * 3600
        due_dt = datetime.fromtimestamp(due, telecom.BJT)
        # Daily next 23:30, not next month's last-day 23:30.
        self.assertEqual((due_dt.month, due_dt.day, due_dt.hour, due_dt.minute),
                         (12, 5, 23, 30))

    def test_off_window_preserves_confirmed_monthly_marker(self):
        """Off-window rejection keeps a confirmed monthly marker + cooldown."""
        acc = telecom.TelecomAccount(index=1, phone="18900000001")
        fixed_now = datetime(2026, 12, 3, 3, 20, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        with patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "load_all_accounts", return_value=[acc]), \
             patch.object(telecom, "_rights_window_eligible", return_value=False), \
             patch.object(telecom, "_rights_load_monthly_done", return_value=True), \
             patch.object(telecom, "_rights_schedule_next_run") as m_sched, \
             patch("sys.stdout", new_callable=io.StringIO):
            rc = telecom.run_exchange_mode()
        self.assertEqual(rc, 0)
        _, kwargs = m_sched.call_args
        self.assertTrue(kwargs["monthly_done"])

    def test_marker_stripped_before_display(self):
        """The internal success marker never reaches the printed result line."""
        acc = telecom.TelecomAccount(index=1, phone="18900000001")
        fixed_now = datetime(2026, 12, 3, 23, 30, tzinfo=telecom.BJT)

        class _FixedDT(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        marked = telecom._MONTHLY_SUCCESS_MARKER + "🎉 成功兑换【2元话费】"
        with patch.object(telecom, "datetime", _FixedDT), \
             patch.object(telecom, "load_all_accounts", return_value=[acc]), \
             patch.object(telecom, "_rights_window_eligible", return_value=True), \
             patch.object(telecom, "_rights_invalidate_stale_monthly_marker", return_value=False), \
             patch.object(telecom, "_rights_load_monthly_done", return_value=False), \
             patch.object(telecom, "_get_candidate_proxies", return_value=[]), \
             patch.object(telecom, "Http", return_value=MagicMock()), \
             patch.object(telecom.TelecomClient, "prepare_auth", return_value=True), \
             patch.object(telecom, "run_rights_exchange", return_value=(True, marked)), \
             patch.object(telecom.TelecomClient, "save_session"), \
             patch.object(telecom, "_rights_schedule_next_run"), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            telecom.run_exchange_mode()
        self.assertNotIn(telecom._MONTHLY_SUCCESS_MARKER, out.getvalue())
        self.assertIn("成功兑换", out.getvalue())



    def test_immediate_call_uses_current_quota_month(self):
        """wait_for_window=False treats an isReceive=true as this month's quota."""
        prev = telecom._RIGHTS_SERVED_YM
        try:
            rights = self._rights(4)
            item = rights["V4"][0]
            item["isReceive"] = "true"
            client = self._rights_client()
            client._req = MagicMock(return_value=rights)
            fixed_now = datetime(2026, 12, 31, 12, 0, tzinfo=telecom.BJT)

            class _FixedDT(datetime):
                @classmethod
                def now(cls, tz=None):
                    return fixed_now if tz is None else fixed_now.astimezone(tz)

            with patch.object(telecom, "datetime", _FixedDT), \
                 patch.object(telecom, "_encrypt_rsa", lambda d: json.dumps(d, ensure_ascii=False)), \
                 patch("sys.stdout", new_callable=io.StringIO):
                ok, msg = telecom.run_rights_exchange(client, "2元话费", wait_for_window=False)
            self.assertTrue(ok)
            self.assertTrue(telecom._rights_monthly_terminal(msg))
        finally:
            telecom._RIGHTS_SERVED_YM = prev


class TestTelecomWelfareWheel(unittest.TestCase):
    def _client(self):
        acc = telecom.TelecomAccount(
            index=1, phone="18912345678",
            app_token="V1.0FAKEtoken", uid="1000000001", target_id="fake0000",
        )
        client = telecom.TelecomClient(acc, MagicMock())
        client.sign = "V1.0FAKEsign"
        client.acc_id = "V1.0FAKEacc"
        return client

    def _install(self, client, status_result=None, submit_results=()):
        self._welfare_login = {"success": True, "code": 0, "result": {
            "userId": "V1.0FAKEuser", "sessionKey": "V1.0FAKEsession",
            "productNo": "V1.0FAKEphone", "authorId": "V1.0FAKEauthor",
            "province": "测试省", "city": "测试市",
            "cityCode": "9900100", "provinceCode": "990001",
        }}
        if status_result is None:
            status_result = {
                "remainCount": 3, "amount": 20, "beanAmount": 1000,
                "prizeList": [
                    {"title": "10元话费", "type": "1", "odds": 200},
                    {"title": "66金豆", "type": "9", "odds": 9800},
                ],
                "instructions": "",
            }
        self._welfare_status = {"success": True, "code": 0, "result": status_result}
        seq = list(submit_results)
        self._welfare_submits = []
        self._welfare_calls = []

        def fake_req(method, url, **kw):
            self._welfare_calls.append(url)
            if "dispatch/login" in url:
                return self._welfare_login
            if "getWheelStatusAndInfo" in url:
                return self._welfare_status
            if "wheelRewardSubmit" in url:
                self._welfare_submits.append(kw.get("json_data"))
                if seq:
                    return seq.pop(0)
                return {"success": True, "code": 0, "result": {"prizeName": "66金豆", "prizeType": "9"}}
            return {}

        client._req = MagicMock(side_effect=fake_req)
        return client

    def test_draws_when_phone_prize_present(self):
        """Any phone prize -> draw; login sends the minted ticket only."""
        client = self._client()
        self._install(client)
        with patch.object(client, "_welfare_mint_ticket", return_value="V1.0FAKEticket") as m_mint, \
             patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            res = client.welfare_wheel_draws()
        self.assertEqual(res, "66金豆、66金豆、66金豆")
        self.assertEqual(len(self._welfare_submits), 3)
        m_mint.assert_called_once()
        kinds = [u.split("/")[-1] for u in self._welfare_calls]
        self.assertLess(kinds.index("login"), kinds.index("getWheelStatusAndInfo"))
        self.assertIn("福利转盘", out.getvalue())
        for leaked in ("V1.0FAKEticket", "V1.0FAKEsession"):
            self.assertNotIn(leaked, out.getvalue())

    def test_draws_even_when_phone_rate_tiny(self):
        """Phone rate 0.5% still draws (rate is log-only, never a gate)."""
        client = self._client()
        self._install(client, status_result={
            "remainCount": 3, "amount": 20, "beanAmount": 1000,
            "prizeList": [
                {"title": "10元话费", "type": "1", "odds": 50},
                {"title": "66金豆", "type": "9", "odds": 9950},
            ],
            "instructions": "",
        })
        with patch.object(client, "_welfare_mint_ticket", return_value="V1.0FAKEticket"), \
             patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.welfare_wheel_draws()
        self.assertEqual(res, "66金豆、66金豆、66金豆")
        self.assertEqual(len(self._welfare_submits), 3)

    def test_draws_when_phone_rate_unpublished(self):
        """Phone prize present but rate unpublished -> still draw (rate is log-only)."""
        client = self._client()
        self._install(client, status_result={
            "remainCount": 3, "amount": 20, "beanAmount": 1000,
            "prizeList": [
                {"title": "10元话费", "type": "1"},
                {"title": "66金豆", "type": "9"},
            ],
            "instructions": "",
        })
        with patch.object(client, "_welfare_mint_ticket", return_value="V1.0FAKEticket"), \
             patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.welfare_wheel_draws()
        self.assertEqual(res, "66金豆、66金豆、66金豆")
        self.assertEqual(len(self._welfare_submits), 3)

    def test_instructions_rate_fallback_draws(self):
        """No pool odds; instructions rate 2% -> draw."""
        client = self._client()
        self._install(client, status_result={
            "remainCount": 1, "amount": 20, "beanAmount": 1000,
            "prizeList": [
                {"title": "10元话费", "type": "1"},
                {"title": "66金豆", "type": "9"},
            ],
            "instructions": "奖品名称：10元话费，中奖概率：2%。",
        })
        with patch.object(client, "_welfare_mint_ticket", return_value="V1.0FAKEticket"), \
             patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.welfare_wheel_draws()
        self.assertEqual(res, "66金豆")
        self.assertEqual(len(self._welfare_submits), 1)

    def test_no_token_triplet_skips_silently(self):
        """Without the token triplet welfare is skipped: no login, no draws."""
        client = self._client()
        client.app_token = ""
        self._install(client)
        with patch("sys.stdout", new_callable=io.StringIO):
            res = client.welfare_wheel_draws()
        self.assertEqual(res, "")
        self.assertEqual(len(self._welfare_submits), 0)
        self.assertEqual(self._welfare_calls, [])

    def test_disable_env_skips_before_mint(self):
        """TELECOM_DISABLE_WELFARE_WHEEL set -> skip before any mint or request."""
        client = self._client()
        self._install(client)
        with patch.dict(os.environ, {"TELECOM_DISABLE_WELFARE_WHEEL": "1"}), \
             patch.object(client, "_welfare_mint_ticket", return_value="V1.0FAKEticket") as m_mint, \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.welfare_wheel_draws()
        self.assertEqual(res, "")
        m_mint.assert_not_called()

    def test_submit_failure_stops_after_first(self):
        """Non-idempotent submit: first failure stops the loop immediately."""
        client = self._client()
        self._install(client, submit_results=[
            {"success": False, "errorCode": "9999", "errorMsg": "系统繁忙"},
        ])
        with patch.object(client, "_welfare_mint_ticket", return_value="V1.0FAKEticket"), \
             patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.welfare_wheel_draws()
        self.assertIn("系统繁忙", res)
        self.assertEqual(len(self._welfare_submits), 1)

    def test_transport_status_failure_marks_rotation(self):
        """Status transport failure marks _wheel_network_failure for rotation."""
        client = self._client()
        self._install(client)
        orig = client._req.side_effect

        def fake2(method, url, **kw):
            if "getWheelStatusAndInfo" in url:
                return {"code": -1, "msg": "TimeoutError", "_http_error": True}
            return orig(method, url, **kw)

        client._req = MagicMock(side_effect=fake2)
        with patch.object(client, "_welfare_mint_ticket", return_value="V1.0FAKEticket"), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.welfare_wheel_draws()
        self.assertIn("查询故障", res)
        self.assertTrue(getattr(client, "_wheel_network_failure", False))
        self.assertEqual(len(self._welfare_submits), 0)

    def test_welfare_headers_never_carry_main_sign(self):
        """Welfare headers carry userid/sessionkey only, never the main sign."""
        client = self._client()
        client._welfare_user_id = "V1.0FAKEuser"
        client._welfare_session_key = "V1.0FAKEsession"
        h = client._welfare_headers()
        self.assertEqual(h["userid"], "V1.0FAKEuser")
        self.assertEqual(h["sessionkey"], "V1.0FAKEsession")
        self.assertNotIn("sign", {k.lower() for k in h})
        self.assertNotIn("V1.0FAKEsign", json.dumps(h))

    def test_welfare_pool_judge_sources(self):
        """Pool judge: phone rate is log-only; any phone prize draws."""
        pool = [
            {"title": "10元话费", "type": "1", "odds": 200},
            {"title": "66金豆", "type": "9", "odds": 9800},
        ]
        ok, _reason, rate, _ev, titles = telecom._welfare_pool_judge(
            pool, {}, 20, 0.4)
        self.assertTrue(ok)
        self.assertAlmostEqual(rate, 0.02)
        self.assertEqual(titles, ["10元话费"])
        ok2, _r2, rate2, _e2, _t2 = telecom._welfare_pool_judge(
            [{"title": "10元话费", "type": "1"}], {"10元话费": 0.015}, 20, 0.4)
        self.assertTrue(ok2)
        self.assertAlmostEqual(rate2, 0.015)
        ok3, reason3, rate3, _e3, _t3 = telecom._welfare_pool_judge(
            [{"title": "10元话费", "type": "1"}], {}, 20, 0.4)
        self.assertTrue(ok3)
        self.assertIn("有话费", reason3)
        self.assertEqual(rate3, 0.0)

    def test_draws_bean_pool_when_ev_positive(self):
        """No phone prize; bean hit 49% and net EV positive -> draw (real pool shape)."""
        client = self._client()
        self._install(client, status_result={
            "remainCount": 3, "amount": 20, "beanAmount": 1000,
            "prizeList": [
                {"title": "66金豆", "odds": 2000},
                {"title": "166金豆", "odds": 2000},
                {"title": "266金豆", "odds": 900},
                {"title": "10元券", "odds": 5100},
            ],
            "instructions": "",
        }, submit_results=[
            {"success": True, "result": {"prizeName": "66金豆", "prizeType": "9"}},
            {"success": True, "result": {"prizeName": "166金豆", "prizeType": "9"}},
            {"success": True, "result": {"prizeName": "10元券", "prizeType": "2"}},
        ])
        with patch.object(client, "_welfare_mint_ticket", return_value="V1.0FAKEticket"), \
             patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            res = client.welfare_wheel_draws()
        self.assertEqual(res, "66金豆、166金豆、10元券")
        self.assertEqual(len(self._welfare_submits), 3)
        self.assertIn("金豆中奖率 49%", out.getvalue())
        self.assertIn("奖池 remain=3", out.getvalue())

    def test_skips_bean_pool_when_hit_rate_low(self):
        """Bean hit 30% < 40% floor -> skip, no submit."""
        client = self._client()
        self._install(client, status_result={
            "remainCount": 3, "amount": 20, "beanAmount": 1000,
            "prizeList": [
                {"title": "66金豆", "odds": 3000},
                {"title": "10元券", "odds": 7000},
            ],
            "instructions": "",
        })
        with patch.object(client, "_welfare_mint_ticket", return_value="V1.0FAKEticket"), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.welfare_wheel_draws()
        self.assertIn("低于门槛", res)
        self.assertEqual(len(self._welfare_submits), 0)

    def test_skips_bean_pool_when_ev_negative(self):
        """Bean hit 50% but EV below cost -> skip."""
        client = self._client()
        self._install(client, status_result={
            "remainCount": 3, "amount": 20, "beanAmount": 1000,
            "prizeList": [
                {"title": "10金豆", "odds": 5000},
                {"title": "10元券", "odds": 5000},
            ],
            "instructions": "",
        })
        with patch.object(client, "_welfare_mint_ticket", return_value="V1.0FAKEticket"), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.welfare_wheel_draws()
        self.assertIn("低于门槛", res)
        self.assertEqual(len(self._welfare_submits), 0)

    def test_skips_bean_pool_when_rate_unpublished(self):
        """Bean prize without odds or instructions rate -> skip."""
        client = self._client()
        self._install(client, status_result={
            "remainCount": 3, "amount": 20, "beanAmount": 1000,
            "prizeList": [
                {"title": "66金豆"},
                {"title": "10元券"},
            ],
            "instructions": "",
        })
        with patch.object(client, "_welfare_mint_ticket", return_value="V1.0FAKEticket"), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.welfare_wheel_draws()
        self.assertIn("金豆中奖率未公开", res)
        self.assertEqual(len(self._welfare_submits), 0)

    def test_per_item_instructions_fallback_draws(self):
        """One bean item lacks odds; instructions rate fills it (per-item fallback)."""
        client = self._client()
        self._install(client, status_result={
            "remainCount": 1, "amount": 20, "beanAmount": 1000,
            "prizeList": [
                {"title": "66金豆"},
                {"title": "10元券"},
            ],
            "instructions": "奖品名称：66金豆，中奖概率：50%。",
        })
        with patch.object(client, "_welfare_mint_ticket", return_value="V1.0FAKEticket"), \
             patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.welfare_wheel_draws()
        self.assertEqual(res, "66金豆")
        self.assertEqual(len(self._welfare_submits), 1)

    def test_submit_without_code_field_counts_as_success(self):
        """Welfare submit envelope has no code field; success+prizeName is enough."""
        client = self._client()
        self._install(client, status_result={
            "remainCount": 1, "amount": 20, "beanAmount": 1000,
            "prizeList": [
                {"title": "10元话费", "type": "1", "odds": 200},
                {"title": "66金豆", "type": "9", "odds": 9800},
            ],
            "instructions": "",
        }, submit_results=[
            {"success": True, "result": {"prizeName": "66金豆", "prizeType": "9"}},
        ])
        with patch.object(client, "_welfare_mint_ticket", return_value="V1.0FAKEticket"), \
             patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.welfare_wheel_draws()
        self.assertEqual(res, "66金豆")

    def test_submit_sent_exactly_once(self):
        """Non-idempotent submit goes through _req with retries=1."""
        client = self._client()
        self._install(client)
        seen = []
        orig = client._req.side_effect

        def spy(method, url, **kw):
            if "wheelRewardSubmit" in url:
                seen.append(kw.get("retries"))
            return orig(method, url, **kw)

        client._req = MagicMock(side_effect=spy)
        with patch.object(client, "_welfare_mint_ticket", return_value="V1.0FAKEticket"), \
             patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            client.welfare_wheel_draws()
        self.assertEqual(seen, [1, 1, 1])

    def test_missing_bean_amount_does_not_block_draw(self):
        """Status without beanAmount: balance check is skipped, draw proceeds."""
        client = self._client()
        self._install(client, status_result={
            "remainCount": 1, "amount": 20,
            "prizeList": [
                {"title": "10元话费", "type": "1", "odds": 200},
                {"title": "66金豆", "type": "9", "odds": 9800},
            ],
            "instructions": "",
        })
        with patch.object(client, "_welfare_mint_ticket", return_value="V1.0FAKEticket"), \
             patch.object(telecom.time, "sleep", lambda *_: None), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.welfare_wheel_draws()
        self.assertEqual(res, "66金豆")

    def test_missing_session_key_fails_login(self):
        """Empty sessionKey blocks the welfare session before any status call."""
        client = self._client()
        self._install(client)
        client._req.side_effect = MagicMock(side_effect=lambda m, u, **kw: (
            {"success": True, "result": {"userId": "V1.0FAKEuser", "sessionKey": ""}}
            if "dispatch/login" in u else {"success": True, "result": {}}
        ))
        with patch.object(client, "_welfare_mint_ticket", return_value="V1.0FAKEticket"), \
             patch("sys.stdout", new_callable=io.StringIO):
            res = client.welfare_wheel_draws()
        self.assertIn("登录故障", res)
        self.assertEqual(len(self._welfare_submits), 0)

    def test_pool_summary_has_no_error_words(self):
        """Pool digest line must stay out of the failure channel (H7)."""
        line = telecom._welfare_pool_summary(
            [{"title": "66金豆", "type": "9", "odds": 100}],
            3, 20, True, 1000, "说明文本",
        )
        for kw in ("失败", "失效", "异常", "错误", "401", "403", "超时", "无法", "Traceback"):
            self.assertNotIn(kw, line)

    def test_mint_network_failure_surfaces(self):
        """Welfare mint transport failure returns a visible stop note."""
        client = self._client()
        self._install(client)
        with patch.object(client, "_welfare_mint_ticket", return_value=None) as m_mint, \
             patch("sys.stdout", new_callable=io.StringIO):
            def _fake():
                client.mint_network_failure = True
                return None
            m_mint.side_effect = _fake
            res = client.welfare_wheel_draws()
        self.assertIn("停手", res)
        self.assertTrue(getattr(client, "_wheel_network_failure", False))


if __name__ == "__main__":
    unittest.main()
