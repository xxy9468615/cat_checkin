#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Http 代理推断开关（infer_proxy）测试。

2026-10-31 评审指认：出口轮换的「直连出网」候选（proxy=""）会被 Http 的任务
代理推断捡回已失败的 TELECOM/CLOUD189 代理——infer_proxy=False 必须走真直连。"""
import ast
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import Http, remote_dns_proxy_url  # noqa: E402


class TestHttpProxyInfer(unittest.TestCase):
    """Http(infer_proxy=...) 显式禁用任务代理推断。"""

    def _fake_endpoint(self):
        from proxy_manager import ProxyEndpoint
        return ProxyEndpoint(
            name="fake-node", url="http://127.0.0.1:7890",
            safe_url="http://***:***@127.0.0.1:7890",
            protocol="http", host="127.0.0.1", port=7890,
        )

    def test_infer_enabled_picks_task_proxy(self):
        """默认行为保持不变：task_name 命中任务代理配置时自动选用。"""
        with patch("proxy_manager.get_task_proxy_endpoints",
                   return_value=[self._fake_endpoint()]):
            h = Http(task_name="TELECOM")
        self.assertTrue(h.has_proxy)
        self.assertEqual(h.proxy_endpoint.url, "http://127.0.0.1:7890")

    def test_infer_disabled_forces_direct(self):
        """infer_proxy=False：推断被跳过，直连出网候选不再捡回任务代理。"""
        with patch("proxy_manager.get_task_proxy_endpoints",
                   return_value=[self._fake_endpoint()]) as m_infer:
            h = Http(task_name="TELECOM", proxy="", infer_proxy=False)
        self.assertFalse(h.has_proxy)
        self.assertIsNone(h.proxy_endpoint)
        m_infer.assert_not_called()

    def test_infer_disabled_no_effect_on_explicit_proxy(self):
        """infer_proxy 只关推断：显式传入的 proxy 仍正常生效。"""
        h = Http(task_name="TELECOM", proxy="http://127.0.0.1:7891",
                 infer_proxy=False)
        self.assertTrue(h.has_proxy)
        self.assertEqual(h.proxy_endpoint.url, "http://127.0.0.1:7891")

    def test_direct_mode_shields_env_proxies(self):
        """直连模式标记置位（urllib ProxyHandler({}) + curl 显式空代理的依据），
        显式代理/默认推断模式不置位。"""
        with patch("proxy_manager.get_task_proxy_endpoints",
                   return_value=[self._fake_endpoint()]):
            h_infer = Http(task_name="TELECOM")
        h_direct = Http(task_name="TELECOM", infer_proxy=False)
        h_explicit = Http(task_name="TELECOM", proxy="http://127.0.0.1:7891",
                          infer_proxy=False)
        self.assertFalse(getattr(h_infer, "direct_no_env_proxy", False))
        self.assertTrue(h_direct.direct_no_env_proxy)
        self.assertFalse(h_explicit.direct_no_env_proxy)

    def test_stdin_argv_never_scan_all_site_proxies(self):
        """heredoc/stdin 执行（argv[0]="-"）不得触发「扫描全部站点代理」。

        2026-11-05 复盘：workflow auto-retry 步骤的 QStash 发布运行在空转 run
        （未装依赖，缺 pysocks），其 Http(proxy="") 推断出空前缀 →
        get_all_proxy_endpoints 扫描全部站点代理 → 捡起 NODESEEK_PROXY(SOCKS)
        → import socks 崩溃，QStash 重试接力静默断链。"""
        env = {"NODESEEK_PROXY": "socks5://127.0.0.1:1080"}
        with patch.dict(os.environ, env, clear=True), \
             patch("sys.argv", ["-"]):
            h = Http(proxy="")
        self.assertFalse(h.has_proxy)
        self.assertIsNone(h.proxy_endpoint)


class TestDirectFallbackInScripts(unittest.TestCase):
    """Every task script's "direct" fallback must opt out of proxy inference.

    Each case is (script, task proxy env name). The fallback runs only after
    every task proxy has failed, so an inferred proxy is the one that just
    failed.
    """

    CASES = (
        ("52pojie.py", "52POJIE_PROXY"),
        ("smzdm.py", "SMZDM_PROXY"),
    )
    DEAD = "socks5://V1.0FAKE-user:V1.0FAKE-pass@203.0.113.9:1080"

    def _direct_builder_source(self, script):
        """Values passed as infer_proxy= to every Http(proxy="") call in the script."""
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), script)
        tree = ast.parse(open(path, encoding="utf-8").read())
        opts = []
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and getattr(node.func, "id", None) == "Http"):
                continue
            kws = {k.arg: k.value for k in node.keywords}
            proxy = kws.get("proxy")
            if proxy is not None and isinstance(proxy, ast.Constant) and proxy.value == "":
                opts.append(kws.get("infer_proxy"))
        return opts

    def test_direct_fallback_opts_out_of_inference(self):
        for script, _ in self.CASES:
            with self.subTest(script=script):
                opts = self._direct_builder_source(script)
                self.assertTrue(opts, f"{script}: no direct Http(proxy='') call found")
                for opt in opts:
                    self.assertIsInstance(opt, ast.Constant, "infer_proxy missing on direct Http(proxy='')")
                    self.assertIs(opt.value, False)

    def test_direct_fallback_connection_is_really_direct(self):
        for script, env_name in self.CASES:
            with self.subTest(script=script):
                with patch.dict(os.environ, {env_name: self.DEAD, "HTTPS_PROXY": self.DEAD}, clear=True), \
                     patch("sys.argv", [script]):
                    h = Http(follow_redirects=True, proxy="", impersonate="chrome124", infer_proxy=False)
                self.assertFalse(h.has_proxy)
                self.assertTrue(h.direct_no_env_proxy)


class TestRemoteDnsProxyUrl(unittest.TestCase):
    """curl_cffi 链路的 SOCKS 代理必须与 urllib 链路一致使用远程 DNS。"""

    def test_socks5_upgraded_to_remote_dns(self):
        self.assertEqual(remote_dns_proxy_url("socks5://127.0.0.1:1080"),
                         "socks5h://127.0.0.1:1080")

    def test_socks4_upgraded_to_socks4a(self):
        self.assertEqual(remote_dns_proxy_url("socks4://10.0.0.1:1080"),
                         "socks4a://10.0.0.1:1080")

    def test_remote_dns_and_http_left_untouched(self):
        for url in ("socks5h://127.0.0.1:1080", "socks4a://127.0.0.1:1080",
                    "http://127.0.0.1:7890", "https://proxy.example:8443"):
            with self.subTest(url=url):
                self.assertEqual(remote_dns_proxy_url(url), url)

    def test_uppercase_scheme_is_normalized(self):
        self.assertEqual(remote_dns_proxy_url("SOCKS5://127.0.0.1:1080"),
                         "socks5h://127.0.0.1:1080")


if __name__ == "__main__":
    unittest.main()
