#!/usr/bin/env python3
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from proxy_manager import (
    ProxyEndpoint,
    format_dead_proxy_alert,
    get_all_proxy_endpoints,
    mask_proxy_url,
    parse_proxies_text,
    parse_proxy_line,
)
from common import Http


class TestProxyManager(unittest.TestCase):
    def test_parse_uri_fragment(self):
        ep = parse_proxy_line("socks5://user:pass@1.2.3.4:1080#自建-香港-01")
        self.assertIsNotNone(ep)
        self.assertEqual(ep.name, "自建-香港-01")
        self.assertEqual(ep.url, "socks5://user:pass@1.2.3.4:1080")
        self.assertIn("1.***.***.4", ep.safe_url)
        self.assertNotIn("1080", ep.safe_url)
        self.assertTrue(ep.is_self_hosted)
        # display_name 严格仅包含名称，绝不包含 IP 和端口
        self.assertEqual(ep.display_name, "【自建-香港-01】")
        self.assertNotIn("1.2.3.4", ep.display_name)
        self.assertNotIn("1080", ep.display_name)

    def test_parse_bracket_prefix(self):
        ep1 = parse_proxy_line("[自建-美西搬瓦工] http://5.6.7.8:8080")
        self.assertIsNotNone(ep1)
        self.assertEqual(ep1.name, "自建-美西搬瓦工")
        self.assertEqual(ep1.url, "http://5.6.7.8:8080")
        self.assertTrue(ep1.is_self_hosted)
        self.assertEqual(ep1.display_name, "【自建-美西搬瓦工】")

        ep2 = parse_proxy_line("【自建-日本住宅】 socks5://9.9.9.9:1080")
        self.assertIsNotNone(ep2)
        self.assertEqual(ep2.name, "自建-日本住宅")
        self.assertEqual(ep2.url, "socks5://9.9.9.9:1080")
        self.assertEqual(ep2.display_name, "【自建-日本住宅】")

    def test_bare_ip_fallback_masking(self):
        # 裸 IP 自动降级推断名称：必须深度脱敏，且绝不显示端口
        ep = parse_proxy_line("112.64.135.45:8080")
        self.assertIsNotNone(ep)
        self.assertEqual(ep.display_name, "【代理节点-112.***.***.45】")
        self.assertNotIn("8080", ep.display_name)
        self.assertNotIn("64", ep.display_name)
        self.assertNotIn("135", ep.display_name)

    def test_parse_key_value(self):
        ep = parse_proxy_line("自建-香港02 = socks5://admin:pw@8.8.8.8:1080")
        self.assertIsNotNone(ep)
        self.assertEqual(ep.name, "自建-香港02")
        self.assertEqual(ep.url, "socks5://admin:pw@8.8.8.8:1080")
        self.assertEqual(ep.display_name, "【自建-香港02】")
        self.assertIn("8.***.***.8", ep.safe_url)
        self.assertNotIn("1080", ep.safe_url)

    def test_equals_in_url_userinfo_preserves_url_and_safe_name(self):
        for scheme in ("http", "https", "socks5", "socks5h"):
            url = f"{scheme}://fixture_user:fixture_prefix=tail@192.0.2.1:8080"
            for template, name in (("{}", None), ("出口 = {}", "出口"),
                                   ("出口: {}", "出口"), ("[出口] {}", "出口"),
                                   ("{}#出口", "出口")):
                with self.subTest(scheme=scheme, template=template):
                    ep = parse_proxy_line(template.format(url))
                    self.assertIsNotNone(ep)
                    self.assertEqual(ep.url, url.replace("socks5h://", "socks5://"))
                    if name:
                        self.assertEqual(ep.name, name)
                    self.assertNotIn("fixture_user", str(ep.to_dict()))
                    self.assertNotIn("fixture_prefix", format_dead_proxy_alert(ep))

    def test_url_like_labels_are_safe_at_all_output_boundaries(self):
        url = "http://192.0.2.1:8080"
        for label in ("http://fixture_user:fixture_prefix=tail@192.0.2.2:8080",
                      "http://fixture_user:fixture_prefix",  # truncated userinfo
                      "fixture_user:fixture_prefix@192.0.2.2"):
            for text in (f"[{label}] {url}", f"{url}#{label}"):
                with self.subTest(text=text):
                    ep = parse_proxy_line(text)
                    self.assertEqual(ep.name, "代理节点")
                    self.assertNotIn("fixture_", str(ep.to_dict()))
            ep = parse_proxy_line(url, explicit_name=label)
            self.assertEqual(ep.name, "代理节点")
            # A directly constructed or subsequently changed endpoint is safe too.
            ep.name = label
            self.assertNotIn("fixture_", ep.display_name)
            self.assertNotIn("fixture_", str(ep.to_dict()))
            self.assertNotIn("fixture_", format_dead_proxy_alert(ep))

    def test_pii_labels_are_masked_at_all_output_boundaries(self):
        # 用户把节点命名成自己的邮箱/手机号时，公开仓库日志会长期暴露该地址并
        # 招来钓鱼邮件（2026-11-15 用户反馈）。构造期与直接改 name 都要脱敏。
        url = "http://192.0.2.1:8080"
        cases = (
            ("fixture_user@gmail.com", "***user@***"),
            ("fixture_user13800138000@example.com", "***8000@***"),
            ("13800138000", "*******8000"),
            ("+8613800138000", "+86*******8000"),
        )
        for label, expected in cases:
            for text in (f"[{label}] {url}", f"{url}#{label}"):
                with self.subTest(text=text):
                    ep = parse_proxy_line(text)
                    self.assertEqual(ep.name, expected)
                    self.assertEqual(ep.display_name, f"【{expected}】")
                    self.assertEqual(ep.to_dict()["name"], expected)
                    alert = format_dead_proxy_alert(ep)
                    self.assertIn(expected, alert)
                    # 完整号码/邮箱不得出现在任何输出边界
                    self.assertNotIn(label, ep.name)
                    self.assertNotIn(label, ep.display_name)
                    self.assertNotIn(label, str(ep.to_dict()))
                    self.assertNotIn(label, alert)
            ep = parse_proxy_line(url, explicit_name=label)
            self.assertEqual(ep.display_name, f"【{expected}】")
            # 外部直接改 name 的兜底路径同样脱敏
            ep.name = label
            self.assertEqual(ep.display_name, f"【{expected}】")
            self.assertNotIn(label, format_dead_proxy_alert(ep))

    def test_parse_multiline_with_comments(self):
        text = """
        # 自建-广州家宽出口
        socks5://10.0.0.1:1080
        [备用-AWS] http://11.0.0.2:3128
        # 普通注释无关于下一行
        # ------
        12.0.0.3:1080#自建-韩国
        """
        eps = parse_proxies_text(text)
        self.assertEqual(len(eps), 3)
        self.assertEqual(eps[0].name, "自建-广州家宽出口")
        self.assertEqual(eps[0].display_name, "【自建-广州家宽出口】")
        self.assertEqual(eps[1].name, "备用-AWS")
        self.assertEqual(eps[1].display_name, "【备用-AWS】")
        self.assertEqual(eps[2].name, "自建-韩国")
        self.assertEqual(eps[2].display_name, "【自建-韩国】")
        self.assertEqual(eps[2].url, "socks5://12.0.0.3:1080")

    def test_empty_task_name_never_scan_all(self):
        """空任务名与纯下划线不得触发全站点代理扫描。

        空任务名不是任务：Http 代理推断在 stdin/heredoc 场景会从 argv 推断出
        "-"（clean 后为空前缀），若落入 get_all_proxy_endpoints 的「空前缀扫描
        全部站点代理」诊断模式，会把 NODESEEK_PROXY 等站点代理捡给无关调用方
        （2026-11-05 复盘：qstash_publish 因此被劫持到 SOCKS，空转 run 未装
        pysocks 时 ModuleNotFoundError 崩溃）。"""
        from proxy_manager import get_task_proxy_endpoints

        env = {"NODESEEK_PROXY": "socks5://127.0.0.1:1080"}
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(get_task_proxy_endpoints("-"), [])
            self.assertEqual(get_task_proxy_endpoints(""), [])
            self.assertEqual(get_task_proxy_endpoints("!!!"), [])
            # 纯下划线：get_all_proxy_endpoints 内部 rstrip("_") 后为空前缀，
            # 必须在入口提前归一拦截（评审指认）
            self.assertEqual(get_task_proxy_endpoints("_"), [])
            self.assertEqual(get_task_proxy_endpoints("juejin___"), [])

    def test_task_specific_only_scheduling(self):
        # 全局池（自建/备用）已废弃（2026-09-06 代理收敛）：即使残留在环境中
        # 也不参与调度，仅任务级 {TASK}_PROXY 族变量生效
        env = {
            "SELF_HOSTED_PROXIES": "socks5://1.1.1.1:1080#自建-主节点",
            "AGENTROUTER_BACKUP_PROXIES": "http://3.3.3.3:8080#全局备用",
            "52POJIE_PROXY": "http://2.2.2.2:8080#业务代理",
        }
        with patch.dict(os.environ, env, clear=True):
            endpoints = get_all_proxy_endpoints(task_prefix="52POJIE")
            self.assertEqual(len(endpoints), 1)
            self.assertEqual(endpoints[0].name, "业务代理")
            self.assertEqual(endpoints[0].url, "http://2.2.2.2:8080")
            self.assertFalse(endpoints[0].is_self_hosted)

    def test_smzdm_domestic_proxy_reuse(self):
        # 验证 SMZDM 能够自动复用 CN_PROXY 等境内 CN 代理出口
        env = {
            "CN_PROXY": "http://113.1.2.3:8080#国内CN节点",
        }
        with patch.dict(os.environ, env, clear=True):
            endpoints = get_all_proxy_endpoints(task_prefix="SMZDM")
            self.assertEqual(len(endpoints), 1)
            self.assertEqual(endpoints[0].name, "国内CN节点")
            self.assertEqual(endpoints[0].url, "http://113.1.2.3:8080")

    def test_legacy_wuai_proxy_still_readable(self):
        # WUAI_PROXY 更名为 CN_PROXY 后的过渡期：旧名仍只读生效，避免 secrets 未迁移时任务断流
        env = {
            "WUAI_PROXY": "http://113.9.9.9:8080#旧名CN节点",
        }
        with patch.dict(os.environ, env, clear=True):
            endpoints = get_all_proxy_endpoints(task_prefix="SMZDM")
            self.assertEqual([ep.name for ep in endpoints], ["旧名CN节点"])

    def test_cn_proxy_precedes_legacy_wuai_proxy(self):
        # 两个变量同时存在时，规范名 CN_PROXY 必须先于旧名进入候选链
        env = {
            "CN_PROXY": "http://1.1.1.1:8080#CN规范名节点",
            "WUAI_PROXY": "http://2.2.2.2:8080#旧名节点",
        }
        with patch.dict(os.environ, env, clear=True):
            endpoints = get_all_proxy_endpoints(task_prefix="SMZDM")
            self.assertEqual([ep.name for ep in endpoints], ["CN规范名节点", "旧名节点"])

    def test_oppo_uses_tw_egress_not_cn_pool(self):
        # OPPO must NOT fall back to the CN pool (its marketing API path is blocked
        # there); it honors only the task-scoped OPPO_PROXY (the sing-box TW exit).
        env = {
            "52POJIE_PROXY": "http://114.1.2.3:8080#吾爱国内CN出口",
            "CN_PROXY": "http://1.1.1.1:8080#CN规范名节点",
        }
        with patch.dict(os.environ, env, clear=True):
            endpoints = get_all_proxy_endpoints(task_prefix="OPPO")
            self.assertEqual(endpoints, [])

    def test_oppo_honors_task_scoped_proxy(self):
        env = {"OPPO_PROXY": "socks5://127.0.0.1:1080#TW住宅出口"}
        with patch.dict(os.environ, env, clear=True):
            endpoints = get_all_proxy_endpoints(task_prefix="OPPO")
            self.assertEqual(len(endpoints), 1)
            self.assertEqual(endpoints[0].url, "socks5://127.0.0.1:1080")

    def test_juejin_domestic_proxy_reuse(self):
        # Juejin is a domestic endpoint: it must resolve the shared CN pool
        # instead of falling back to datacenter-IP direct egress.
        from proxy_manager import get_task_proxy_endpoints

        env = {"CN_PROXY": "http://113.1.2.3:8080#国内CN节点"}
        with patch.dict(os.environ, env, clear=True):
            eps = get_task_proxy_endpoints("juejin")
            self.assertEqual([e.url for e in eps], ["http://113.1.2.3:8080"])
            # And the Http inference path (task_name="juejin") resolves it too.
            h = Http(task_name="juejin")
            self.assertEqual(getattr(h, "proxy_url", ""), "http://113.1.2.3:8080")

    def test_cn_pool_never_leaks_into_nodeseek(self):
        """NodeSeek 只走台湾 sing-box 出口，CN 代理池不得渗入 NODESEEK 链路。

        NODESEEK 没有境内别名链，环境里堆满 WUAI/SMZDM/TELECOM 也必须返回空；
        同时反证同一环境下 CN 站点仍能正常取到候选（避免「全都拿不到」的假通过）。
        """
        from proxy_manager import get_task_proxy_endpoints

        env = {
            "CN_PROXY": "http://113.1.2.3:8080#国内CN节点",
            "WUAI_PROXY": "http://113.9.9.9:8080#旧名CN节点",
            "SMZDM_PROXY": "http://114.1.2.3:8080#CN备用",
            "TELECOM_PROXY": "http://115.1.2.3:8080#电信家宽",
        }
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(get_task_proxy_endpoints("nodeseek"), [])
            self.assertEqual(get_all_proxy_endpoints(task_prefix="NODESEEK"), [])
            self.assertTrue(get_task_proxy_endpoints("smzdm"))

    def test_telecom_excludes_smzdm_backup_pool(self):
        # wappark WAF 按出口 IP 信誉拦截备用住宅池（412），TELECOM 不得继承 SMZDM_BACKUP_PROXIES，
        # 否则每次重试梯子都会在死代理上空烧尝试次数（2026-09-19 CI 实测回归）
        env = {
            "TELECOM_PROXY": "http://113.9.9.9:8080#电信家宽",
            "SMZDM_BACKUP_PROXIES": "http://123.1.1.1:8888#CN-可用-97-52\u2713\nhttp://124.2.2.2:8888#CN-可用-56.2",
        }
        with patch.dict(os.environ, env, clear=True):
            endpoints = get_all_proxy_endpoints(task_prefix="TELECOM")
            urls = [ep.url for ep in endpoints]
            self.assertEqual(urls, ["http://113.9.9.9:8080"])
            # smzdm 自己仍能复用该备用池 + TELECOM_PROXY 别名（池对其他站点的 WAF 可能仍有效）
            smzdm_eps = get_all_proxy_endpoints(task_prefix="SMZDM")
            self.assertEqual(len(smzdm_eps), 3)

    def test_dead_proxy_alert_format(self):
        ep = ProxyEndpoint(
            name="自建-测试节点",
            url="socks5://1.2.3.4:1080",
            safe_url="socks5://***:***@1.***.***.4:****",
            protocol="socks5",
            host="1.2.3.4",
            port=1080,
            source="SELF_HOSTED_PROXIES",
            raw_input="socks5://1.2.3.4:1080#自建-测试节点",
            is_self_hosted=True,
        )
        alert = format_dead_proxy_alert(ep, "连接超时")
        self.assertIn("❌ 代理失效 【自建-测试节点】", alert)
        self.assertNotIn("1.2.3.4", alert)
        self.assertNotIn("1080", alert)
        self.assertIn("SELF_HOSTED_PROXIES", alert)
        self.assertIn("死代理", alert)

    def test_http_endpoint_integration(self):
        ep = ProxyEndpoint(
            name="自建-内网代理",
            url="http://127.0.0.1:8080",
            safe_url="http://127.0.0.1:8080",
            protocol="http",
            host="127.0.0.1",
            port=8080,
        )
        h = Http(proxy=ep)
        self.assertIsNotNone(h.proxy_endpoint)
        self.assertEqual(h.proxy_endpoint.name, "自建-内网代理")

        # 传入带 fragment 的字符串
        h2 = Http(proxy="http://127.0.0.1:8080#自建-HTTP代理")
        self.assertIsNotNone(h2.proxy_endpoint)
        self.assertEqual(h2.proxy_endpoint.name, "自建-HTTP代理")

    def test_bianjie_defaults_to_cn_pool(self):
        # Domestic endpoint: BIANJIE_AI must resolve the shared CN pool by
        # default; without it, Http(task_name=...) inference returned nothing
        # and the task fell back to silent datacenter-IP direct egress.
        from proxy_manager import get_task_proxy_endpoints

        with patch.dict(os.environ, {"CN_PROXY": "socks5://u:p@203.0.113.7:1080"}, clear=False):
            for key in ("BIANJIE_AI_PROXY", "BIANJIE_PROXY", "WUAI_PROXY"):
                os.environ.pop(key, None)
            eps = get_task_proxy_endpoints("bianjie_ai")
            self.assertEqual([e.url for e in eps], ["socks5://u:p@203.0.113.7:1080"])

    def test_bianjie_without_cn_pool_resolves_empty(self):
        from proxy_manager import get_task_proxy_endpoints

        env = {k: v for k, v in os.environ.items()
               if not any(k.startswith(p) for p in ("BIANJIE", "CN_PROXY", "WUAI_PROXY", "SMZDM_PROXY", "POJIE"))}
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(get_task_proxy_endpoints("bianjie_ai"), [])


if __name__ == "__main__":
    unittest.main()
