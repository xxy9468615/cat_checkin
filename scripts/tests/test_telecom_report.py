#!/usr/bin/env python3
"""telecom 日报解析回归：转盘/抢兑故障文案不得被包装成 reward 徽章。

PR #34 终局自审指认：wheel_daily_draws 返回「转盘提交故障(...)」时，旧解析器
把整段 lottery_res 无条件塞进 reward 徽章，故障在日报里彻底消失（假成功）。
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from report_fields import extract_for  # noqa: E402


class TelecomWheelReportTests(unittest.TestCase):
    def test_wheel_failure_not_reward_badge(self):
        out = (
            "👤 用户: 【189****5678】\n"
            "• 签到: 【成功】 (+20 金豆)\n"
            "• 抽奖: 【签到大转盘: 转盘提交故障(抽奖请求已超时，请稍后重试)】\n"
            "❌ 签到大转盘: 转盘提交故障(抽奖请求已超时，请稍后重试)\n"
        )
        r = extract_for("telecom.py", out)
        reward_texts = [t for k, t in r["badges"] if k == "reward"]
        self.assertFalse(any("故障" in t or "超时" in t for t in reward_texts),
                         f"故障文案不得进 reward 徽章: {reward_texts}")
        self.assertTrue(r["error_lines"], "❌ 故障行必须进 error_lines")
        self.assertTrue(any("故障" in e for e in r["error_lines"]))

    def test_wheel_prizes_still_reward_badge(self):
        out = (
            "👤 用户: 【189****5678】\n"
            "• 签到: 【成功】 (+20 金豆)\n"
            "• 抽奖: 【签到大转盘: 88金豆、188金豆】\n"
        )
        r = extract_for("telecom.py", out)
        reward_texts = [t for k, t in r["badges"] if k == "reward"]
        self.assertTrue(any("88金豆" in t for t in reward_texts),
                        f"真实奖品仍应进 reward 徽章: {reward_texts}")
        self.assertFalse(r["error_lines"])

    def test_wheel_field_anomaly_not_reward(self):
        out = (
            "👤 用户: 【189****5678】\n"
            "• 签到: 【成功】\n"
            "• 抽奖: 【签到大转盘: 转盘状态字段异常(缺 remainCount)】\n"
            "❌ 签到大转盘: 转盘状态字段异常(缺 remainCount)\n"
        )
        r = extract_for("telecom.py", out)
        reward_texts = [t for k, t in r["badges"] if k == "reward"]
        self.assertFalse(any("字段异常" in t for t in reward_texts))
        self.assertTrue(r["error_lines"])


    def test_combined_prize_and_failure_keeps_prize_badge(self):
        """wapact 免费转盘中奖 + 签到大转盘故障合并行：真实奖品段仍进
        reward 徽章，故障段不进（PR #34 第十四轮：整段关键词会吞掉奖品）。"""
        out = (
            "👤 用户: 【189****5678】\n"
            "• 签到: 【成功】\n"
            "• 抽奖: 【5G流量包；签到大转盘: 转盘提交故障(系统繁忙)】\n"
            "❌ 签到大转盘: 转盘提交故障(系统繁忙)\n"
        )
        r = extract_for("telecom.py", out)
        reward_texts = [t for k, t in r["badges"] if k == "reward"]
        self.assertTrue(any("5G流量包" in t for t in reward_texts),
                        f"另一活动的真实奖品不得被故障段吞掉: {reward_texts}")
        self.assertFalse(any("故障" in t or "繁忙" in t for t in reward_texts))
        self.assertTrue(r["error_lines"])

    def test_wheel_failure_before_bullets_preserves_account_summary(self):
        """Sub-activity ❌ printed before • bullets must not drop subsequent account fields."""
        out = (
            "👤 用户: 【189****5678】\n"
            "❌ 签到大转盘: 转盘提交故障(服务异常，请稍后尝试吧~)\n"
            "• 签到: 【成功】 (+10 金豆) 连签天数: 【3】天\n"
            "• 抽奖: 【5G流量包；签到大转盘: 转盘提交故障(服务异常，请稍后尝试吧~)】\n"
            "• 资产: 金豆 【19,300】\n"
        )
        r = extract_for("telecom.py", out)
        self.assertEqual(len(r["lines"]), 1)
        self.assertIn("签到成功", r["lines"][0])
        self.assertIn("金豆 19,300", r["lines"][0])
        self.assertEqual(r["gains"], [("金豆", 10.0)])
        self.assertEqual(r["assets"], [("金豆", 19300.0)])
        self.assertEqual(r["streak"], 3)
        reward_texts = [t for k, t in r["badges"] if k == "reward"]
        self.assertIn("抽奖 5G流量包", reward_texts)
        self.assertFalse(any("故障" in t for t in reward_texts))
        self.assertTrue(any("签到大转盘" in e for e in r["error_lines"]))

    def test_proxy_failure_before_bullets_preserves_account_summary(self):
        """Dead-proxy ❌ lines during rotation must not drop the eventual successful account bullets."""
        out = (
            "👤 用户: 【189****5678】\n"
            "❌ 代理失效 节点A：HTTP -1\n"
            "• 签到: 【今日已签】\n"
            "• 资产: 金豆 【500】\n"
        )
        r = extract_for("telecom.py", out)
        self.assertEqual(len(r["lines"]), 1)
        self.assertIn("今日已签", r["lines"][0])
        self.assertEqual(r["assets"], [("金豆", 500.0)])

    def test_account_checkin_failure_drops_only_failed_account(self):
        """Whole-account 签到失败 still closes the failed block while keeping later accounts."""
        out = (
            "👤 用户: 【189****1111】\n"
            "❌ 签到失败：App 会话已失效\n"
            "• 资产: 金豆 【999】\n"
            "👤 用户: 【189****2222】\n"
            "• 签到: 【成功】 (+10 金豆)\n"
            "• 资产: 金豆 【200】\n"
        )
        r = extract_for("telecom.py", out)
        self.assertEqual(len(r["lines"]), 1)
        self.assertIn("189****2222", r["lines"][0])
        self.assertEqual(r["assets"], [("金豆", 200.0)])
        self.assertTrue(any("签到失败" in e for e in r["error_lines"]))

    def test_wapact_anomalies_and_no_activity_not_reward_badge(self):
        """Query anomalies and inactive notices must not become reward badges."""
        for lottery_txt in (
            "抽奖查询异常(缺 resultInfo)",
            "抽奖响应字段异常(biz 非字典)",
            "暂无活动",
            "暂无活动(今日暂未开启)",
        ):
            with self.subTest(lottery_txt=lottery_txt):
                out = (
                    "👤 用户: 【189****5678】\n"
                    "• 签到: 【成功】\n"
                    f"• 抽奖: 【{lottery_txt}】\n"
                )
                r = extract_for("telecom.py", out)
                reward_texts = [t for k, t in r["badges"] if k == "reward"]
                self.assertEqual(reward_texts, [])


if __name__ == "__main__":
    unittest.main()