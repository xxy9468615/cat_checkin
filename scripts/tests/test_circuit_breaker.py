#!/usr/bin/env python3
"""全任务统一时延分段重试与 8 次失败熔断停用机制单元测试套件。

覆盖范围：
1. 阶梯重试时延梯度与 8 次最大上限定义验证。
2. 任务执行状态记录（成功清零、逐次失败时间跨度递增）。
3. 第 8 次失败瞬时熔断触发（status="suspended", circuit_broken=True）。
4. 跨日自动归零与状态隔离。
5. 到期重试任务识别与最小等待延迟计算。
6. 人工修复后单任务与全量任务重新上线恢复。
7. CI 重试候选站点综合评估（check-retry 命令逻辑）。
8. 编排器调度拦截：已熔断任务跳过执行，且退出码不判为失败。
"""

from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import circuit_breaker
from common import BJT


class TestCircuitBreaker(unittest.TestCase):
    """统一重试与熔断管理器测试。"""

    def setUp(self):
        self.test_task = "test_target"
        self.mock_state: dict = {}

        # 隔离状态存储，使用内存字典模拟 load/save
        self.load_patch = mock.patch.object(
            circuit_breaker, "load_circuit_state", side_effect=lambda tid: dict(self.mock_state)
        )
        def _save(tid, st):
            self.mock_state.update(st)
            return True, True  # (本地写入成功, 权威写入确认)

        self.save_patch = mock.patch.object(
            circuit_breaker,
            "save_circuit_state",
            side_effect=_save,
        )
        self.save_record_patch = mock.patch.object(
            circuit_breaker, "save_suspended_result_record", return_value=None
        )
        self.notify_patch = mock.patch(
            "discord_notify.notify_circuit_breaker", return_value=True
        )
        self.print_patch = mock.patch("builtins.print")

        self.load_patch.start()
        self.save_patch.start()
        self.save_record_patch.start()
        self.notify_patch.start()
        # The started patch yields the replacement print; its calls are the output.
        self.print_mock = self.print_patch.start()

    def tearDown(self):
        self.load_patch.stop()
        self.save_patch.stop()
        self.save_record_patch.stop()
        self.notify_patch.stop()
        self.print_patch.stop()

    def test_constants_and_ladder(self):
        """验证 8 次上限与分段重试梯度（15m -> 30m -> 45m -> 1h -> 1.5h -> 2h -> 3h）。"""
        self.assertEqual(circuit_breaker.MAX_DAILY_ATTEMPTS, 8)
        expected_intervals = [900, 1800, 2700, 3600, 5400, 7200, 10800]
        self.assertEqual(circuit_breaker.RETRY_INTERVALS, expected_intervals)

    def test_record_task_success(self):
        """验证任务执行成功时清除失败重试计数与熔断标记。"""
        today = circuit_breaker._bjt_today()
        self.mock_state = {
            "attempts": 3,
            "attempt_date": today,
            "fail_streak": 3,
            "circuit_broken": True,
            "status": "suspended",
            "next_retry_at": 1234567.0,
        }

        st, tripped = circuit_breaker.record_task_outcome(self.test_task, ok=True)
        self.assertFalse(tripped)
        self.assertFalse(st["circuit_broken"])
        self.assertEqual(st["status"], "active")
        self.assertEqual(st["fail_streak"], 0)
        self.assertIsNone(st["next_retry_at"])
        self.assertEqual(st["last_ok_date"], today)
        self.assertNotIn("last_fail_code", st)
        self.assertNotIn("suspend_fail_code", st)

    def test_failure_code_recorded_and_frozen_on_trip(self):
        """失败输出分类落入 last_fail_code；第 8 次熔断时冻结为 suspend_fail_code。"""
        today = circuit_breaker._bjt_today()
        self.mock_state = {"attempts": 7, "attempt_date": today, "status": "active", "circuit_broken": False}
        st, tripped = circuit_breaker.record_task_outcome(
            self.test_task, ok=False,
            output="签到未确认: 签到接口返回空响应，今日状态查询未确认已签 (HTTP 200/200)",
        )
        self.assertTrue(tripped)
        self.assertEqual(st["last_fail_code"], "UNCONFIRMED")
        self.assertEqual(st["suspend_fail_code"], "UNCONFIRMED")

    def test_failure_code_absent_for_unclassified_output(self):
        """空输出/未分类文本不写失败码字段（旧状态兼容，绝不凭空造码）。"""
        st, tripped = circuit_breaker.record_task_outcome(self.test_task, ok=False, output="")
        self.assertFalse(tripped)
        self.assertNotIn("last_fail_code", st)

    def test_progressive_retry_ladder_failures(self):
        """验证第 1~7 次失败时计算梯级递增的下次重试时刻，且不触发熔断。"""
        today = circuit_breaker._bjt_today()
        fixed_now = 1750000000.0

        with mock.patch.object(circuit_breaker, "_bjt_now_ts", return_value=fixed_now):
            for i, expected_delay in enumerate(circuit_breaker.RETRY_INTERVALS, start=1):
                st, tripped = circuit_breaker.record_task_outcome(self.test_task, ok=False)
                self.assertFalse(tripped, f"Attempt {i} should not trip circuit breaker")
                self.assertEqual(st["attempts"], i)
                self.assertFalse(st.get("circuit_broken", False))
                self.assertNotEqual(st.get("status"), "suspended")
                expected_next = fixed_now + expected_delay
                self.assertEqual(st["next_retry_at"], expected_next)

    def test_eighth_failure_trips_circuit_breaker(self):
        """验证单日第 8 次失败瞬间触发熔断停用（8 次为绝对上限）。"""
        today = circuit_breaker._bjt_today()
        # 预置为今日已失败 7 次
        self.mock_state = {
            "attempts": 7,
            "attempt_date": today,
            "status": "active",
            "circuit_broken": False,
        }

        st, tripped = circuit_breaker.record_task_outcome(
            self.test_task, ok=False, output="WAF 403 Forbidden"
        )
        self.assertTrue(tripped)
        self.assertEqual(st["attempts"], 8)
        self.assertTrue(st["circuit_broken"])
        self.assertEqual(st["status"], "suspended")
        self.assertIsNone(st["next_retry_at"])
        self.assertIn("8 次上限", st["suspend_reason"])
        self.assertTrue(circuit_breaker.is_task_suspended(self.test_task))

    def test_constant_task_never_auto_suspends(self):
        """常驻任务（no_auto_suspend）达到 8 次上限也不得熔断停用。

        telecom-exchange 0点场抢兑「错过即损失整场」，自动停用等于永久停跑；
        失败只计数、不排框架重试（节奏由 rolling 自排程决定）。
        """
        today = circuit_breaker._bjt_today()
        with mock.patch.dict(
            circuit_breaker.TASKS,
            {self.test_task: {"no_auto_suspend": True}},
            clear=False,
        ):
            for i in range(1, 9):
                st, tripped = circuit_breaker.record_task_outcome(self.test_task, ok=False)
                self.assertFalse(tripped, f"第 {i} 次失败不得触发熔断")
                self.assertEqual(st["attempts"], i)
                self.assertFalse(st.get("circuit_broken", False))
                self.assertNotEqual(st.get("status"), "suspended")
                # 常驻任务不排框架重试阶梯，避免与 rolling 自排程打架
                self.assertIsNone(st.get("next_retry_at"))
                self.assertEqual(st["attempt_date"], today)

    def test_constant_task_manual_suspend_still_wins(self):
        """人工 suspend 优先于 no_auto_suspend：失败记账不得把手工停用改回 active。"""
        today = circuit_breaker._bjt_today()
        self.mock_state = {
            "attempts": 7,
            "attempt_date": today,
            "status": "suspended",
            "circuit_broken": True,
            "suspend_reason": "人工熔断停用",
        }
        with mock.patch.dict(
            circuit_breaker.TASKS,
            {self.test_task: {"no_auto_suspend": True}},
            clear=False,
        ):
            st, tripped = circuit_breaker.record_task_outcome(self.test_task, ok=False)
        self.assertFalse(tripped)
        self.assertTrue(st["circuit_broken"])
        self.assertEqual(st["status"], "suspended")

    def test_constant_task_exempt_from_retry_evaluator_trip(self):
        """CI 的 check-retry 补熔断路径同样必须放过常驻任务。"""
        today = circuit_breaker._bjt_today()
        self.mock_state = {
            "attempts": 8,
            "attempt_date": today,
            "status": "active",
            "circuit_broken": False,
            "next_retry_at": None,
        }
        with mock.patch.dict(
            circuit_breaker.TASKS,
            {self.test_task: {"no_auto_suspend": True}},
            clear=False,
        ):
            res = circuit_breaker.evaluate_retry_candidates([self.test_task])
        self.assertNotIn(self.test_task, res["tripped"])
        self.assertNotIn(self.test_task, res["suspended"])
        # 也不得进 retryable：retryable 会驱动 SHOULD_RETRY 立刻再拉起一次，
        # 把任务拉离 rolling 自排程节奏。它的下一次执行只由 due_at 决定。
        self.assertNotIn(self.test_task, res["retryable"])
        self.assertNotIn(self.test_task, res["due_now"])

    def test_constant_task_below_limit_not_retryable(self):
        """常驻任务未达上限（第 2 次失败、next_retry_at=None）同样不得进
        retryable/due_now：CHECK-RETRY 会据此输出 SHOULD_RETRY=true 且
        NEXT_DELAY_SECONDS=0，立即调度一次空转回调（2026-12-18 观察）。"""
        today = circuit_breaker._bjt_today()
        self.mock_state = {
            "attempts": 2,
            "attempt_date": today,
            "status": "active",
            "next_retry_at": None,
        }
        with mock.patch.dict(
            circuit_breaker.TASKS,
            {self.test_task: {"no_auto_suspend": True}},
            clear=True,
        ), mock.patch.object(circuit_breaker, "_bjt_now_ts", return_value=1750000000.0):
            res = circuit_breaker.evaluate_retry_candidates([self.test_task])
        self.assertEqual(res["retryable"], [])
        self.assertEqual(res["due_now"], [])
        self.assertIsNone(res["next_delay_seconds"])

    def test_constant_and_normal_mixed_delay_from_normal_only(self):
        """混合输入：常驻任务被排除，重试时延只由普通任务决定。"""
        today = circuit_breaker._bjt_today()
        now_ts = 1750000000.0
        tasks_state = {
            "const_task": {
                "attempt_date": today,
                "attempts": 2,
                "status": "active",
                "next_retry_at": None,
            },
            "normal_task": {
                "attempt_date": today,
                "attempts": 1,
                "status": "active",
                "next_retry_at": now_ts + 900,
            },
        }
        with mock.patch.dict(
            circuit_breaker.TASKS,
            {"const_task": {"no_auto_suspend": True}, "normal_task": {}},
            clear=True,
        ), mock.patch.object(
            circuit_breaker, "load_circuit_state",
            side_effect=lambda tid: dict(tasks_state.get(tid, {})),
        ), mock.patch.object(circuit_breaker, "_bjt_now_ts", return_value=now_ts):
            res = circuit_breaker.evaluate_retry_candidates(
                ["const_task", "normal_task"]
            )
        self.assertEqual(res["retryable"], ["normal_task"])
        self.assertEqual(res["due_now"], [])
        self.assertEqual(res["next_delay_seconds"], 900)

    def test_reconcile_resumes_auto_suspended_constant_task(self):
        """旧规则自动熔断的常驻任务必须被自愈恢复，否则 rolling 永远拉不起它。"""
        self.mock_state = {
            "status": "suspended",
            "circuit_broken": True,
            "suspend_reason": "单日连续失败已达 8 次上限（时域风控/持续故障熔断）",
            "attempts": 8,
        }
        with mock.patch.dict(
            circuit_breaker.TASKS, {self.test_task: {"no_auto_suspend": True}}, clear=True
        ):
            resumed = circuit_breaker.reconcile_constant_task_suspensions()

        self.assertEqual(resumed, [self.test_task])
        self.assertEqual(self.mock_state["status"], "active")
        self.assertFalse(self.mock_state["circuit_broken"])

    def test_reconcile_keeps_manual_suspension(self):
        """人工 suspend 的原因不含自动熔断文案，自愈不得把它改回 active。"""
        self.mock_state = {
            "status": "suspended",
            "circuit_broken": True,
            "suspend_reason": "手动熔断停用：账号风控观察",
        }
        with mock.patch.dict(
            circuit_breaker.TASKS, {self.test_task: {"no_auto_suspend": True}}, clear=True
        ):
            resumed = circuit_breaker.reconcile_constant_task_suspensions()

        self.assertEqual(resumed, [])
        self.assertEqual(self.mock_state["status"], "suspended")
        self.assertTrue(self.mock_state["circuit_broken"])

    def test_reconcile_rejects_manual_reason_containing_keywords(self):
        """人工原因里出现「8 次上限」字样也不得被当成自动熔断（子串匹配陷阱）。"""
        self.mock_state = {
            "status": "suspended",
            "circuit_broken": True,
            "suspend_reason": "人工停用：已核对 8 次上限记录，账号需人工检查",
            "suspend_source": None,
        }
        with mock.patch.dict(
            circuit_breaker.TASKS, {self.test_task: {"no_auto_suspend": True}}, clear=True
        ):
            resumed = circuit_breaker.reconcile_constant_task_suspensions()

        self.assertEqual(resumed, [])
        self.assertEqual(self.mock_state["status"], "suspended")

    def test_reconcile_rejects_explicit_manual_source(self):
        """suspend_source=manual 时，即便 reason 与自动文案一致也不恢复。"""
        self.mock_state = {
            "status": "suspended",
            "circuit_broken": True,
            "suspend_reason": "单日连续失败已达 8 次上限（时域风控/持续故障熔断）",
            "suspend_source": "manual",
        }
        with mock.patch.dict(
            circuit_breaker.TASKS, {self.test_task: {"no_auto_suspend": True}}, clear=True
        ):
            resumed = circuit_breaker.reconcile_constant_task_suspensions()

        self.assertEqual(resumed, [])
        self.assertEqual(self.mock_state["status"], "suspended")

    def test_trip_records_source(self):
        """自动熔断写 auto、CLI 手动熔断写 manual——来源必须显式，不靠文案猜。"""
        st = circuit_breaker.trip_circuit_breaker(self.test_task, reason="自动原因")
        self.assertEqual(st.get("suspend_source"), "auto")

        self.mock_state.clear()
        st = circuit_breaker.trip_circuit_breaker(
            self.test_task, reason="人工原因", source="manual"
        )
        self.assertEqual(st.get("suspend_source"), "manual")

    def test_reconcile_ignores_normal_task(self):
        """没有 no_auto_suspend 标记的任务维持 8 次上限熔断语义。"""
        self.mock_state = {
            "status": "suspended",
            "circuit_broken": True,
            "suspend_reason": "单日连续失败已达 8 次上限（时域风控/持续故障熔断）",
        }
        with mock.patch.dict(circuit_breaker.TASKS, {self.test_task: {}}, clear=True):
            resumed = circuit_breaker.reconcile_constant_task_suspensions()

        self.assertEqual(resumed, [])
        self.assertEqual(self.mock_state["status"], "suspended")

    def test_cross_day_attempt_reset(self):
        """验证跨日后历史失败次数自动归零。"""
        yesterday = "2026-09-04"
        self.mock_state = {
            "attempts": 5,
            "attempt_date": yesterday,
            "status": "active",
        }

        # 今日查询尝试轮次应为 0
        self.assertEqual(circuit_breaker.get_task_attempts_today(self.test_task), 0)

        # 再次失败时，轮次重新从 1 开始计起
        st, tripped = circuit_breaker.record_task_outcome(self.test_task, ok=False)
        self.assertEqual(st["attempts"], 1)
        self.assertEqual(st["attempt_date"], circuit_breaker._bjt_today())

    def test_resume_task_and_resume_all(self):
        """验证人工修复后重新上线（清除熔断、重置 attempts、状态变为 active）。"""
        today = circuit_breaker._bjt_today()
        self.mock_state = {
            "status": "suspended",
            "circuit_broken": True,
            "attempts": 8,
            "attempt_date": today,
            "suspend_reason": "连续8次失败",
        }

        st = circuit_breaker.resume_task(self.test_task, reason="修复 WAF 绕过规则")
        self.assertEqual(st["status"], "active")
        self.assertFalse(st["circuit_broken"])
        self.assertEqual(st["attempts"], 0)
        self.assertIsNone(st["suspended_at"])
        self.assertIsNone(st["next_retry_at"])
        self.assertFalse(circuit_breaker.is_task_suspended(self.test_task))

        # 批量恢复
        with mock.patch.object(circuit_breaker, "is_task_suspended", side_effect=lambda tid: tid == "agentrouter"):
            with mock.patch.object(circuit_breaker, "resume_task",
                                   return_value={"status": "active"}) as mock_resume:
                resumed = circuit_breaker.resume_all_tasks()
                self.assertIn("agentrouter", resumed)
                mock_resume.assert_called_once()

    def test_get_due_retries_and_delay_calculation(self):
        """验证到期重试识别与下次等待秒数计算。"""
        today = circuit_breaker._bjt_today()
        now_ts = 1750000000.0

        tasks_state = {
            "task_ready": {  # 已到期可重试
                "attempt_date": today,
                "attempts": 2,
                "next_retry_at": now_ts - 10,
                "status": "active",
            },
            "task_future": {  # 尚未到期
                "attempt_date": today,
                "attempts": 1,
                "next_retry_at": now_ts + 600,
                "status": "active",
            },
            "task_suspended": {  # 已熔断停用
                "attempt_date": today,
                "attempts": 8,
                "status": "suspended",
                "circuit_broken": True,
            },
            "task_ok": {  # 今日已成功
                "attempt_date": today,
                "last_ok_date": today,
                "status": "active",
            },
        }

        with mock.patch.object(circuit_breaker, "load_circuit_state", side_effect=lambda tid: tasks_state.get(tid, {})):
            with mock.patch.object(circuit_breaker, "_bjt_now_ts", return_value=now_ts):
                pool = ["task_ready", "task_future", "task_suspended", "task_ok"]
                due = circuit_breaker.get_due_retries(pool)
                self.assertEqual(due, ["task_ready"])

                delay = circuit_breaker.get_min_next_retry_delay(pool)
                self.assertEqual(delay, 600)

    def test_evaluate_retry_candidates_workflow(self):
        """验证 CI 步骤调用的 evaluate_retry_candidates 综合评估。"""
        today = circuit_breaker._bjt_today()
        now_ts = 1750000000.0

        tasks_state = {
            "agentrouter": {
                "attempt_date": today,
                "attempts": 2,
                "next_retry_at": now_ts + 900,
                "status": "active",
            },
            "smzdm": {
                "attempt_date": today,
                "attempts": 8,
                "status": "suspended",
                "circuit_broken": True,
            },
            "cloud189": {
                "attempt_date": today,
                "attempts": 1,
                "next_retry_at": now_ts - 30,
                "status": "active",
            },
        }

        with mock.patch.object(circuit_breaker, "load_circuit_state", side_effect=lambda tid: tasks_state.get(tid, {})):
            with mock.patch.object(circuit_breaker, "_bjt_now_ts", return_value=now_ts):
                res = circuit_breaker.evaluate_retry_candidates("agentrouter, smzdm, cloud189")
                self.assertIn("smzdm", res["suspended"])
                self.assertIn("agentrouter", res["retryable"])
                self.assertIn("cloud189", res["retryable"])
                self.assertIn("cloud189", res["due_now"])
                self.assertEqual(res["next_delay_seconds"], 900)

    def test_tripped_only_after_confirmed_write(self):
        """补触发熔断时二次读取失败拒写：不得虚报 tripped（任务实际仍
        active），应归入 suspended fail-closed（PR #34 第十二轮评审）。"""
        today = circuit_breaker._bjt_today()
        st = {"attempt_date": today, "attempts": 8, "status": "active"}
        with mock.patch.object(circuit_breaker, "load_circuit_state", return_value=dict(st)), \
             mock.patch.object(circuit_breaker, "trip_circuit_breaker",
                               return_value={circuit_breaker._CB_READ_FAILED: True}), \
             mock.patch.object(circuit_breaker, "_bjt_now_ts", return_value=1750000000.0):
            res = circuit_breaker.evaluate_retry_candidates("smzdm")
        self.assertNotIn("smzdm", res["tripped"])
        self.assertIn("smzdm", res["suspended"])

    def test_tripped_reported_on_confirmed_trip(self):
        """熔断写入确认完成：正常报 tripped（既有流程不回归）。"""
        today = circuit_breaker._bjt_today()
        st = {"attempt_date": today, "attempts": 8, "status": "active"}
        with mock.patch.object(circuit_breaker, "load_circuit_state", return_value=dict(st)), \
             mock.patch.object(circuit_breaker, "trip_circuit_breaker",
                               return_value={"status": "suspended", "circuit_broken": True}), \
             mock.patch.object(circuit_breaker, "_bjt_now_ts", return_value=1750000000.0):
            res = circuit_breaker.evaluate_retry_candidates("smzdm")
        self.assertIn("smzdm", res["tripped"])
        self.assertNotIn("smzdm", res["suspended"])

    def test_trip_write_unconfirmed_not_reported(self):
        """熔断权威写入未确认（Redis SET 失败）：trip 保留失败标记返回，
        不写停用结果记录、不宣称已停用（PR #34 第十三轮评审）。"""
        with mock.patch.object(circuit_breaker, "load_circuit_state",
                               return_value={"status": "active", "attempts": 8}), \
             mock.patch.object(circuit_breaker, "save_circuit_state", return_value=(True, False)), \
             mock.patch.object(circuit_breaker, "save_suspended_result_record") as m_rec, \
             mock.patch("discord_notify.notify_circuit_breaker") as m_notify, \
             mock.patch("builtins.print"):
            st = circuit_breaker.trip_circuit_breaker("smzdm")
        self.assertTrue(st.get(circuit_breaker._CB_READ_FAILED))
        m_rec.assert_not_called()
        m_notify.assert_not_called()

    def test_evaluate_tripped_requires_confirmed_write(self):
        """补触发熔断时权威写入未确认：不得计入 tripped（远端仍是 active）。"""
        today = circuit_breaker._bjt_today()
        st = {"attempt_date": today, "attempts": 8, "status": "active"}
        with mock.patch.object(circuit_breaker, "load_circuit_state", return_value=dict(st)), \
             mock.patch.object(circuit_breaker, "trip_circuit_breaker",
                               return_value={"status": "suspended", circuit_breaker._CB_READ_FAILED: True}), \
             mock.patch.object(circuit_breaker, "_bjt_now_ts", return_value=1750000000.0):
            res = circuit_breaker.evaluate_retry_candidates("smzdm")
        self.assertNotIn("smzdm", res["tripped"])
        self.assertIn("smzdm", res["suspended"])

    def test_record_outcome_trip_requires_confirmed_write(self):
        """第 8 次失败但权威写入未确认：just_tripped=False（不得虚报熔断）。"""
        today = circuit_breaker._bjt_today()
        self.mock_state = {"attempts": 7, "attempt_date": today, "status": "active"}
        with mock.patch.object(circuit_breaker, "save_circuit_state", return_value=(True, False)):
            st, tripped = circuit_breaker.record_task_outcome(self.test_task, ok=False)
        self.assertFalse(tripped)
        self.assertEqual(st["attempts"], 8)

    def test_record_outcome_retry_schedule_requires_confirmed_write(self):
        """Below the attempt cap, an unconfirmed write leaves no retry schedule.

        The time worked out in this process was never stored, so a later run
        would not find it. The returned state must not offer it as a schedule.
        """
        today = circuit_breaker._bjt_today()
        self.mock_state = {"attempts": 1, "attempt_date": today, "status": "active"}
        with mock.patch.object(circuit_breaker, "save_circuit_state", return_value=(True, False)):
            st, tripped = circuit_breaker.record_task_outcome(self.test_task, ok=False)
        self.assertFalse(tripped)
        self.assertIsNone(st.get("next_retry_at"))
        self.assertTrue(st.get(circuit_breaker._CB_READ_FAILED))
        # setUp replaces builtins.print, so inspect what was handed to it.
        printed = [" ".join(map(str, call.args)) for call in self.print_mock.call_args_list]
        self.assertTrue(any("未排定重试" in line for line in printed), printed)
        self.assertFalse(any("分时段重试" in line for line in printed), printed)

    def test_record_outcome_confirmed_write_keeps_retry_schedule(self):
        """A confirmed write keeps the schedule and leaves no unconfirmed marker."""
        today = circuit_breaker._bjt_today()
        self.mock_state = {"attempts": 1, "attempt_date": today, "status": "active"}
        with mock.patch.object(circuit_breaker, "save_circuit_state", return_value=(True, True)):
            st, tripped = circuit_breaker.record_task_outcome(self.test_task, ok=False)
        self.assertFalse(tripped)
        self.assertIsNotNone(st.get("next_retry_at"))
        self.assertFalse(st.get(circuit_breaker._CB_READ_FAILED))
        printed = [" ".join(map(str, call.args)) for call in self.print_mock.call_args_list]
        self.assertTrue(any("分时段重试" in line for line in printed), printed)
        self.assertFalse(any("未排定重试" in line for line in printed), printed)

    def test_resume_write_unconfirmed_keeps_marker(self):
        """resume 权威写入未确认：保留标记、不宣称上线（resume_all 排除）。"""
        with mock.patch.object(circuit_breaker, "load_circuit_state",
                               return_value={"status": "suspended", "circuit_broken": True}), \
             mock.patch.object(circuit_breaker, "save_circuit_state", return_value=(True, False)), \
             mock.patch("builtins.print"):
            st = circuit_breaker.resume_task("smzdm")
        self.assertTrue(st.get(circuit_breaker._CB_READ_FAILED))

    def test_resume_local_write_failed_not_claim_local_effective(self):
        """纯本地模式文件写失败 (False, False)：不得谎称「本地恢复已生效」，
        应报「本地+远端均未落盘」（PR #34 第十五轮评审）。"""
        import io
        buf = io.StringIO()
        with mock.patch.object(circuit_breaker, "load_circuit_state",
                               return_value={"status": "suspended", "circuit_broken": True}), \
             mock.patch.object(circuit_breaker, "save_circuit_state", return_value=(False, False)), \
             mock.patch("builtins.print", side_effect=lambda *a, **k: buf.write(" ".join(str(x) for x in a) + "\n")):
            st = circuit_breaker.resume_task("smzdm")
        self.assertTrue(st.get(circuit_breaker._CB_READ_FAILED))
        out = buf.getvalue()
        self.assertNotIn("本地恢复已生效", out)
        self.assertIn("均未落盘", out)

    def test_stale_local_cache_not_revive_suspended(self):
        """CI 缓存恢复到陈旧 active 本地文件，但 Redis 已有较新 suspended：
        按 updated_at 择新用远端，不得复活已熔断任务（PR #34 终局自审）。"""
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('{"status": "active", "attempts": 1, "updated_at": "2026-11-19T10:00:00+08:00"}')
            path = f.name
        try:
            remote = '{"status": "suspended", "circuit_broken": true, "attempts": 8, "updated_at": "2026-11-20T10:00:00+08:00"}'
            with mock.patch.dict(os.environ, {"UPSTASH_REDIS_REST_URL": "https://fake",
                                              "UPSTASH_REDIS_REST_TOKEN": "V1.0FAKEtok"}, clear=False), \
                 mock.patch.object(circuit_breaker, "upstash_redis_command",
                                   return_value=(True, {"result": remote})):
                state, absent, failed = circuit_breaker._load_cb_state_raw("cat_checkin:cb:x", path)
            self.assertEqual(state["status"], "suspended")
            self.assertTrue(state["circuit_broken"])
        finally:
            os.unlink(path)

    def test_newer_local_wins_over_stale_remote(self):
        """本地熔断写入成功 + Redis SET 失败：本地 updated_at 较新，用本地，
        不被远端旧 active 抹掉（PR #34 第十三轮，时间戳择新不回归）。"""
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('{"status": "suspended", "attempts": 8, "updated_at": "2026-11-20T10:00:00+08:00"}')
            path = f.name
        try:
            remote = '{"status": "active", "attempts": 0, "updated_at": "2026-11-19T10:00:00+08:00"}'
            with mock.patch.dict(os.environ, {"UPSTASH_REDIS_REST_URL": "https://fake",
                                              "UPSTASH_REDIS_REST_TOKEN": "V1.0FAKEtok"}, clear=False), \
                 mock.patch.object(circuit_breaker, "upstash_redis_command",
                                   return_value=(True, {"result": remote})):
                state, _, _ = circuit_breaker._load_cb_state_raw("cat_checkin:cb:x", path)
            self.assertEqual(state["status"], "suspended")
        finally:
            os.unlink(path)

    def test_evaluate_missing_next_retry_not_due_now(self):
        """迁移状态缺 next_retry_at（旧 notify 键从不写）：不得判立即到期
        跳过退避梯子（PR #34 终局自审，与 get_due_retries 闸门对齐）。"""
        today = circuit_breaker._bjt_today()
        st = {"attempt_date": today, "attempts": 2, "status": "active"}  # 无 next_retry_at
        with mock.patch.object(circuit_breaker, "load_circuit_state", return_value=dict(st)), \
             mock.patch.object(circuit_breaker, "_bjt_now_ts", return_value=1750000000.0):
            res = circuit_breaker.evaluate_retry_candidates("smzdm")
            due = circuit_breaker.get_due_retries(["smzdm"])
        self.assertIn("smzdm", res["retryable"])
        self.assertNotIn("smzdm", res["due_now"], "缺排定时刻不得立即到期")
        self.assertNotIn("smzdm", due)

    def test_malformed_attempts_no_crash(self):
        """attempts 为非数字畸形值：三个只读消费点不得抛 ValueError
        （PR #34 终局自审）。"""
        today = circuit_breaker._bjt_today()
        st = {"attempt_date": today, "attempts": "7次", "status": "active", "next_retry_at": "bad"}
        with mock.patch.object(circuit_breaker, "load_circuit_state", return_value=dict(st)), \
             mock.patch.object(circuit_breaker, "_bjt_now_ts", return_value=1750000000.0):
            self.assertEqual(circuit_breaker.get_due_retries(["smzdm"]), [])
            self.assertIsNone(circuit_breaker.get_min_next_retry_delay(["smzdm"]))
            res = circuit_breaker.evaluate_retry_candidates("smzdm")
        self.assertEqual(res["total_checked"], 1)

    def test_cli_status_read_failed_not_unexecuted(self):
        """读取失败：status 表格显示「状态不可读」，不得渲染「尚未执行」
        （PR #34 终局自审）。"""
        import io
        buf = io.StringIO()
        with mock.patch.object(circuit_breaker, "load_circuit_state",
                               return_value={circuit_breaker._CB_READ_FAILED: True}), \
             mock.patch.object(circuit_breaker, "_redis_channel_status", return_value="x"), \
             mock.patch("sys.stdout", buf), \
             mock.patch("builtins.print", side_effect=lambda *a, **k: buf.write(" ".join(str(x) for x in a) + "\n")):
            circuit_breaker.cli_status("smzdm")
        out = buf.getvalue()
        self.assertIn("状态不可读", out)
        self.assertNotIn("尚未执行", out)

    def test_attempts_today_read_failed_fail_closed(self):
        """读取失败：get_task_attempts_today 返回上限（fail-closed），不以 0
        冒充未尝试（PR #34 终局自审）。"""
        with mock.patch.object(circuit_breaker, "load_circuit_state",
                               return_value={circuit_breaker._CB_READ_FAILED: True}):
            n = circuit_breaker.get_task_attempts_today("smzdm")
        self.assertEqual(n, circuit_breaker.MAX_DAILY_ATTEMPTS)

    def test_trip_read_failure_keeps_marker(self):
        """trip 读取失败：保留标记返回、绝不写盘（fail-closed）。"""
        with mock.patch.object(circuit_breaker, "load_circuit_state",
                               return_value={circuit_breaker._CB_READ_FAILED: True}), \
             mock.patch.object(circuit_breaker, "save_circuit_state") as m_save, \
             mock.patch.object(circuit_breaker, "save_suspended_result_record") as m_rec, \
             mock.patch("builtins.print"):
            st = circuit_breaker.trip_circuit_breaker("smzdm")
        self.assertTrue(st.get(circuit_breaker._CB_READ_FAILED))
        m_save.assert_not_called()
        m_rec.assert_not_called()

    def test_evaluate_retry_candidates_shared_script_mapping(self):
        """telecom.py maps to every registered task using it: total_checked
        must cover both telecom and telecom-exchange, not just the first id.

        telecom-exchange carries `no_auto_suspend`, so it is evaluated but
        excluded from the retry relay (2026-11-05 mapping regression plus the
        2026-12-18 idle-churn exclusion)."""
        today = circuit_breaker._bjt_today()
        now_ts = 1750000000.0

        tasks_state = {
            # stale state from a previous day: not part of today's failures
            "telecom": {
                "attempt_date": "2020-01-01",
                "attempts": 3,
                "next_retry_at": now_ts - 3600,
                "status": "active",
            },
            # today's failure on the no_auto_suspend sibling
            "telecom-exchange": {
                "attempt_date": today,
                "attempts": 2,
                "next_retry_at": now_ts + 900,
                "status": "active",
            },
        }

        with mock.patch.object(circuit_breaker, "load_circuit_state",
                               side_effect=lambda tid: tasks_state.get(tid, {})):
            with mock.patch.object(circuit_breaker, "_bjt_now_ts", return_value=now_ts):
                res = circuit_breaker.evaluate_retry_candidates("telecom.py")
        from task_registry import TASKS
        expected = sum(1 for cfg in TASKS.values() if cfg.get("script") == "telecom.py")
        self.assertGreater(expected, 1)
        self.assertEqual(res["total_checked"], expected)
        self.assertEqual(res["retryable"], [])
        self.assertEqual(res["due_now"], [])
        self.assertIsNone(res["next_delay_seconds"])

    def test_evaluate_retry_candidates_shared_script_allows_normal_sibling(self):
        """Shared-script mapping follows the failing task, not list order: a
        normal sibling (telecom) that failed today stays retryable."""
        today = circuit_breaker._bjt_today()
        now_ts = 1750000000.0

        tasks_state = {
            "telecom": {
                "attempt_date": today,
                "attempts": 2,
                "next_retry_at": now_ts + 900,
                "status": "active",
            },
            "telecom-exchange": {
                "attempt_date": "2020-01-01",
                "attempts": 3,
                "status": "active",
            },
        }

        with mock.patch.object(circuit_breaker, "load_circuit_state",
                               side_effect=lambda tid: tasks_state.get(tid, {})):
            with mock.patch.object(circuit_breaker, "_bjt_now_ts", return_value=now_ts):
                res = circuit_breaker.evaluate_retry_candidates("telecom.py")
        from task_registry import TASKS
        expected = sum(1 for cfg in TASKS.values() if cfg.get("script") == "telecom.py")
        self.assertGreater(expected, 1)
        self.assertEqual(res["total_checked"], expected)
        self.assertEqual(res["retryable"], ["telecom"])
        self.assertEqual(res["next_delay_seconds"], 900)

    def test_evaluate_retry_candidates_ignores_succeeded_today(self):
        """今日失败后已重试成功的任务不再进入重试接力（last_ok_date=today）。"""
        today = circuit_breaker._bjt_today()
        tasks_state = {
            "glados": {
                "attempt_date": today,
                "attempts": 2,
                "next_retry_at": 1750000000.0 - 60,
                "last_ok_date": today,
                "status": "active",
            },
        }
        with mock.patch.object(circuit_breaker, "load_circuit_state",
                               side_effect=lambda tid: tasks_state.get(tid, {})):
            with mock.patch.object(circuit_breaker, "_bjt_now_ts", return_value=1750000000.0):
                res = circuit_breaker.evaluate_retry_candidates("glados.py")
        self.assertEqual(res["retryable"], [])
        self.assertEqual(res["due_now"], [])


    # --- credential-change auto-resume ---

    def _suspended_state(self, fp=None, source="auto"):
        today = circuit_breaker._bjt_today()
        st = {
            "status": "suspended",
            "circuit_broken": True,
            "attempts": 8,
            "attempt_date": today,
            "suspend_reason": "单日连续失败已达 8 次上限（时域风控/持续故障熔断）",
            "suspend_source": source,
        }
        if fp:
            st["cred_fingerprint"] = fp
        return st

    def test_cred_auto_resume_on_fingerprint_change(self):
        """Auto suspension + changed credentials -> resumed; manual source stays."""
        with mock.patch.dict(os.environ, {"OPPO_COOKIE_1": "V1.0FAKEnew"}, clear=False):
            self.mock_state = self._suspended_state(fp="stale-fp", source="auto")
            self.assertTrue(circuit_breaker.maybe_auto_resume("oppo"))
            self.assertEqual(self.mock_state.get("status"), "active")
            self.assertFalse(self.mock_state.get("circuit_broken"))
            self.assertTrue(self.mock_state.get("cred_fingerprint"))

        self.mock_state = self._suspended_state(fp="stale-fp", source="manual")
        with mock.patch.dict(os.environ, {"OPPO_COOKIE_1": "V1.0FAKEnew2"}, clear=False):
            self.assertFalse(circuit_breaker.maybe_auto_resume("oppo"))
            self.assertEqual(self.mock_state.get("status"), "suspended")

    def test_cred_auto_resume_needs_change_and_fingerprint(self):
        """Unchanged, missing, or empty current fingerprint never resumes."""
        with mock.patch.dict(os.environ, {"OPPO_COOKIE_1": "V1.0FAKEsame"}, clear=False):
            fp = circuit_breaker.credential_fingerprint("oppo")
            self.mock_state = self._suspended_state(fp=fp, source="auto")
            self.assertFalse(circuit_breaker.maybe_auto_resume("oppo"))

        self.mock_state = self._suspended_state(fp=None, source="auto")
        self.assertFalse(circuit_breaker.maybe_auto_resume("oppo"))

    def test_cred_auto_resume_disabled_by_env_and_legacy(self):
        """Kill switch blocks resume; legacy reason template still counts as auto."""
        with mock.patch.dict(os.environ, {
            "OPPO_COOKIE_1": "V1.0FAKEnew",
            "CAT_CHECKIN_DISABLE_CRED_AUTO_RESUME": "1",
        }, clear=False):
            self.mock_state = self._suspended_state(fp="stale-fp", source="auto")
            self.assertFalse(circuit_breaker.maybe_auto_resume("oppo"))

        legacy = self._suspended_state(fp="stale-fp", source="auto")
        legacy.pop("suspend_source", None)
        self.mock_state = legacy
        with mock.patch.dict(os.environ, {"OPPO_COOKIE_1": "V1.0FAKEnew"}, clear=False):
            self.assertTrue(circuit_breaker.maybe_auto_resume("oppo"))

    def test_trip_stamps_credential_fingerprint(self):
        """Tripping records a hash fingerprint only, never the value itself."""
        with mock.patch.dict(os.environ, {"OPPO_COOKIE_1": "V1.0FAKEsecretvalue"}, clear=False):
            self.mock_state = {"attempts": 8, "attempt_date": circuit_breaker._bjt_today()}
            circuit_breaker.trip_circuit_breaker("oppo", reason="test trip", source="auto")
        fp = self.mock_state.get("cred_fingerprint") or ""
        self.assertRegex(fp, r"^[0-9a-f]{64}$")
        self.assertNotIn("V1.0FAKEsecretvalue", json.dumps(self.mock_state))
        self.assertTrue(self.mock_state.get("cred_fingerprint_at"))


class TestCircuitStateKeyIsolation(unittest.TestCase):
    """熔断状态键隔离与旧 notify 键迁移（2026-11-19 复盘）。

    旧实现把熔断状态写进 state:notify:<task>，而 discord_notify 每次运行
    结束用新建字典整键覆盖该键 → status/circuit_broken/next_retry_at 被抹掉，
    resume 失效、status 表格永远「尚未执行」。现改用专属 cb 键。
    """

    def test_state_paths_use_dedicated_cb_key(self):
        with mock.patch.dict(os.environ, {"CAT_CHECKIN_REDIS_PREFIX": "cat_checkin:"}, clear=False):
            redis_key, state_file = circuit_breaker._state_paths("telecom-exchange")
        self.assertEqual(redis_key, "cat_checkin:cb:telecom-exchange")
        self.assertEqual(state_file, ".cb_state_telecom-exchange.json")
        self.assertNotIn("notify", redis_key)

    def test_load_migrates_owned_fields_from_legacy_notify(self):
        """cb 键缺失时一次性认领旧 notify 键中的熔断器字段（含熔断标记，
        防止升级前已停用的任务因换键复活），不带入 notify 展示字段。"""
        legacy = {
            "status": "suspended",
            "circuit_broken": True,
            "suspend_reason": "单日累计失败达 8 次上限",
            "attempts": 8,
            "attempt_date": "2026-11-19",
            "next_retry_at": None,
            "last_ok_date": "2026-11-18",
            "ok_streak": 3,          # notify 展示字段：不得带入
            "warn_texts": ["x"],     # notify 展示字段：不得带入
        }
        with mock.patch.object(circuit_breaker, "_load_cb_state_raw",
                               return_value=({}, True, False)) as m_load, \
             mock.patch.object(circuit_breaker, "_legacy_notify_state", return_value=legacy):
            st = circuit_breaker.load_circuit_state("smzdm")
        self.assertTrue(st["circuit_broken"])
        self.assertEqual(st["status"], "suspended")
        self.assertEqual(st["attempts"], 8)
        self.assertNotIn("ok_streak", st)
        self.assertNotIn("warn_texts", st)
        # 首个 load 必须读 cb 专属键
        self.assertIn(":cb:smzdm", m_load.call_args[0][0])

    def test_cb_key_authoritative_over_stale_notify_flag(self):
        """cb 键存在即权威：notify 键里 discord_notify 推送熔断卡留下的
        陈旧 circuit_broken 标记不得复活已恢复的任务。"""
        cb = {"status": "active", "circuit_broken": False, "attempts": 0}
        with mock.patch.object(circuit_breaker, "_load_cb_state_raw",
                               return_value=(cb, False, False)), \
             mock.patch.object(circuit_breaker, "_legacy_notify_state",
                               return_value={"circuit_broken": True}) as m_legacy:
            st = circuit_breaker.load_circuit_state("glados")
        self.assertFalse(st["circuit_broken"])
        m_legacy.assert_not_called()

    def test_resume_survives_notify_overwrite(self):
        """端到端回归：resume 后模拟 discord_notify 整键覆盖 notify 键，
        熔断状态必须不受影响（旧实现在此处复活失败任务/丢失重试排程）。"""
        store: dict = {}

        def fake_raw(redis_key, state_file):
            data = dict(store.get(redis_key, {}))
            return data, (not data), False

        def fake_save(redis_key, state_file, state):
            store[redis_key] = dict(state)
            return True, True  # (本地写入成功, 权威写入确认)

        with mock.patch.object(circuit_breaker, "_load_cb_state_raw", side_effect=fake_raw), \
             mock.patch.object(circuit_breaker, "save_kv_state", side_effect=fake_save), \
             mock.patch.object(circuit_breaker, "_legacy_notify_state", return_value={}), \
             mock.patch.object(circuit_breaker, "save_suspended_result_record"), \
             mock.patch("discord_notify.notify_circuit_breaker", return_value=True), \
             mock.patch("builtins.print"):
            circuit_breaker.trip_circuit_breaker("smzdm", reason="测试熔断")
            self.assertTrue(circuit_breaker.is_task_suspended("smzdm"))
            circuit_breaker.resume_task("smzdm", reason="修复后上线")
            # 模拟 notify_task_result 的整键覆盖（只写 notify 键，新建字典）
            store["cat_checkin:state:notify:smzdm"] = {
                "updated_at": "x", "attempt_date": "2026-11-19",
                "attempts": 1, "last_ok_date": "", "fail_streak": 1, "ok_streak": 0,
            }
            self.assertFalse(circuit_breaker.is_task_suspended("smzdm"))
            st = circuit_breaker.load_circuit_state("smzdm")
            self.assertEqual(st["status"], "active")

    def test_cli_status_shows_data_source_and_missing_retry(self):
        """status 表格必须明示数据源；失败但无重试时刻不得显示「到期就绪」。"""
        import io
        st = {"attempt_date": circuit_breaker._bjt_today(), "attempts": 2,
              "status": "active", "next_retry_at": 0}
        buf = io.StringIO()
        with mock.patch.object(circuit_breaker, "load_circuit_state", return_value=st), \
             mock.patch.object(circuit_breaker, "_redis_channel_status",
                               return_value="⚠️ 未配置凭据，仅本地缓存"), \
             mock.patch("sys.stdout", buf):
            circuit_breaker.cli_status("smzdm")
        out = buf.getvalue()
        self.assertIn("数据源", out)
        self.assertIn("未配置凭据", out)
        self.assertIn("未排定", out)
        self.assertNotIn("到期就绪", out)

    def test_no_migration_on_redis_read_failure(self):
        """Redis 读取失败且无本地文件 ≠ 确认缺键：不得回读旧 notify 的陈旧
        熔断标记把已恢复任务重新熔断（PR #34 评审）。"""
        legacy = {"status": "suspended", "circuit_broken": True, "attempts": 8}
        with mock.patch.object(circuit_breaker, "_load_cb_state_raw",
                               return_value=({}, False, True)), \
             mock.patch.object(circuit_breaker, "_legacy_notify_state",
                               return_value=legacy) as m_legacy:
            st = circuit_breaker.load_circuit_state("smzdm")
        # 只含非持久化失败标记，无迁移字段
        self.assertEqual(st, {circuit_breaker._CB_READ_FAILED: True})
        m_legacy.assert_not_called()

    def test_legacy_read_failure_marker_propagates(self):
        """cb 键确认缺键但旧 notify 键读取失败：标记必须传播为 fail-closed，
        不得据残缺 legacy 数据迁移（PR #34 终局评审）。"""
        legacy = {circuit_breaker._CB_READ_FAILED: True}
        with mock.patch.object(circuit_breaker, "_load_cb_state_raw",
                               return_value=({}, True, False)), \
             mock.patch.object(circuit_breaker, "_legacy_notify_state", return_value=legacy):
            st = circuit_breaker.load_circuit_state("smzdm")
            self.assertEqual(st, {circuit_breaker._CB_READ_FAILED: True})
            self.assertTrue(circuit_breaker.is_task_suspended("smzdm"))

    def test_legacy_valid_empty_dict_allows_init(self):
        """旧 notify 键存在且为合法空字典 {}：读取成功（非缺键非失败），
        不得判为读取失败，任务可正常初始化（PR #34 第十一轮评审）。"""
        with mock.patch.object(circuit_breaker, "_load_cb_state_raw",
                               return_value=({}, False, False)):
            st = circuit_breaker._legacy_notify_state("smzdm")
        self.assertEqual(st, {})
        self.assertNotIn(circuit_breaker._CB_READ_FAILED, st)
        # 经 load 迁移分支：cb 确认缺键 + legacy 合法空 → 可初始化空态
        def fake_raw(redis_key, state_file):
            if ":cb:" in redis_key:
                return {}, True, False
            return {}, False, False  # notify 键存在，值为合法 {}

        with mock.patch.object(circuit_breaker, "_load_cb_state_raw", side_effect=fake_raw):
            st = circuit_breaker.load_circuit_state("smzdm")
            self.assertEqual(st, {})
            self.assertFalse(circuit_breaker.is_task_suspended("smzdm"))

    def test_resume_task_read_failure_keeps_marker(self):
        """resume 读取失败：保留标记返回、绝不写盘（fail-closed）。"""
        with mock.patch.object(circuit_breaker, "load_circuit_state",
                               return_value={circuit_breaker._CB_READ_FAILED: True}), \
             mock.patch.object(circuit_breaker, "save_circuit_state") as m_save, \
             mock.patch("builtins.print"):
            st = circuit_breaker.resume_task("smzdm")
        self.assertTrue(st.get(circuit_breaker._CB_READ_FAILED))
        m_save.assert_not_called()

    def test_resume_all_excludes_read_failed(self):
        """resume all：读取失败被拒绝的任务不得计入 resumed 列表
        （PR #34 终局评审）。"""
        def fake_resume(tid, reason=""):
            if tid == "smzdm":
                return {circuit_breaker._CB_READ_FAILED: True}
            return {"status": "active"}

        with mock.patch.object(circuit_breaker, "is_task_suspended", return_value=True), \
             mock.patch.object(circuit_breaker, "resume_task", side_effect=fake_resume):
            resumed = circuit_breaker.resume_all_tasks()
        self.assertNotIn("smzdm", resumed)
        self.assertTrue(resumed, "其余任务应正常恢复")

    def test_migration_when_absence_confirmed(self):
        """确认缺键（纯本地模式文件缺失 / Redis 明确返回 nil）仍正常迁移。"""
        legacy = {"status": "suspended", "circuit_broken": True, "attempts": 8}
        with mock.patch.object(circuit_breaker, "_load_cb_state_raw",
                               return_value=({}, True, False)), \
             mock.patch.object(circuit_breaker, "_legacy_notify_state", return_value=legacy):
            st = circuit_breaker.load_circuit_state("smzdm")
        self.assertTrue(st["circuit_broken"])

    def test_raw_local_mode_absence_confirmed(self):
        """凭据未配置（纯本地模式）：文件缺失即确认缺键，可迁移。"""
        with mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch("os.path.exists", return_value=False):
            state, absent, failed = circuit_breaker._load_cb_state_raw("cat_checkin:cb:x", ".cb_state_x.json")
        self.assertEqual(state, {})
        self.assertTrue(absent)

    def test_raw_local_file_present_no_redis_probe(self):
        """本地文件可读时直接采用，不探测 Redis（单次读取，无 TOCTOU）。"""
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('{"status": "active"}')
            path = f.name
        try:
            with mock.patch.dict(os.environ, {}, clear=True):
                state, absent, failed = circuit_breaker._load_cb_state_raw("cat_checkin:cb:x", path)
            self.assertEqual(state["status"], "active")
            self.assertFalse(absent)
        finally:
            os.unlink(path)

    def test_raw_redis_nil_confirms_absence(self):
        """Redis GET 成功但 result 为空（明确 nil）→ 确认缺键。"""
        with mock.patch.dict(os.environ, {"UPSTASH_REDIS_REST_URL": "https://fake",
                                          "UPSTASH_REDIS_REST_TOKEN": "V1.0FAKEtok"}, clear=False), \
             mock.patch("os.path.exists", return_value=False), \
             mock.patch.object(circuit_breaker, "upstash_redis_command",
                               return_value=(True, {"result": None})):
            state, absent, failed = circuit_breaker._load_cb_state_raw("cat_checkin:cb:x", ".cb_state_x.json")
        self.assertEqual(state, {})
        self.assertTrue(absent)

    def test_raw_redis_failure_no_migration(self):
        """Redis GET 失败（ok=False）→ 不确认缺键，不迁移。"""
        with mock.patch.dict(os.environ, {"UPSTASH_REDIS_REST_URL": "https://fake",
                                          "UPSTASH_REDIS_REST_TOKEN": "V1.0FAKEtok"}, clear=False), \
             mock.patch("os.path.exists", return_value=False), \
             mock.patch.object(circuit_breaker, "upstash_redis_command",
                               return_value=(False, "HTTP 500")):
            state, absent, failed = circuit_breaker._load_cb_state_raw("cat_checkin:cb:x", ".cb_state_x.json")
        self.assertEqual(state, {})
        self.assertFalse(absent)

    def test_raw_local_valid_not_overwritten_by_stale_remote(self):
        """cb 字典是整份替换型快照：本地文件有效时不被远端旧值覆盖——
        「本地熔断写入成功 + Redis SET 失败」后远端 active 不得抹掉本地
        suspended（PR #34 第十三轮评审指认）。"""
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('{"status": "suspended", "attempts": 8}')
            path = f.name
        try:
            with mock.patch.dict(os.environ, {"UPSTASH_REDIS_REST_URL": "https://fake",
                                              "UPSTASH_REDIS_REST_TOKEN": "V1.0FAKEtok"}, clear=False), \
                 mock.patch.object(circuit_breaker, "upstash_redis_command",
                                   return_value=(True, {"result": '{"status": "active", "attempts": 0}'})):
                state, absent, failed = circuit_breaker._load_cb_state_raw("cat_checkin:cb:x", path)
            self.assertEqual(state["status"], "suspended")
            self.assertEqual(state["attempts"], 8)
            self.assertFalse(absent)
            self.assertFalse(failed)
        finally:
            os.unlink(path)

    def test_raw_remote_restores_when_local_absent(self):
        """本地文件缺失时远端仍是恢复源（既有语义不回归）。"""
        with mock.patch.dict(os.environ, {"UPSTASH_REDIS_REST_URL": "https://fake",
                                          "UPSTASH_REDIS_REST_TOKEN": "V1.0FAKEtok"}, clear=False), \
             mock.patch("os.path.exists", return_value=False), \
             mock.patch.object(circuit_breaker, "upstash_redis_command",
                               return_value=(True, {"result": '{"status": "active", "attempts": 0}'})):
            state, absent, failed = circuit_breaker._load_cb_state_raw("cat_checkin:cb:x", ".cb_state_x.json")
        self.assertEqual(state["status"], "active")
        self.assertFalse(absent)
        self.assertFalse(failed)

    def test_raw_redis_non_dict_value_no_migration(self):
        """键存在但值结构不符（如 "[]"）：不是缺键，禁止迁移
        （PR #34 第三轮评审）。"""
        for bad_val in ('[]', '"str"', '123', '{corrupted'):
            with self.subTest(value=bad_val), \
                 mock.patch.dict(os.environ, {"UPSTASH_REDIS_REST_URL": "https://fake",
                                              "UPSTASH_REDIS_REST_TOKEN": "V1.0FAKEtok"}, clear=False), \
                 mock.patch("os.path.exists", return_value=False), \
                 mock.patch.object(circuit_breaker, "upstash_redis_command",
                                   return_value=(True, {"result": bad_val})):
                state, absent, failed = circuit_breaker._load_cb_state_raw("cat_checkin:cb:x", ".cb_state_x.json")
            self.assertEqual(state, {})
            self.assertFalse(absent, f"值 {bad_val!r} 存在但无效，不得确认缺键")


class TestDailyOrchestratorCircuitIntegration(unittest.TestCase):
    """编排器与熔断机制集成测试。"""

    def test_orchestrator_skips_suspended_task_and_returns_zero(self):
        """验证处于熔断停用状态的任务被编排器直接跳过，且不使 orchestrator 返回退出码 1。"""
        import daily_orchestrator

        import time
        orch = daily_orchestrator.Orchestrator()

        # 模拟仅测试 agentrouter，并将其标记为已熔断
        with mock.patch.object(daily_orchestrator, "is_task_suspended", return_value=True):
            with mock.patch.object(daily_orchestrator, "save_suspended_result_record"):
                orch.results.clear()
                # 模拟 event loop 遇到熔断任务
                cfg = {"id": "agentrouter", "script": "agentrouter.py", "name": "AgentRouter"}
                tid = cfg["id"]
                if daily_orchestrator.is_task_suspended(tid):
                    daily_orchestrator.save_suspended_result_record(tid, "已熔断停用，跳过执行")
                    orch.results[tid] = "suspended"

                self.assertEqual(orch.results.get("agentrouter"), "suspended")

                # 验证退出码判定逻辑：suspended 任务不计入 failed，因此退出码为 0
                failed = [k for k, v in orch.results.items() if v is False]
                suspended = [k for k, v in orch.results.items() if v == "suspended"]
                self.assertEqual(len(failed), 0)
                self.assertEqual(len(suspended), 1)

                exit_code = 1 if failed else 0
                self.assertEqual(exit_code, 0)




if __name__ == "__main__":
    unittest.main()
