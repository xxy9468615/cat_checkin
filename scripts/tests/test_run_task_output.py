#!/usr/bin/env python3
"""run_task output handling: a crashed script leaves one failure line, the
interpreter's traceback never reaches the stored output, and ordinary task
output is passed through unchanged.
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import run_task  # noqa: E402
from report_fields import extract_for  # noqa: E402

# Synthetic marker standing in for a secret a crashing script might print.
SECRET = "V1.0FAKE-SECRET-MARKER"
NORMAL = "【某站点 签到】\n[1/1] 👤 用户: 【***tic】 (*******0000)\n• 签到: 【成功】 +5\n• 积分: 105"


def _interpreter_output(code: str) -> str:
    """Run `code` with this interpreter and return what a parent would capture."""
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    return (proc.stdout + proc.stderr).strip()


class TestTracebackIsCollapsed(unittest.TestCase):
    def _clean(self, code: str) -> str:
        return run_task.sanitize_task_output(_interpreter_output(code))

    def test_value_in_exception_message_does_not_leak(self):
        out = self._clean(f"raise ValueError('{SECRET}')")
        self.assertNotIn(SECRET, out)
        self.assertIn("ValueError", out)
        self.assertNotIn("Traceback", out)

    def test_multi_line_exception_message_does_not_leak(self):
        out = self._clean(f"raise RuntimeError('upstream failure\\nstatus: unavailable {SECRET}')")
        self.assertNotIn(SECRET, out)
        self.assertNotIn("status", out)
        self.assertEqual(out, "❌ 脚本异常退出（RuntimeError）")

    def test_syntax_error_traceback_is_collapsed(self):
        out = self._clean("def f(:\n    pass\n")
        self.assertNotIn("Traceback", out)
        self.assertNotIn("def f(:", out)
        self.assertIn("SyntaxError", out)

    def test_output_printed_before_the_crash_is_kept(self):
        out = self._clean(f"print('【站点 签到】'); print('[1/1] 用户: u***r'); raise KeyError('{SECRET}')")
        self.assertIn("【站点 签到】", out)
        self.assertIn("[1/1] 用户: u***r", out)
        self.assertNotIn(SECRET, out)
        self.assertIn("KeyError", out)

    def test_bare_stop_iteration_is_recognized(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "StopIteration")
        out = run_task.sanitize_task_output(text, crashed=True)
        self.assertIn("StopIteration", out)

    def test_bare_plain_continuation_line_does_not_leak(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: first\n"
                "qzxv8642plokmws2499")
        for crashed in (True, False):
            out = run_task.sanitize_task_output(text, crashed=crashed)
            self.assertNotIn("qzxv8642", out)

    def test_exception_group_is_collapsed(self):
        text = ("  + Exception Group Traceback (most recent call last):\n"
                "  |   File \"x.py\", line 1, in <module>\n"
                "  | ExceptionGroup: synthetic (2 sub-exceptions)\n"
                "  +-+---------------- 1 ----------------\n"
                "    | ValueError: V1.0FAKESECRET\n"
                "  +-+---------------- 2 ----------------\n"
                "    | KeyError: another")
        for crashed in (True, False):
            out = run_task.sanitize_task_output(text, crashed=crashed)
            self.assertNotIn("V1.0FAKE", out)
            self.assertNotIn("Traceback", out)

    def test_qualified_empty_message_bare_exception_is_recognized(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "requests.exceptions.ConnectionError")
        out = run_task.sanitize_task_output(text, crashed=True)
        self.assertIn("ConnectionError", out)
        self.assertNotIn('File "x.py"', out)

    def test_lowercase_underscore_bare_exception_is_recognized(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "my_error")
        out = run_task.sanitize_task_output(text, crashed=True)
        self.assertIn("my_error", out)
        self.assertNotIn('File "x.py"', out)

    def test_three_level_caught_chain_has_one_status_line(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"a.py\", line 1, in <module>\n"
                "ValueError: upstream\n"
                "\nDuring handling of the above exception, another exception occurred:\n"
                "\nTraceback (most recent call last):\n"
                "  File \"b.py\", line 2, in <module>\n"
                "KeyError: middle\n"
                "\nThe above exception was the direct cause of the following exception:\n"
                "\nTraceback (most recent call last):\n"
                "  File \"c.py\", line 3, in <module>\n"
                "RuntimeError: final")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertEqual(out.count("脚本内部状态"), 1)
        self.assertIn("RuntimeError", out)

    def test_task_field_does_not_replace_exception_terminator(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: first\n"
                "❌ 签到失败\n"
                "request_id: V1.0FAKE-REQUEST")
        out = run_task.sanitize_task_output(text, crashed=True)
        self.assertIn("RuntimeError", out)
        self.assertIn("签到失败", out)
        self.assertNotIn("request_id", out)

    def test_caught_plain_chinese_task_output_is_preserved(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: caught\n"
                "签到失败：HTTP 500\n"
                "[1/1] 用户甲: 签到失败")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertIn("签到失败：HTTP 500", out)
        self.assertIn("[1/1] 用户甲", out)

    def test_emoji_account_heading_is_preserved(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: caught\n"
                "👤 用户: 【*******0000】\n"
                "• 签到: 【成功】 +5")
        out = run_task.sanitize_task_output(text, crashed=True)
        self.assertIn("👤 用户", out)
        self.assertIn("【成功】", out)

    def test_explicit_failure_prefix_is_preserved(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: caught\n"
                "❌ HTTP 500")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertIn("❌ HTTP 500", out)

    def test_explicit_failure_line_with_success_word_is_preserved(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: caught\n"
                "❌ 抢兑: 【未兑换成功，请稍后重试】")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertIn("❌ 抢兑: 【未兑换成功，请稍后重试】", out)

    def test_empty_line_does_not_authorize_success_continuation(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: HTTP 500\n\n"
                "• 抢兑: 【本月已兑】")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertNotIn("本月已兑", out)

    def test_arbitrary_account_heading_preserves_later_success(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: first account failed\n"
                "[2/3] 用户乙: 已处理\n"
                "• 签到: 【成功】 +5")
        out = run_task.sanitize_task_output(text, crashed=True)
        self.assertIn("[2/3] 用户乙", out)
        self.assertIn("【成功】", out)

    def test_exception_balance_label_does_not_create_success_boundary(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: HTTP 500\n"
                "Balance: 0\n"
                "• 签到: 【成功】 +5")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertNotIn("【成功】", out)

    def test_caught_exception_success_bullet_is_not_promoted(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: HTTP 500\n"
                "• 抢兑: 【本月已兑】")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertNotIn("本月已兑", out)

    def test_caught_account_success_after_heading_is_preserved(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: first account failed\n"
                "[2/2] 用户乙: 已处理\n"
                "• 签到: 【成功】 +5")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertIn("[2/2] 用户乙", out)
        self.assertIn("【成功】", out)

    def test_account_success_field_is_not_promoted_after_exception(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: HTTP 500\n"
                "[1/1] 用户甲: 签到成功")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertNotIn("签到成功", out)

    def test_source_expression_not_misread_as_exception_name(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "    state.missing\n"
                "AttributeError: synthetic missing")
        out = run_task.sanitize_task_output(text, crashed=True)
        self.assertIn("AttributeError", out)
        self.assertNotIn("脚本异常退出（missing）", out)

    def test_caught_success_line_is_not_promoted_after_exception(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: HTTP 500\n"
                "• 签到: 【成功】 +5")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertNotIn("签到", out)
        self.assertNotIn("成功", out)

    def test_negated_success_line_is_preserved_as_failure(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: HTTP 500\n"
                "❌ 签到未成功：HTTP 500")
        out = run_task.sanitize_task_output(text, crashed=True)
        self.assertIn("签到未成功", out)

    def test_crashed_success_line_is_not_promoted_after_exception(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: HTTP 500\n"
                "• 签到: 【成功】 +5")
        out = run_task.sanitize_task_output(text, crashed=True)
        self.assertNotIn("签到", out)
        self.assertNotIn("成功", out)

    def test_multiline_message_secret_is_removed(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: first\n"
                "服务器拒绝凭据 V1.0FAKESECRETTOKEN99")
        out = run_task.sanitize_task_output(text, crashed=True)
        self.assertNotIn("V1.0FAKE", out)
        self.assertIn("RuntimeError", out)

    def test_independent_final_traceback_wins(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"a.py\", line 1, in <module>\n"
                "ValueError: first\n"
                "❌ 账号处理失败\n"
                "Traceback (most recent call last):\n"
                "  File \"b.py\", line 2, in <module>\n"
                "RuntimeError: final")
        out = run_task.sanitize_task_output(text, crashed=True)
        self.assertIn("RuntimeError", out)
        self.assertNotIn("ValueError", out)

    def test_chained_exceptions_report_the_final_one(self):
        out = self._clean("try:\n    1/0\nexcept ZeroDivisionError:\n    raise RuntimeError('x')")
        self.assertNotIn("Traceback", out)
        self.assertIn("RuntimeError", out)
        self.assertNotIn("ZeroDivisionError", out)
        self.assertEqual(out.count("脚本异常退出"), 1)

    def test_bare_exception_terminator_is_recognized(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertIn("RuntimeError", out)

    def test_separate_independent_tracebacks_use_final_exception(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"a.py\", line 1, in <module>\n"
                "ValueError: first\n"
                "❌ 账号处理失败\n"
                "Traceback (most recent call last):\n"
                "  File \"b.py\", line 2, in <module>\n"
                "RuntimeError: final")
        out = run_task.sanitize_task_output(text, crashed=True)
        self.assertIn("RuntimeError", out)
        self.assertNotIn("ValueError", out)

    def test_indented_task_results_are_preserved(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: caught\n"
                "    ❌ 签到失败 原因服务器拒绝\n"
                "• 积分: 42")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertIn("❌ 签到失败", out)
        self.assertIn("• 积分: 42", out)

    def test_file_reference_without_syntax_error_is_preserved(self):
        text = 'File "report.txt", line 3 has the total\n❌ 签到失败: HTTP 500'
        out = run_task.sanitize_task_output(text, crashed=True)
        self.assertIn('File "report.txt"', out)
        self.assertIn("❌ 签到失败", out)
        self.assertNotIn("SyntaxError", out)

    def test_crashed_traceback_preserves_account_failure_lines(self):
        text = ("【站点】\nTraceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: diag SECRETX\n"
                "❌ [1/1] 用户甲: 签到失败 原因服务器拒绝\n"
                "❌ [2/2] 用户乙: 签到失败")
        out = run_task.sanitize_task_output(text, crashed=True)
        self.assertIn("脚本异常退出（RuntimeError）", out)
        self.assertIn("[1/1] 用户甲", out)
        self.assertIn("[2/2] 用户乙", out)
        self.assertNotIn("SECRETX", out)

    def test_traceback_without_exception_line_still_reports(self):
        out = run_task.sanitize_task_output('【站点】\nTraceback (most recent call last):\n  File "x.py", line 1, in <module>')
        self.assertTrue(out.endswith("❌ 脚本异常退出（ScriptError）"))
        self.assertNotIn("Traceback", out)

    def test_indentation_error_caught_and_crashed(self):
        text = ('  File "x.py", line 1\n'
                '    unexpected_indent\n'
                'IndentationError: unexpected indent\n'
                '• 积分: 42')
        caught = run_task.sanitize_task_output(text, crashed=False)
        crashed = run_task.sanitize_task_output(text, crashed=True)
        self.assertIn("脚本内部状态（SyntaxError）", caught)
        self.assertIn("脚本异常退出（SyntaxError）", crashed)
        self.assertIn("• 积分: 42", crashed)

    def test_plain_authentication_failed_post_output_is_preserved(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: caught\n"
                "Authentication failed\n"
                "• 积分: 42")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertIn("Authentication failed", out)

    def test_caught_syntax_continuation_secret_does_not_leak(self):
        text = ('  File "<string>", line 1\n'
                '    def f(:\n'
                'SyntaxError: invalid syntax\n'
                'V1.0FAKE-SECRET-MARKER')
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertNotIn("V1.0FAKE", out)
        self.assertIn("脚本内部状态（SyntaxError）", out)

    def test_caught_syntax_style_traceback_is_not_crash_wording(self):
        text = ('  File "<string>", line 1\n'
                '    def f(:\n'
                '          ^\n'
                'SyntaxError: invalid syntax\n'
                '• 积分: 42')
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertIn("脚本内部状态（SyntaxError）", out)
        self.assertIn("• 积分: 42", out)
        self.assertNotIn("脚本异常退出", out)

    def test_caught_reward_label_is_preserved(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: caught\n"
                "Reward: +5")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertIn("Reward: +5", out)

    def test_syntax_crashed_preserves_account_results_after_lookahead(self):
        text = ('  File "<string>", line 1\n'
                '    bad(:\n'
                'SyntaxError: invalid syntax\n'
                '【账号汇总】\n'
                '• 积分: 42\n' * 8)
        out = run_task.sanitize_task_output(text, crashed=True)
        self.assertIn("脚本异常退出（SyntaxError）", out)
        self.assertIn("• 积分: 42", out)

    def test_output_after_caught_traceback_preserves_balance_label(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: caught\n"
                "Balance: 42")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertIn("Balance: 42", out)

    def test_output_after_caught_traceback_is_preserved(self):
        text = "前置输出\nTraceback (most recent call last):\n  File \"x.py\", line 1, in <module>\nRuntimeError: caught\n后置汇总\nbalance=42"
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertIn("前置输出", out)
        self.assertIn("脚本内部状态", out)
        self.assertIn("RuntimeError", out)
        self.assertIn("后置汇总", out)
        self.assertIn("balance=42", out)
        self.assertNotIn("caught", out)

    def test_explicit_exception_chain_reports_final_type(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "ValueError: upstream\n"
                "\nThe above exception was the direct cause of the following exception:\n"
                "\nTraceback (most recent call last):\n"
                "  File \"x.py\", line 3, in <module>\n"
                "RuntimeError: 请求失败")
        out = run_task.sanitize_task_output(text)
        self.assertIn("RuntimeError", out)
        self.assertNotIn("ValueError", out)
        self.assertNotIn("请求失败", out)

    def test_separate_caught_tracebacks_preserve_intervening_failure(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"a.py\", line 1, in <module>\n"
                "ValueError: first\n"
                "❌ 账号处理失败\n"
                "Traceback (most recent call last):\n"
                "  File \"b.py\", line 2, in <module>\n"
                "RuntimeError: second")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertIn("脚本内部状态（ValueError）", out)
        self.assertIn("❌ 账号处理失败", out)
        self.assertIn("脚本内部状态（RuntimeError）", out)
        self.assertNotIn("first", out)
        self.assertNotIn("second", out)


class TestOrdinaryOutputIsPassedThrough(unittest.TestCase):
    def test_normal_output_is_unchanged(self):
        self.assertEqual(run_task.sanitize_task_output(NORMAL), NORMAL)

    def test_text_mentioning_a_file_line_is_not_mistaken_for_a_traceback(self):
        text = '• 详情: File "report.txt", line 3 has the total\n• 积分: 100'
        self.assertEqual(run_task.sanitize_task_output(text), text)

    def test_empty_output_stays_empty(self):
        self.assertEqual(run_task.sanitize_task_output(""), "")

    def test_report_fields_of_every_fixture_survive_sanitising(self):
        """No fixture may gain or lose a failure, a reward or an asset line.

        Two fixtures carry an address that was only partly masked when they
        were recorded. Sanitising masks it further, which changes the account
        label on that one line and nothing else.
        """
        label_only = {"ai_router.txt", "naixi_forum.txt"}
        fixtures = sorted((BASE / "tests" / "fixtures").glob("*.txt"))
        self.assertTrue(fixtures)
        for fixture in fixtures:
            script = "workbuddy.py" if fixture.stem.startswith("workbuddy") else fixture.stem + ".py"
            text = fixture.read_text(encoding="utf-8")
            before = extract_for(script, text)
            after = extract_for(script, run_task.sanitize_task_output(text))
            with self.subTest(fixture=fixture.name):
                for key in ("error_lines", "fail_lines", "gains", "assets", "badges", "streak"):
                    self.assertEqual(before.get(key), after.get(key), key)
                self.assertEqual(len(before.get("lines") or []), len(after.get("lines") or []))
                if fixture.name not in label_only:
                    self.assertEqual(before.get("lines"), after.get("lines"))


class TestResultDateProtocol(unittest.TestCase):
    def test_valid_same_day_marker(self):
        output = "【签到成功】\n[sched] result_date=2026-12-24"
        clean, resolved = run_task.resolve_result_date(output, "2026-12-24")
        self.assertEqual(resolved, "2026-12-24")
        self.assertEqual(clean, "【签到成功】")

    def test_valid_next_day_marker(self):
        output = "【抢兑结果】\n[sched] result_date=2026-12-25"
        clean, resolved = run_task.resolve_result_date(output, "2026-12-24")
        self.assertEqual(resolved, "2026-12-25")
        self.assertEqual(clean, "【抢兑结果】")

    def test_exception_message_sched_marker_is_not_promoted(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "RuntimeError: request failed\n"
                "[sched] result_date=2026-12-25")
        clean = run_task.sanitize_task_output(text, crashed=True)
        resolved = run_task.resolve_result_date(clean, "2026-12-24")
        self.assertEqual(resolved[1], "2026-12-24")

    def test_caught_status_class_name_is_not_error_channel_keyword(self):
        text = ("Traceback (most recent call last):\n"
                "  File \"x.py\", line 1, in <module>\n"
                "Http401Error: blocked")
        out = run_task.sanitize_task_output(text, crashed=False)
        self.assertNotIn("401", out)
        self.assertIn("脚本内部状态", out)

    def test_previous_day_marker_is_rejected(self):
        output = "【抢兑结果】\n[sched] result_date=2026-12-23"
        clean, resolved = run_task.resolve_result_date(output, "2026-12-24")
        self.assertEqual(resolved, "2026-12-24")
        self.assertEqual(clean, "【抢兑结果】")

    def test_marker_more_than_one_day_is_rejected(self):
        output = "【抢兑结果】\n[sched] result_date=2026-12-26"
        clean, resolved = run_task.resolve_result_date(output, "2026-12-24")
        self.assertEqual(resolved, "2026-12-24")
        self.assertEqual(clean, "【抢兑结果】")

    def test_invalid_marker_is_ignored_and_removed(self):
        output = "正常输出\n[sched] result_date=2026-02-30"
        clean, resolved = run_task.resolve_result_date(output, "2026-12-24")
        self.assertEqual(resolved, "2026-12-24")
        self.assertEqual(clean, "正常输出")

    def test_regular_output_has_no_marker(self):
        clean, resolved = run_task.resolve_result_date("正常输出", "2026-12-24")
        self.assertEqual(clean, "正常输出")
        self.assertEqual(resolved, "2026-12-24")


class TestRunTaskResultFile(unittest.TestCase):
    def test_timeout_with_output_keeps_timeout_reason(self):
        fake_proc = Mock()
        fake_proc.communicate.side_effect = [
            subprocess.TimeoutExpired("python", 300),
            ("【站点】\n已处理部分账号", None),
        ]
        fake_proc.returncode = -9
        fake_proc.pid = 1234

        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "TASK_OUTPUT_DIR": tmp,
                "TASK_RESULT_NAME": "timeout.json",
                "TASK_TITLE": "超时测试",
                "TASK_TIMEOUT": "300",
            }
            with patch.object(run_task.sys, "argv", ["run_task.py", "telecom.py"]), \
                 patch.dict(os.environ, env, clear=True), \
                 patch.object(run_task.subprocess, "Popen", return_value=fake_proc), \
                 patch.object(run_task.os, "killpg", side_effect=ProcessLookupError), \
                 patch("sys.stdout", new_callable=io.StringIO) as stdout:
                with self.assertRaises(SystemExit) as raised:
                    run_task.main()

            self.assertEqual(raised.exception.code, 1)
            result = json.loads((Path(tmp) / "timeout.json").read_text(encoding="utf-8"))
            self.assertIn("任务超时", result["output"])
            self.assertNotIn("没有输出失败原因", result["output"])
            self.assertIn("任务超时", stdout.getvalue())

    def test_cross_midnight_marker_changes_json_and_raw_key(self):
        import datetime as dt

        class FixedDateTime(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                value = cls(2026, 12, 24, 23, 55, tzinfo=tz)
                return value

        fake_proc = Mock()
        fake_proc.communicate.return_value = (
            "【抢兑结果】\n[sched] result_date=2026-12-25",
            None,
        )
        fake_proc.returncode = 0
        fake_proc.pid = 1234

        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "TASK_OUTPUT_DIR": tmp,
                "TASK_RESULT_NAME": "telecom-exchange.json",
                "TASK_TITLE": "电信抢兑",
            }
            env.update({
                "UPSTASH_REDIS_REST_URL": "https://V1.0FAKE.example",
                "UPSTASH_REDIS_REST_TOKEN": "V1.0FAKE",
            })
            with patch.object(run_task.sys, "argv", ["run_task.py", "telecom.py"]), \
                 patch.dict(os.environ, env, clear=True), \
                 patch.object(run_task.dt, "datetime", FixedDateTime), \
                 patch.object(run_task.subprocess, "Popen", return_value=fake_proc), \
                 patch.object(run_task, "upstash_redis_pipeline", return_value=(True, "ok")) as pipeline, \
                 patch("sys.stdout", new_callable=io.StringIO):
                run_task.main()
            pipeline_args = pipeline.call_args.args[0]
            self.assertEqual(pipeline_args[0][1], "cat_checkin:raw:2026-12-25")

            result_file = Path(tmp) / "telecom-exchange.json"
            self.assertTrue(result_file.exists())
            result = json.loads(result_file.read_text(encoding="utf-8"))
            self.assertEqual(result["date"], "2026-12-25")
            self.assertNotIn("[sched] result_date", result["output"])


if __name__ == "__main__":
    unittest.main()
