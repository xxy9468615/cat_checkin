#!/usr/bin/env python3
"""统一单任务运行器：执行单个签到脚本并生成标准结构化结果 JSON。

用法：
  python3 scripts/run_task.py glados.py
  python3 scripts/run_task.py workbuddy.py
  python3 scripts/run_task.py scripts/cloud189.py

环境变量：
  TASK_OUTPUT_DIR       结果 JSON 保存目录，默认 .task_results
  TASK_TIMEOUT          任务超时秒数，默认 300
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from common import redact_pii, upstash_redis_pipeline

_TRACEBACK_HEAD = "Traceback (most recent call last):"
_EXCEPTION_GROUP_MARKER = "Exception Group Traceback (most recent call last):"
_SYNTAX_HEAD = re.compile(r'^\s*File "[^"]+", line \d+')
_EXCEPTION_LINE = re.compile(r"^(?P<exc>[A-Za-z_][A-Za-z0-9_.]*):(?:.*)?$")
_BARE_EXCEPTION_LINE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
_SYNTAX_EXCEPTION_LINE = re.compile(r"^(?:SyntaxError|IndentationError|TabError):", re.M)
_CRASH_LINE = "❌ 脚本异常退出（{exc}）"
_CHAIN_SEPARATORS = (
    "During handling of the above exception",
    "The above exception was the direct cause",
)


_KNOWN_EXCEPTION_NAMES = {
    "ArithmeticError", "AssertionError", "AttributeError", "BaseException",
    "BlockingIOError", "BrokenPipeError", "BufferError", "ChildProcessError",
    "ConnectionAbortedError", "ConnectionError", "ConnectionRefusedError",
    "ConnectionResetError", "EOFError", "Exception", "ExceptionGroup",
    "BaseExceptionGroup", "FileExistsError", "FileNotFoundError", "FloatingPointError",
    "GeneratorExit", "ImportError", "IndentationError", "IndexError",
    "InterruptedError", "IsADirectoryError", "KeyError", "LookupError",
    "MemoryError", "ModuleNotFoundError", "NameError", "NotADirectoryError",
    "NotImplementedError", "OSError", "OverflowError", "PermissionError",
    "ProcessLookupError", "RecursionError", "ReferenceError", "RuntimeError",
    "StopAsyncIteration", "StopIteration", "SyntaxError", "SystemError",
    "SystemExit", "TabError", "TimeoutError", "TypeError", "UnboundLocalError",
    "UnicodeDecodeError", "UnicodeEncodeError", "UnicodeError", "UnicodeTranslateError",
    "ValueError", "ZeroDivisionError", "KeyboardInterrupt", "Http401Error",
}
_OUTPUT_LABELS = {
    "Balance", "Points", "Assets", "Progress", "Reward", "Rewards",
    "Result", "Summary", "User", "Account", "Status",
}


def _strip_tree_prefix(line: str) -> str:
    stripped = line.strip()
    if stripped.startswith("| "):
        return stripped[2:].strip()
    if stripped.startswith("+-") and "- " in stripped:
        return stripped.split("- ", 1)[1].strip()
    return stripped


def _exception_name(line: str) -> Optional[str]:
    if not line:
        return None
    stripped = _strip_tree_prefix(line)
    if not stripped:
        return None
    match = _EXCEPTION_LINE.fullmatch(stripped)
    if match:
        qualified = match.group("exc")
        exc = qualified.rsplit(".", 1)[-1]
        if exc in _OUTPUT_LABELS:
            return None
        if (exc in _KNOWN_EXCEPTION_NAMES
                or qualified.startswith(("httpx.", "requests.", "urllib3."))
                or exc.endswith(("Error", "Exception", "Warning", "Interrupt", "Exit"))):
            return exc
        return None

    bare = _BARE_EXCEPTION_LINE.fullmatch(stripped)
    if not bare:
        return None
    qualified = bare.group(0)
    exc = qualified.rsplit(".", 1)[-1]
    if exc in _OUTPUT_LABELS:
        return None
    if (exc in _KNOWN_EXCEPTION_NAMES
            or "." in qualified
            or qualified.endswith("_error")
            or exc.endswith(("Error", "Exception", "Warning", "Interrupt", "Exit"))):
        return exc
    return None


def _traceback_line(line: str) -> bool:
    stripped = line.strip()
    return (stripped == _TRACEBACK_HEAD
            or stripped.endswith(_TRACEBACK_HEAD)
            or _EXCEPTION_GROUP_MARKER in stripped)


def _runtime_exception_at(lines: list[str], header_index: int) -> tuple[Optional[str], Optional[int]]:
    if _EXCEPTION_GROUP_MARKER in lines[header_index]:
        for pos in range(header_index + 1, len(lines)):
            if _traceback_line(lines[pos]) and pos != header_index:
                break
            stripped = _strip_tree_prefix(lines[pos])
            match = re.fullmatch(r"(ExceptionGroup|BaseExceptionGroup):.*", stripped)
            if match:
                return match.group(1), pos

    next_header = next(
        (pos for pos in range(header_index + 1, len(lines))
         if _traceback_line(lines[pos])),
        len(lines),
    )
    for pos in range(header_index + 1, next_header):
        line = lines[pos]
        if line[:1].isspace():
            continue
        stripped = _strip_tree_prefix(line)
        if not stripped or stripped.startswith(_CHAIN_SEPARATORS):
            continue
        candidate = _exception_name(line)
        if candidate:
            return candidate, pos

    return None, None


def _safe_status_exception_label(exc: str) -> str:
    low = (exc or "ScriptError").lower()
    if any(token in low for token in (
        "401", "403", "traceback", "failed", "failure", "异常", "错误",
        "失效", "超时", "无法",
    )):
        return "ScriptError"
    return exc or "ScriptError"


def _is_likely_post_traceback_output(line: str, crashed: bool = True) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    if stripped.startswith("[sched] result_date="):
        return False
    if _exception_name(stripped):
        return False

    if stripped.startswith(("【", "•", "✅", "❌", "⚠️", "▶️", "ℹ️", "🎉")):
        failure_marker = any(word in stripped for word in (
            "失败", "未成功", "未达成", "未确认", "未完成", "异常", "错误", "无法", "失效", "超时",
        ))
        success_marker = (stripped.startswith(("✅", "🎉"))
                          or "成功" in stripped or "签到成功" in stripped)
        if failure_marker:
            return True
        if success_marker:
            return True
        return True
    if "=" in stripped:
        return stripped.lower().startswith(("balance=", "points=", "assets=", "progress=",
                                            "reward=", "rewards=", "result=", "summary=",
                                            "user=", "account=", "status=", "后置="))
    if re.search(r"^[A-Za-z_][A-Za-z0-9_.]*:", stripped):
        return stripped.startswith(("Balance:", "Points:", "Assets:", "Progress:",
                                   "Reward:", "Rewards:", "Result:", "Summary:",
                                   "User:", "Account:", "Status:", "后置"))
    if stripped.lower() == "authentication failed":
        return True
    if re.match(r"^\[(?:\d+/\d+|账号\s*\d+)\]", stripped):
        return True
    if stripped.startswith(("签到失败", "账号", "用户", "状态", "后置", "最终", "汇总",
                            "积分", "余额", "奖励", "等级", "资产", "收益", "兑换",
                            "处理", "完成", "成功", "失败", "签到未成功")):
        failure_marker = any(word in stripped for word in (
            "失败", "未成功", "未达成", "未确认", "未完成", "异常", "错误", "无法", "失效", "超时",
        ))
        if failure_marker:
            return True
        if "成功" in stripped or "签到成功" in stripped:
            return True
        return True
    return False


def _traceback_output_markers(line: str) -> tuple[bool, bool, bool]:
    stripped = line.strip()
    low = stripped.lower()
    failure = any(word in stripped for word in (
        "失败", "未成功", "未达成", "未确认", "未完成", "异常", "错误", "无法", "失效", "超时",
    ))
    success = (stripped.startswith(("✅", "🎉"))
               or "成功" in stripped or "签到成功" in stripped
               or any(word in stripped for word in ("已兑", "已领", "已签", "兑换成功", "领取成功"))
               or re.search(r"\b(?:success|succeeded)\b", low) is not None)
    boundary = (
        not stripped
        or stripped.startswith(("【账号", "[1/1]", "[2/2]", "[账号", "❌", "⚠️", "ℹ️"))
        or stripped.startswith(("后置", "前置", "账号", "用户", "状态", "最终", "汇总",
                                "Balance:", "Points:", "Assets:", "Progress:",
                                "Reward:", "Rewards:", "Result:", "Summary:",
                                "User:", "Account:", "Status:"))
        or low == "authentication failed"
        or failure
    )
    return boundary, failure, success


_ACCOUNT_HEADING = re.compile(r"^\[\d+/\d+\]")


def _post_traceback_output(lines: list[str], scan: int, end: int) -> list[str]:
    """Preserve explicit task records while excluding exception-message continuations."""
    preserved: list[str] = []
    account_boundary_seen = False
    while scan < end:
        stripped = lines[scan].strip()
        if not stripped:
            scan += 1
            continue

        _, failure, success = _traceback_output_markers(stripped)
        account_heading = bool(_ACCOUNT_HEADING.match(stripped)) or bool(re.match(r"^👤", stripped)) or bool(re.match(r"^【[^】]*(?:账号|用户)", stripped))
        if account_heading:
            account_boundary_seen = True
            if success and not failure:
                scan += 1
                continue
            preserved.append(stripped)
            scan += 1
            continue
        if stripped.startswith("❌"):
            preserved.append(stripped)
            scan += 1
            continue
        if failure:
            preserved.append(stripped)
            scan += 1
            continue
        if success:
            if account_boundary_seen:
                preserved.append(stripped)
            scan += 1
            continue
        if stripped.startswith(("【", "•", "⚠️", "ℹ️", "▶️", "🎉")):
            if failure or account_boundary_seen or not success:
                preserved.append(stripped)
            scan += 1
            continue
        if stripped.lower() == "authentication failed":
            preserved.append(stripped)
            account_boundary_seen = True
            scan += 1
            continue
        if stripped.startswith(("Balance:", "Points:", "Assets:", "Progress:",
                                "Reward:", "Rewards:", "Result:", "Summary:",
                                "User:", "Account:", "Status:", "后置", "前置")):
            preserved.append(stripped)
            scan += 1
            continue
        if "=" in stripped and stripped.lower().startswith(("balance=", "points=", "assets=", "progress=",
                                                              "reward=", "rewards=", "result=", "summary=",
                                                              "user=", "account=", "status=", "后置=")):
            preserved.append(stripped)
            scan += 1
            continue
        if stripped.startswith(("账号", "用户", "状态", "最终", "汇总", "积分", "余额", "奖励",
                                "等级", "资产", "收益", "兑换", "处理", "完成", "失败",
                                "签到未成功", "签到失败")):
            preserved.append(stripped)
            account_boundary_seen = True
            scan += 1
            continue
        scan += 1
    return preserved


def _strip_traceback_block(lines: list[str], header: int, end: int, candidate: Optional[int], crashed: bool = True) -> list[str]:
    """Return only normal task output lines from one traceback block."""
    del crashed
    scan = candidate + 1 if candidate is not None else header + 1
    return _post_traceback_output(lines, scan, end)


def collapse_tracebacks(text: str, crashed: bool = True) -> str:
    """Collapse traceback blocks while preserving normal output outside them."""
    lines = text.splitlines()
    headers = [i for i, line in enumerate(lines) if _traceback_line(line)]

    if crashed:
        if headers:
            out = lines[:headers[0]]
            final_exc = "ScriptError"

            for block_index, header in enumerate(headers):
                block_end = headers[block_index + 1] if block_index + 1 < len(headers) else len(lines)
                exc, candidate = _runtime_exception_at(lines, header)
                if exc:
                    final_exc = exc
                elif block_index + 1 == len(headers):
                    final_exc = "ScriptError"

                out.extend(_strip_traceback_block(lines, header, block_end, candidate, crashed=True))

            out.append(_CRASH_LINE.format(exc=final_exc))
            return "\n".join(out).rstrip()

        for index, line in enumerate(lines):
            if not _SYNTAX_HEAD.match(line):
                continue
            tail = "\n".join(lines[index:index + 12])
            match = _SYNTAX_EXCEPTION_LINE.search(tail)
            if match:
                out = lines[:index] + ["❌ 脚本异常退出（SyntaxError）"]
                terminator = None
                for pos in range(index, len(lines)):
                    if _SYNTAX_EXCEPTION_LINE.search(lines[pos]):
                        terminator = pos
                        break
                scan = terminator + 1 if terminator is not None else index + 12
                out.extend(_post_traceback_output(lines, scan, len(lines)))
                return "\n".join(out).rstrip()
        return text

    out: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]

        if _traceback_line(line):
            first_header = index
            exc, candidate = _runtime_exception_at(lines, first_header)
            block_end = next(
                (pos for pos in range(first_header + 1, len(lines))
                 if _traceback_line(lines[pos])),
                len(lines),
            )

            chain_headers = [first_header]
            chain_candidates = [candidate]
            chain_ends = [block_end]
            current_header = first_header
            current_candidate = candidate
            current_end = block_end
            while current_end < len(lines):
                between = "\n".join(lines[current_candidate + 1:current_end]) if current_candidate is not None else ""
                if not any(separator in between for separator in _CHAIN_SEPARATORS):
                    break
                chain_exc, next_candidate = _runtime_exception_at(lines, current_end)
                if not chain_exc:
                    break
                exc = chain_exc
                current_header = current_end
                current_candidate = next_candidate
                current_end = next(
                    (pos for pos in range(current_header + 1, len(lines))
                     if _traceback_line(lines[pos])),
                    len(lines),
                )
                chain_headers.append(current_header)
                chain_candidates.append(current_candidate)
                chain_ends.append(current_end)

            out.append(f"ℹ️ 脚本内部状态（{_safe_status_exception_label(exc or 'ScriptError')}）")
            for header, chain_candidate, chain_end in zip(chain_headers, chain_candidates, chain_ends):
                out.extend(_strip_traceback_block(lines, header, chain_end, chain_candidate, crashed=False))

            index = chain_ends[-1]
            continue

        if _SYNTAX_HEAD.match(line):
            tail = "\n".join(lines[index:index + 12])
            match = _SYNTAX_EXCEPTION_LINE.search(tail)
            if match:
                out.append("ℹ️ 脚本内部状态（SyntaxError）")
                terminator = None
                for scan in range(index, min(index + 12, len(lines))):
                    if _SYNTAX_EXCEPTION_LINE.search(lines[scan]):
                        terminator = scan
                        break
                scan = (terminator + 1) if terminator is not None else (index + 1)
                out.extend(_post_traceback_output(lines, scan, len(lines)))
                index = len(lines)
                continue

        out.append(line)
        index += 1

    return "\n".join(out).rstrip()


def sanitize_task_output(text: str, crashed: bool = True) -> str:
    """Make a task's raw output safe to store: no traceback, no bare PII."""
    return redact_pii(collapse_tracebacks(text or "", crashed=crashed))


_RESULT_DATE_MARK = re.compile(r"^\[sched\] result_date=(\d{4}-\d{2}-\d{2})\s*$", re.M)


def result_date_from_output(text: str) -> Optional[str]:
    """Return the first parseable local date claimed by a task, or None."""
    for match in _RESULT_DATE_MARK.finditer(text or ""):
        try:
            return dt.datetime.strptime(match.group(1), "%Y-%m-%d").strftime("%Y-%m-%d")
        except ValueError:
            continue
    return None


def resolve_result_date(output: str, start_date: str) -> tuple[str, str]:
    """Resolve a sched marker to the start date or the next day only."""
    clean = _RESULT_DATE_MARK.sub("", output).rstrip()
    try:
        start_dt = dt.datetime.strptime(start_date, "%Y-%m-%d")
    except ValueError:
        return clean, start_date

    for match in _RESULT_DATE_MARK.finditer(output):
        try:
            claimed_dt = dt.datetime.strptime(match.group(1), "%Y-%m-%d")
        except ValueError:
            continue
        delta_days = (claimed_dt - start_dt).days
        if 0 <= delta_days <= 1:
            return clean, claimed_dt.strftime("%Y-%m-%d")
    return clean, start_date


def get_task_title(path: Path) -> str:
    """提取脚本中的 # new Env("站点名称") 注释。"""
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
        m = re.search(r'#\s*new\s+Env\(["\'](.+?)["\']\)', content)
        if m:
            return m.group(1).strip()
    except Exception:
        pass
    return path.stem


def main() -> None:
    if len(sys.argv) < 2:
        print("❌ 用法: python3 scripts/run_task.py <script_name_or_path>")
        sys.exit(1)

    target_raw = sys.argv[1].strip()
    target_path = Path(target_raw)
    if not target_path.is_absolute():
        if (BASE_DIR / target_path).exists():
            target_path = BASE_DIR / target_path
        elif (ROOT_DIR / target_path).exists():
            target_path = ROOT_DIR / target_path
        elif (BASE_DIR / f"{target_raw}.py").exists():
            target_path = BASE_DIR / f"{target_raw}.py"

    if not target_path.exists():
        print(f"❌ 目标脚本不存在: {target_raw}")
        sys.exit(1)

    try:
        if os.getenv("TASK_TIMEOUT"):
            timeout = int(os.getenv("TASK_TIMEOUT"))
        else:
            try:
                from task_registry import TASKS
                script_key = target_path.stem
                reg_task = TASKS.get(script_key) or next(
                    (t for t in TASKS.values() if t.get("script") == target_path.name),
                    None,
                )
                timeout = int(reg_task.get("timeout", 300)) if reg_task else 300
            except Exception:
                timeout = 300
    except ValueError:
        timeout = 300
        print("⚠️ TASK_TIMEOUT 格式不正确，已回退默认 300 秒")
    out_dir = Path(os.getenv("TASK_OUTPUT_DIR", ".task_results"))
    out_dir.mkdir(parents=True, exist_ok=True)

    # 多账号矩阵：允许覆盖结果文件名，避免同一脚本的多个账号结果互相覆盖。
    # 仅影响落盘文件名；结果 JSON 内的 script 字段仍用真实脚本名（保证邮件卡片标题正确）。
    result_name = os.getenv("TASK_RESULT_NAME") or f"{target_path.stem}.json"
    if not result_name.endswith(".json"):
        result_name += ".json"

    # 任务标题：orchestrator 可经 TASK_TITLE 注入实例化名称（同脚本多实例，
    # 如 ModelScope 国内站/国际站），缺省回退脚本 # new Env 注释
    task_name = (os.getenv("TASK_TITLE") or "").strip() or get_task_title(target_path)
    print(f"▶️ 开始执行任务: {task_name} ({target_path.name})")

    start_time = time.monotonic()
    timestamp = int(time.time())
    tz = dt.timezone(dt.timedelta(hours=8))
    today_bj = dt.datetime.now(tz).strftime("%Y-%m-%d")

    ok = False
    output = ""
    try:
        # 独立进程组：超时可整组击杀。只杀直接子进程时，继承 stdout 管道的孙进程
        # （如浏览器子进程）不退出会让 communicate 迟迟拿不到 EOF，
        # 实际挂到 job 级超时才死
        proc_env = os.environ.copy()
        proc_env["PYTHONUNBUFFERED"] = "1"
        proc = subprocess.Popen(
            [sys.executable, "-u", str(target_path)],
            cwd=str(ROOT_DIR),
            env=proc_env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            stdout_data, _ = proc.communicate(timeout=timeout)
            elapsed = time.monotonic() - start_time
            output = (stdout_data or "").strip()
            ok = proc.returncode == 0
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            try:
                stdout_data, _ = proc.communicate(timeout=10)
            except Exception:
                stdout_data = ""
            elapsed = time.monotonic() - start_time
            output = f"任务超时（>{timeout}s）\n{(stdout_data or '').strip()}".strip()
            ok = False
    except Exception as exc:
        elapsed = time.monotonic() - start_time
        output = f"执行异常: {exc}"
        ok = False

    output = sanitize_task_output(output, crashed=not ok)
    claimed = result_date_from_output(output)
    output, resolved_date = resolve_result_date(output, today_bj)
    if claimed and resolved_date != today_bj:
        print(f"ℹ️ 本次结果归属 {resolved_date}（运行开始于 {today_bj}）")
    today_bj = resolved_date
    if not ok and not any(line.lstrip().startswith("❌") for line in output.splitlines()):
        if output:
            output = f"❌ 脚本未能完成\n{output}".strip()
        else:
            output = "❌ 脚本未能完成（没有输出失败原因）"
    if output:
        print(output)

    # 构造标准结果字典
    result_dict = {
        "ok": ok,
        "script": target_path.name,
        "name": task_name,
        "output": output,
        "elapsed": round(elapsed, 2),
        "date": today_bj,
        "timestamp": timestamp,
    }

    result_file = out_dir / result_name
    try:
        result_file.write_text(json.dumps(result_dict, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"💾 任务结果已写入: {result_file} (ok={ok}, elapsed={elapsed:.1f}s)")
    except Exception as exc:
        # 结果写不出时该任务会在每日报告里「缺席」而非标红——降级写系统临时目录并显式报错
        fallback = Path(tempfile.gettempdir()) / result_name
        try:
            fallback.write_text(json.dumps(result_dict, ensure_ascii=False, indent=2), encoding="utf-8")
            print(f"❌ 结果写入 {result_file} 失败（{exc}），已降级写入 {fallback}")
        except Exception as exc2:
            print(f"❌ 结果写入彻底失败: {exc} / {exc2}")

    # 直写 Upstash Redis 数据库（免依赖 GitHub Actions artifact 跨 run 传输）
    try:
        url = os.getenv("UPSTASH_REDIS_REST_URL", "")
        token = os.getenv("UPSTASH_REDIS_REST_TOKEN", "")
        if url and token:
            prefix = os.getenv("CAT_CHECKIN_REDIS_PREFIX", "cat_checkin:").rstrip(":")
            raw_key = f"{prefix}:raw:{today_bj}"
            res_json = json.dumps(result_dict, ensure_ascii=False, separators=(",", ":"))
            # 写入当日本日任务结果 Hash 并设置 14 天 TTL
            ok_redis, detail = upstash_redis_pipeline([
                ["HSET", raw_key, result_name, res_json],
                ["EXPIRE", raw_key, 1209600],
            ])
            if ok_redis:
                print(f"📡 任务结果已同步 → Upstash Redis ({raw_key}[{result_name}])")
            else:
                print(f"⚠️ Upstash Redis 同步失败: {detail}")
    except Exception as exc:
        print(f"ℹ️ Upstash Redis 暂存未写入: {exc}")

    if not ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
