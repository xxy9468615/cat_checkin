#!/usr/bin/env python3
# new Env("Daily Unified Orchestrator")
"""Inline daily check-in orchestrator with automatic catch-up and circuit breaking."""
from __future__ import annotations

import argparse
import heapq
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import time
import unicodedata
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait as wait_futures
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from common import BJT, upstash_redis_command
from alert_levels import detect_unconfigured
from discord_notify import notify_task_result, notify_unconfigured
from task_registry import TASKS, campaign_active, resolve_execution_queue
from circuit_breaker import (
    _CB_READ_FAILED,
    is_task_suspended,
    load_circuit_state,
    maybe_auto_resume,
    reconcile_constant_task_suspensions,
    record_task_outcome,
    resume_task,
    resume_all_tasks,
    save_suspended_result_record,
    MAX_DAILY_ATTEMPTS,
)

TRAVEL_EVENT_RE = re.compile(r"TRAVEL_EVENT\s+state=(\w+)\s+arrive_at=(\d+)")


def _print_task_output(tid: str, out: str) -> None:
    """Display child diagnostics without allowing log or workflow-command injection."""
    def escape_controls(text: str) -> str:
        return "".join(
            json.dumps(char)[1:-1]
            if unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"} else char
            for char in text
        )

    # Commands may be recognized even after a line prefix. Use a fresh token
    # generated after capture so a remote response cannot predict the resume command.
    token = secrets.token_hex(32) if os.getenv("GITHUB_ACTIONS") == "true" else None
    if token:
        print(f"::stop-commands::{token}", flush=True)
    try:
        for line in out.split("\n"):
            print(f"[{escape_controls(tid)}] | {escape_controls(line)}")
    finally:
        if token:
            print(f"::{token}::", flush=True)


def _merge_result(prev: Any, ok: bool, unconf: bool, suspended: bool = False) -> Any:
    if prev is True or ok is True:
        return True
    if suspended:
        return "suspended"
    cur: Any = "unconfigured" if unconf else ok
    if prev is None:
        return cur
    if prev == "suspended":
        return "suspended"
    if prev is False or cur is False:
        return False
    return "unconfigured"


def bjt_now() -> datetime:
    return datetime.now(BJT)


def _hm_today_ts(hm: str) -> float:
    h, m = (int(x) for x in hm.split(":"))
    return bjt_now().replace(hour=h, minute=m, second=0, microsecond=0).timestamp()


def _fmt_bjt(ts: float) -> str:
    return datetime.fromtimestamp(ts, BJT).strftime("%H:%M:%S")


def _get_today_successful_tasks() -> Set[str]:
    """获取今日已成功执行的任务 ID 集合（通过 Redis 与本地结果目录双通道校验）。"""
    today = bjt_now().strftime("%Y-%m-%d")
    succeeded_tasks: Set[str] = set()
    result_to_id = {cfg["result"]: tid for tid, cfg in TASKS.items()}

    prefix = os.getenv("CAT_CHECKIN_REDIS_PREFIX", "cat_checkin:").rstrip(":")
    raw_key = f"{prefix}:raw:{today}"
    try:
        ok, res = upstash_redis_command(["HGETALL", raw_key])
        if ok and isinstance(res, dict):
            raw_hash = res.get("result")
            field_map = {}
            if isinstance(raw_hash, dict):
                field_map = raw_hash
            elif isinstance(raw_hash, list):
                for i in range(0, len(raw_hash), 2):
                    if i + 1 < len(raw_hash):
                        field_map[str(raw_hash[i])] = raw_hash[i + 1]
            for field, val in field_map.items():
                if field in result_to_id:
                    try:
                        data = json.loads(val) if isinstance(val, str) else val
                        if isinstance(data, dict) and data.get("ok") is True and data.get("date") == today:
                            succeeded_tasks.add(result_to_id[field])
                    except Exception:
                        pass
    except Exception as exc:
        # Redis 不可用时成功集合将缺失，任务可能被重复执行——必须留痕
        print(f"WARN: 今日已成功任务集合 Redis 读取失败（{raw_key}）: {exc}", file=sys.stderr)

    out_dir = Path(os.getenv("TASK_OUTPUT_DIR", ".task_results"))
    if out_dir.exists() and out_dir.is_dir():
        for res_file, tid in result_to_id.items():
            fpath = out_dir / res_file
            if fpath.exists():
                try:
                    data = json.loads(fpath.read_text(encoding="utf-8"))
                    if isinstance(data, dict) and data.get("ok") is True and data.get("date") == today:
                        succeeded_tasks.add(tid)
                except Exception as exc:
                    print(f"WARN: 本地结果文件解析失败，{tid} 可能被重复执行: {fpath} ({exc})", file=sys.stderr)

    return succeeded_tasks


def build_task_env(cfg: Dict[str, Any]) -> Dict[str, str]:
    env = os.environ.copy()
    env.setdefault("TZ", "Asia/Shanghai")
    env.setdefault("TASK_OUTPUT_DIR", ".task_results")
    env["TASK_TIMEOUT"] = str(cfg["timeout"])
    env["PYTHONUNBUFFERED"] = "1"
    if cfg.get("account"):
        n = str(cfg["account"])
        cookie = os.getenv(f"WORKBUDDY_COOKIE_{n}", "") or (os.getenv("WORKBUDDY_COOKIE", "") if n == "1" else "")
        refresh = os.getenv(f"WORKBUDDY_REFRESH_TOKEN_{n}", "") or (os.getenv("WORKBUDDY_REFRESH_TOKEN", "") if n == "1" else "")
        if not cookie and not refresh:
            raise RuntimeError(
                f"workbuddy 账号 {n} 缺少 WORKBUDDY_COOKIE_{n}/WORKBUDDY_REFRESH_TOKEN_{n}，拒绝继承其他账号凭据"
            )
        for k in list(env.keys()):
            if re.match(r"^(QL_)?WORKBUDDY_(COOKIE|REFRESH_TOKEN)(_\d+)?$", k, re.I):
                del env[k]
        env["WORKBUDDY_COOKIE"] = cookie
        env["WORKBUDDY_COOKIE_1"] = cookie
        env["WORKBUDDY_REFRESH_TOKEN"] = refresh
        env["WORKBUDDY_REFRESH_TOKEN_1"] = refresh
        env["WORKBUDDY_ACCOUNT_IDX"] = n
        env["WORKBUDDY_WAIT_TRAVEL"] = "true"
    for k, v in (cfg.get("env") or {}).items():
        env[str(k)] = str(v)
    env["TASK_ID"] = cfg["id"]
    if cfg.get("result"):
        env["TASK_RESULT_NAME"] = cfg["result"]
    if cfg.get("name"):
        env["TASK_TITLE"] = cfg["name"]
    return env


def _cooldown_due_at(cfg: Dict[str, Any]) -> Optional[float]:
    """滚动冷却型任务的下次到期时刻（epoch）；无 sched 元数据/无状态 → None（视为已到期）。

    状态读取独立键 cat_checkin:state:rolling:<task_id>（与写入方
    telecom._jindou_schedule_next_run 对应）。不得复用 notify 状态键——
    orchestrator 的 notify 状态同步会整键覆盖该键，抹掉 last_credit_ts，
    导致 rolling 冷却静默失效（2026-11-05 复盘）。"""
    sched = cfg.get("sched") or {}
    if sched.get("type") != "rolling":
        return None
    period_h = float(sched.get("period_h") or 24)
    task_id = cfg["id"]
    prefix = os.getenv("CAT_CHECKIN_REDIS_PREFIX", "cat_checkin:").rstrip(":")
    try:
        from common import load_kv_state
        # rolling 冷却是整份替换型时间戳：本地新写入不得被远端旧值覆盖
        # （Redis SET 失败时远端仍是上一场时间戳，默认合并会让冷却静默失效，
        # 任务每 30 分钟被心跳反复拉起直至熔断——PR #34 终局自审指认）
        state = load_kv_state(f"{prefix}:state:rolling:{task_id}",
                              f".rolling_state_{task_id}.json", local_authoritative=True)
        try:
            ts = float(state.get("last_credit_ts") or 0)
        except (TypeError, ValueError):
            ts = 0.0
        if ts <= 0:
            # 一次性兼容（只读，不回写，下次任务运行自然落新键）：旧实现把
            # last_credit_ts 与 notify 状态共键，会被 notify 同步整键覆盖——
            # 仅当任务进程在「排程写入」与「notify 同步」之间崩溃时旧键才残留
            # 有效时间戳，此时读出以避免升级后错过一次已排定的窗口。
            legacy = load_kv_state(f"{prefix}:state:notify:{task_id}", f".notify_state_{task_id}.json")
            try:
                ts = float(legacy.get("last_credit_ts") or 0)
            except (TypeError, ValueError):
                ts = 0.0
    except Exception:
        return None
    if ts <= 0:
        return None
    return ts + period_h * 3600


def run_task_subprocess(cfg: Dict[str, Any]) -> Tuple[bool, str]:
    cap = cfg["timeout"] + 120
    try:
        env = build_task_env(cfg)
        cmd = [sys.executable, "-u", str(BASE_DIR / "run_task.py"), cfg["script"]]
        proc = subprocess.Popen(
            cmd,
            cwd=str(ROOT_DIR),
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except Exception as exc:
        return False, f"failed to spawn: {exc}"
    try:
        out, _ = proc.communicate(timeout=cap)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        try:
            out, _ = proc.communicate(timeout=10)
        except Exception:
            out = ""
        out = f"[orchestrator kill >{cap}s]\n{(out or '')}"
    return proc.returncode == 0, (out or "").strip()


class Orchestrator:
    def __init__(self) -> None:
        # 2026-09-06 运行模型改造后不再有进程内硬截止时间：
        # 重试/回程均跨 run 延时接力，orchestrator 只处理当下到期的事件
        self.heap: List[Tuple[float, int, str, Optional[Dict[str, Any]]]] = []
        self.seq = 0
        self.results: Dict[str, Any] = {}
        self.executor = ThreadPoolExecutor(max_workers=int(os.getenv("BATCH_PARALLEL", "4")))
        self.futures: Dict[Future, Tuple[str, Optional[Dict[str, Any]]]] = {}

    def push(self, fire_at: float, kind: str, cfg: Optional[Dict[str, Any]] = None) -> None:
        heapq.heappush(self.heap, (fire_at, self.seq, kind, cfg))
        self.seq += 1

    def _label(self, kind: str, cfg: Optional[Dict[str, Any]]) -> str:
        return cfg["id"] if cfg else kind

    def _submit(self, kind: str, cfg: Optional[Dict[str, Any]]) -> None:
        fut = self.executor.submit(run_task_subprocess, cfg or {})
        self.futures[fut] = (kind, cfg)

    def _on_task_done(self, cfg: Dict[str, Any], ok: bool, out: str) -> None:
        tid = cfg["id"]
        unconf = (not ok) and bool(detect_unconfigured(out or ""))
        suspended = False
        circuit_info = {}
        if not unconf:
            try:
                circuit_info, newly_tripped = record_task_outcome(tid, ok=ok, output=out or "")
                # 权威写入未确认时 record_task_outcome 附 _CB_READ_FAILED：
                # 内存态虽为 suspended 但远端未落盘，不得据此标 SUSPENDED
                # （PR #34 终局自审：下游按 status 判定会绕过 tripped 防线）
                suspended = (bool(circuit_info.get("status") == "suspended")
                             and not circuit_info.get(_CB_READ_FAILED))
            except Exception as exc:
                print(f"WARN: circuit breaker 状态记录异常: {exc}", file=sys.stderr)

        prev = self.results.get(tid)
        self.results[tid] = _merge_result(prev, ok, unconf, suspended=suspended)
        tag = "OK" if ok else ("SKIP" if unconf else ("SUSPENDED" if suspended else "FAIL"))
        print(f"\n{'='*60}\n[{tag}] [{tid}] done (ok={ok})\n{'-'*60}")
        if out:
            _print_task_output(tid, out)
        print(f"{'='*60}")
        if unconf:
            print(f"  ⚪ 凭据未配置，按跳过处理")
        elif suspended:
            print(f"  🛑 任务已达 {MAX_DAILY_ATTEMPTS} 次重试上限，触发熔断停用！等待人工修复后上线")
        elif not ok and circuit_info.get(_CB_READ_FAILED):
            print("  ⚠️ 重试状态未能保存，本次运行没有排定后续重试")
        elif not ok:
            next_retry_at = circuit_info.get("next_retry_at")
            attempts = circuit_info.get("attempts", 1)
            if next_retry_at:
                print(f"  🔁 [分时段重试] [{tid}] 第 {attempts+1}/{MAX_DAILY_ATTEMPTS} 次重试安排在 {_fmt_bjt(next_retry_at)}")

        try:
            if unconf:
                notify_unconfigured(
                    task_id=tid,
                    name=cfg.get("name") or tid,
                    script=cfg.get("script") or "",
                    output=out or "",
                )
            else:
                notify_task_result(
                    task_id=tid,
                    name=cfg.get("name") or tid,
                    script=cfg.get("script") or "",
                    ok=ok,
                    output=out or "",
                )
        except Exception as exc:
            print(f"WARN: Discord 失败提醒推送失败: {exc}", file=sys.stderr)

        for _m in TRAVEL_EVENT_RE.findall(out or "")[-1:]:
            print(f"  -> travel event {_m[0]} (内联模式仅记录此事件，无自动回访；自动领奖走 QStash workbuddy_travel_claim 接力)")

    def run(self) -> int:
        due_only = os.getenv("DUE_ONLY", "0").lower() in {"1", "true", "yes"}
        while self.heap or self.futures:
            now = time.time()
            while self.heap and self.heap[0][0] <= now:
                fire, _, kind, cfg = heapq.heappop(self.heap)
                if cfg:
                    tid = cfg["id"]
                    if is_task_suspended(tid):
                        print(f"🛑 [CIRCUIT_BREAKER] 任务 [{tid}] 已熔断停用，跳过执行")
                        save_suspended_result_record(tid, "已熔断停用，跳过执行")
                        self.results[tid] = "suspended"
                        continue
                if due_only and cfg:
                    due_at = _cooldown_due_at(cfg)
                    if due_at and due_at > now:
                        print(f"[heartbeat] [{cfg['id']}] 冷却中，跳过（{_fmt_bjt(due_at)} BJT 到期）")
                        continue
                self._submit(kind, cfg)
            if not self.heap and not self.futures:
                break
            if self.futures:
                timeout = max(0.0, self.heap[0][0] - time.time()) if self.heap else None
                done, _ = wait_futures(list(self.futures), timeout=timeout, return_when=FIRST_COMPLETED)
            else:
                top = self.heap[0][0]
                time.sleep(min(max(0.1, top - time.time()), 60.0))
                continue
            for fut in done:
                kind, cfg = self.futures.pop(fut)
                try:
                    ok, out = fut.result()
                except Exception as exc:
                    ok, out = False, f"orchestrator error: {exc}"
                if cfg:
                    self._on_task_done(cfg, ok, out)

        print(f"\n{'#'*60}\nOrchestrator done: {len(self.results)} task instances")
        failed = [k for k, v in self.results.items() if v is False]
        skipped = [k for k, v in self.results.items() if v == "unconfigured"]
        suspended = [k for k, v in self.results.items() if v == "suspended"]
        for tid, res in self.results.items():
            mark = "OK" if res is True else ("SKIP(未配置)" if res == "unconfigured" else ("SUSPENDED(已熔断)" if res == "suspended" else "FAIL"))
            print(f"  {mark} {tid}")
        if skipped:
            print(f"skipped (credentials not configured): {', '.join(skipped)}")
        if suspended:
            print(f"suspended (circuit broken, 8-attempt limit reached): {', '.join(suspended)}")
        if failed:
            print(f"failed: {', '.join(failed)}")
            return 1
        return 0


def build_default_timeline(orch: Orchestrator) -> None:
    now = time.time()
    due_ids = plan_due_tasks("")
    due_set = set(due_ids)
    for tid in due_ids:
        orch.push(now, "task", TASKS[tid])

    # 熔断停用任务同样入队：plan_due_tasks 会把它们过滤掉，若不入队则日报
    # 因缺少今日结果而误报「⏳ 待执行」，掩盖真实原因（已熔断，等待人工上线）。
    # 入队后由 run() 的 suspended 分支写入「🛑 已熔断停用」结果记录。
    successful_today = _get_today_successful_tasks()
    suspended_ids = [
        tid for tid in TASKS
        if tid not in due_set and tid not in successful_today and is_task_suspended(tid)
    ]
    for tid in suspended_ids:
        orch.push(now, "task", TASKS[tid])

    print(f"Due tasks ({len(due_ids)}): {', '.join(due_ids)}")
    if suspended_ids:
        print(f"Suspended tasks ({len(suspended_ids)}): {', '.join(suspended_ids)}")


def build_explicit_timeline(orch: Orchestrator, raw: str) -> None:
    queue = resolve_execution_queue(input_tasks=raw)
    now = time.time()
    ids = []
    for cfg in queue:
        orch.push(now, "task", cfg)
        ids.append(cfg["id"])
    print(f"Explicit tasks: {', '.join(ids)}")


def _suspended_after_auto_resume(tid: str) -> bool:
    """Credential-changed auto-resume gate used by plan_due_tasks.

    A suspended task whose credentials changed since the trip is resumed
    and treated as active; manual suspensions and unchanged credentials
    stay suspended. Read/comparison failures keep the task suspended."""
    if is_task_suspended(tid) and maybe_auto_resume(tid):
        print(f"🛡️ [CIRCUIT_BREAKER] 任务 [{tid}] 凭据已更新，自动恢复上线")
        return False
    return is_task_suspended(tid)


def plan_due_tasks(raw_tasks: str = "", due_only: bool = False) -> List[str]:
    """评估当前时刻会立即执行的任务集（--plan 模式，不启动任何子进程）。

    1. 若显式指定 raw_tasks：
       按照指定的任务队列匹配。
       若 due_only=True（显式心跳过滤），则对 rolling 任务做冷却判断；
       若 due_only=False，候选任务中非熔断任务全部执行。
    2. 若未指定 raw_tasks（日常调度 / 心跳兜底 / 漏跑自愈）：
       全量巡检 TASKS 全部注册任务：
       - 熔断停用 (suspended) -> 跳过；
       - 今日已成功 (ok=True) -> 跳过；
       - 冷却中的 rolling 任务 (due_at > now) -> 跳过；
       - 今日失败且处于退避等待期的任务 (next_retry_at > now) -> 跳过；
       其余所有今日未完成、遗漏未执行或到期重试的任务均判定为 DUE。
    """
    now = time.time()
    today = bjt_now().strftime("%Y-%m-%d")
    bjt_hour = bjt_now().hour

    if raw_tasks.strip():
        if raw_tasks.strip().lower() in ("none", "null", "nil", "empty", "[]"):
            return []
        cfgs = resolve_execution_queue(input_tasks=raw_tasks)
        # "all" is the morning-batch entrypoint (checkin_morning dispatch / GitHub
        # `0 23 * * *` cron): it must behave like the status-driven sweep, otherwise
        # a re-dispatch (e.g. QStash firing while the GitHub cron run is still
        # executing) would re-run tasks already completed today. Explicit single
        # task selections (retry lists, workflow_dispatch -f tasks=foo) keep the
        # unconditional semantics: the operator named them on purpose.
        sweep_all = raw_tasks.strip().lower() in ("all", "full", "all_tasks", "morning")
        successful_today = _get_today_successful_tasks() if sweep_all else set()
        due: List[str] = []
        for cfg in cfgs:
            tid = cfg["id"]
            if _suspended_after_auto_resume(tid):
                continue
            # Expired campaign (registry end_day passed): skip even on explicit
            # selection -- the window is over, never fire network calls for it.
            if not campaign_active(cfg, today):
                continue
            # rolling tasks must bypass the "already succeeded today" filter:
            # success belongs to the previous session, the next window still
            # needs its own precheck (same rule as the status-driven sweep).
            is_rolling = (cfg.get("sched") or {}).get("type") == "rolling"
            if sweep_all and tid in successful_today and not is_rolling:
                continue
            if due_only:
                due_at = _cooldown_due_at(cfg)
                if due_at and due_at > now:
                    continue
            elif sweep_all and is_rolling:
                # Full sweep (morning dispatch) also honours the rolling cooldown:
                # telecom-exchange must not be pulled outside its 23:30/00:00
                # burst window, where wait_for_window is a no-op and the exchange
                # would fire against the server without any cooldown protection.
                due_at = _cooldown_due_at(cfg)
                if due_at and due_at > now:
                    continue
            due.append(tid)
        return due

    successful_today = _get_today_successful_tasks()
    due = []
    for tid, cfg in TASKS.items():
        if _suspended_after_auto_resume(tid):
            continue
        # Expired campaign: out of the due set entirely (status sweep must not
        # keep resurrecting a finished activity every heartbeat).
        if not campaign_active(cfg, today):
            continue
        is_rolling = (cfg.get("sched") or {}).get("type") == "rolling"
        # rolling 任务的「今日已成功」去重必须让位于自排程到期：白天终局
        # （售罄/限兑/成功）写 ok=True 后，当晚 23:30 的次日 0 点场预检仍须
        # 拉起——成功日期属于上一场次，不代表下一场次已完成（PR #34 评审）。
        # 冷却未到期时仍由下方 due_at 检查拦截，不会重复执行。
        if tid in successful_today and not is_rolling:
            continue
        due_at = _cooldown_due_at(cfg)
        if due_at and due_at > now:
            continue
        state = load_circuit_state(tid)
        attempted_today = str(state.get("attempt_date") or "") == today
        has_failed_today = attempted_today and int(state.get("attempts") or 0) > 0
        if has_failed_today and not is_rolling:
            # 退避梯子只管常规任务：rolling 任务的节奏由自排程 due_at 全权
            # 决定（上方已检查），框架退避不得把 23:30 预检推迟到梯子时刻
            next_retry = float(state.get("next_retry_at") or 0)
            if next_retry > now:
                continue
        # 夜间心跳守卫（独立判断，不挂在退避分支的 elif 上——否则「今天已尝试
        # 但不在退避期/退避已过」的常规任务会绕过守卫在凌晨被偷跑）。
        # 默认不提前执行今天的常规单日任务（避免夜间心跳偷跑主批次且抑制日报）；
        # 但若今天从未尝试且也未成功（跨日漏跑/断档，如 2026-12-02 全站断档），
        # 允许凌晨补救：其结果记为 today，successful_today 去重阻止 07:00 重复。
        if due_only and bjt_hour < 7 and not is_rolling:
            if attempted_today or tid in successful_today:
                continue
            # today 未尝试、也未成功 -> 跨日漏跑，放行补救
        due.append(tid)
    return due


def check_daily_report_needed(due_tasks: List[str]) -> bool:
    """评估今日是否需要发送或补发统一日报推送。"""
    today = bjt_now().strftime("%Y-%m-%d")
    prefix = os.getenv("CAT_CHECKIN_REDIS_PREFIX", "cat_checkin:").rstrip(":")
    marker_key = f"{prefix}:sent:{today}"
    try:
        ok, res = upstash_redis_command(["GET", marker_key])
        if ok and isinstance(res, dict):
            raw = res.get("result")
            if raw:
                data = json.loads(raw) if isinstance(raw, str) else raw
                if isinstance(data, dict) and data.get("date") == today:
                    return False  # 今日已发，无需再发
    except Exception as exc:
        # 幂等标记读取失败可能导致日报重复发送——留痕便于排查
        print(f"WARN: 日报已发标记读取失败（{marker_key}）: {exc}", file=sys.stderr)

    event_schedule = os.getenv("EVENT_SCHEDULE", "")
    event_action = os.getenv("EVENT_ACTION", "")
    input_tasks = os.getenv("INPUT_TASKS", "")
    now_hour = bjt_now().hour

    # 若今日尚未发送日报：
    # 1) 晨间主任务批次（0 23 * * * = 07:00 BJT）
    # 2) 手动/派发全量（action=checkin_morning / tasks=all）
    # 3) 白日（>=07:00 BJT）且今日任务已全量完成（due_tasks 为空），需补发早前心跳完成但未发的日报
    if event_schedule == "0 23 * * *" or event_action == "checkin_morning" or input_tasks == "all":
        return True
    if event_action == "checkin_health":
        return False
    if input_tasks.strip().lower() in {"none", "null", "nil", "empty", "[]"}:
        return False
    if now_hour >= 7 and not due_tasks:
        return True
    return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Daily Unified Orchestrator")
    parser.add_argument("--tasks", type=str, default="", help="comma-separated task list (explicit mode)")
    parser.add_argument("--reset-circuit", action="store_true", help="reset circuit breaker state and resume tasks")
    parser.add_argument("--reset-circuit-tasks", type=str, default="", help="comma-separated task list to resume from circuit breaker")
    parser.add_argument("--plan", action="store_true", help="evaluate the due task set and exit without executing anything (prints DUE_TASKS=<list|none>)")
    parser.add_argument("--due-only", action="store_true", help="plan mode: apply heartbeat DUE_ONLY filtering (rolling cooldown)")
    args = parser.parse_args()

    is_explicit = bool(args.tasks.strip())

    if args.reset_circuit or args.reset_circuit_tasks:
        target_tasks = [t.strip() for t in args.reset_circuit_tasks.split(",") if t.strip()]
        if target_tasks:
            for t in target_tasks:
                st = resume_task(t, reason="命令行显式指定恢复上线 (--reset-circuit-tasks)")
                if st.get(_CB_READ_FAILED):
                    print(f"⚠️ [CIRCUIT_BREAKER] 任务 [{t}] 恢复未确认（读取失败或写入未落盘），可能仍处停用")
                else:
                    print(f"🔄 [CIRCUIT_BREAKER] 任务 [{t}] 熔断状态已重置上线")
        elif args.reset_circuit:
            if is_explicit:
                for t in [t.strip() for t in args.tasks.split(",") if t.strip()]:
                    st = resume_task(t, reason="手动任务调度恢复上线 (--reset-circuit)")
                    if st.get(_CB_READ_FAILED):
                        print(f"⚠️ [CIRCUIT_BREAKER] 任务 [{t}] 恢复未确认（读取失败或写入未落盘），可能仍处停用")
                    else:
                        print(f"🔄 [CIRCUIT_BREAKER] 任务 [{t}] 熔断状态已重置上线")
            else:
                resumed = resume_all_tasks(reason="全局调度恢复上线 (--reset-circuit)")
                print(f"🔄 [CIRCUIT_BREAKER] 已重置上线 {len(resumed)} 个任务: "
                      f"{', '.join(resumed) if resumed else '无（无熔断任务或恢复未确认）'}")

    # 常驻任务（no_auto_suspend）自愈：旧规则留下的「8 次上限」停用状态必须先
    # 清掉，否则 rolling 自排程永远拉不起它——规则改了等于没改。只认自动熔断
    # 文案，人工 suspend 不动。放在 --reset-circuit 之后、调度计划之前。
    reconciled = reconcile_constant_task_suspensions()
    if reconciled:
        print(f"🛡️ [CIRCUIT_BREAKER] 常驻任务自动恢复上线: {', '.join(reconciled)}")

    if args.plan:
        due = plan_due_tasks(args.tasks, due_only=args.due_only)
        need_report = check_daily_report_needed(due)
        print(f"DUE_TASKS={','.join(due) if due else 'none'}")
        print(f"NEED_REPORT={'true' if need_report else 'false'}")
        sys.exit(0)

    print(f"Daily orchestrator start @ {bjt_now().strftime('%Y-%m-%d %H:%M:%S')} BJT")

    orch = Orchestrator()
    if is_explicit:
        build_explicit_timeline(orch, args.tasks)
    else:
        build_default_timeline(orch)
    sys.exit(orch.run())


if __name__ == "__main__":
    main()
