#!/usr/bin/env python3
# cron: 0 0 * * *
# new Env("统一任务注册表与调度队列")
"""统一任务注册表与调度队列管理器。

定义项目中全部签到任务的元数据（脚本、结果文件、超时、账号、调度标签），
作为统一执行引擎（checkin.yml）与统一报告（unified_report.py）
的唯一事实来源（Single Source of Truth）。

任务分三类（见 docs/05-conventions.md 规则 25 / docs/04-new-task-guide.md §9）：
  matrix  常态任务：无到期日，进入默认批次调度，长期保留。
  rolling 滚动任务：自排程（如 telecom-exchange 0 点抢兑），有窗口语义但非限时活动。
  campaign 限时活动：必须声明 campaign{start_day,end_day}，到期自动退出执行队列；
    下架只删本表条目 + 按 docs/04-new-task-guide.md §9 下架清单清理残留。
  常态/滚动任务误标 campaign 一律按校验失败处理（task_registry --check）。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional

# === 全量任务元数据注册表 ===
TASKS: Dict[str, Dict[str, Any]] = {
    # --- 常规矩阵站点（单 run 阶段 A 内联并发，BATCH_PARALLEL=4） ---
    "glados": {
        "id": "glados",
        "script": "glados.py",
        "name": "GLaDOS 签到兑换",
        "result": "glados.json",
        # 真浏览器签到（Turnstile）：启动 Chrome + 逐账号 new_context，留足余量
        "timeout": 480,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    "railgun": {
        "id": "railgun",
        "script": "railgun.py",
        # 只签到不兑换（2026-11 用户指令）：RAILGUN_AUTO_EXCHANGE 默认 false
        "name": "Railgun 签到",
        "result": "railgun.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    # --- 2Libra（2026-11-01 用户指令下线：脚本/解析器/工作流接线已随本次清理移除，
    #     恢复：从 git 历史恢复 scripts/2libra.py + 注册表条目 + checkin.yml 接线，
    #     GH Secret TWO_LIBRA_COOKIE_1 清理时保留未删）---
    "bianjie_ai": {
        "id": "bianjie_ai",
        "script": "bianjie_ai.py",
        "name": "边界 AI 签到",
        "result": "bianjie_ai.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    "dji": {
        "id": "dji",
        "script": "dji.py",
        "name": "DJI 大疆社区签到",
        "result": "dji.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    "monkeycode": {
        "id": "monkeycode",
        "script": "monkeycode.py",
        "name": "Monkeycode 签到",
        "result": "monkeycode.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    # --- moxing.vip（2026-11-01 用户指令下线：任务退役。脚本 moxing_vip.py 与
    #     report_fields 解析器保留；恢复时加回本表 + checkin.yml 环境变量段 +
    #     GH Secrets（MOXING_USERNAME/PASSWORD/UA，2026-11-01 清理时已保留未删））---
    "naixi_forum": {
        "id": "naixi_forum",
        "script": "naixi_forum.py",
        "name": "奶昔论坛签到",
        "result": "naixi_forum.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    "sophnet": {
        "id": "sophnet",
        "script": "sophnet.py",
        "name": "Sophnet 签到",
        "result": "sophnet.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    # --- Tencent CloudStudio（2026-10-11 退役：上游凭据 7 天短命、更新成本高，
    #     2026-09-22 熔断后停用至今；脚本 tencent_cloudstudio.py 保留，恢复时加回本表即可）---
    "ugnas_club": {
        "id": "ugnas_club",
        "script": "ugnas_club.py",
        "name": "绿联私有云 积分查询",
        "result": "ugnas_club.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    "ai_router": {
        "id": "ai_router",
        "script": "ai_router.py",
        "name": "AI-ROUTER 签到",
        "result": "ai_router.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    # --- AgentRouter（New API 面板，签到=登录；2026-08-21 SS 代理出口绕过 WAF 滑块后重新纳入晨间批次）---
    "agentrouter": {
        "id": "agentrouter",
        "script": "agentrouter.py",
        "name": "AgentRouter 签到",
        "result": "agentrouter.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    # --- 掘金社区（juejin.cn 签到、免费抽奖、沾喜气、矿石资产）---
    "juejin": {
        "id": "juejin",
        "script": "juejin.py",
        "name": "掘金社区 签到",
        "result": "juejin.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    # --- OPPO商城（hd.opposhop.cn 打卡签到与浏览任务；2026-10-11 曾因 HeyTap
    #     acIdAuthSession 7 天短命凭据退役，2026-11-01 逆向 App 端 TOKENSID
    #     长效令牌（约 30 天寿命）后恢复；2026-11-06 接入账户2、任务场次改为
    #     签到页 taskActivityInfo 动态发现、日签奖励口径修正为 2 积分/天、
    #     浏览任务补落地页驻留仿真与二次补领）---
    "oppo": {
        "id": "oppo",
        "script": "oppo.py",
        "name": "OPPO商城 签到",
        "result": "oppo.json",
        # 多账号（2 个）× 落地页驻留仿真（每账号驻留预算 60s + 任务阶段硬上限 90s）+ 账号间错峰
        "timeout": 420,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    # --- 腾讯 IMA（ima.qq.com 每日登录福利签到、满签奖励与算力资产；
    #     2026-11-02 逆向 H5 签到页接口接入：x-ima-cookie 根凭据（REFRESH-TOKEN，
    #     寿命以周/月计）每次运行现签约 2h 叶令牌 IMA-TOKEN，bkn=djb2(token) 本地推导）---
    "ima": {
        "id": "ima",
        "script": "ima.py",
        "name": "腾讯 IMA 签到",
        "result": "ima.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    # --- NodeSeek（nodeseek.com 每日随机/固定鸡腿签到，支持代理出口）---
    "nodeseek": {
        "id": "nodeseek",
        "script": "nodeseek.py",
        "name": "NodeSeek 签到",
        "result": "nodeseek.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    # --- 飞桨 AI Studio（aistudio.baidu.com 每日签到、积分与大模型 Token）---
    "aistudio": {
        "id": "aistudio",
        "script": "aistudio.py",
        "name": "飞桨 AI Studio 签到",
        "result": "aistudio.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    # --- 阿里云盘（alipan.com 每日签到、容量延期/扩容礼包与网盘空间）---
    "alipan": {
        "id": "alipan",
        "script": "alipan.py",
        "name": "阿里云盘 签到",
        "result": "alipan.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    # --- 什么值得买（smzdm.com 每日签到、积分金币提取与连签统计）---
    "smzdm": {
        "id": "smzdm",
        "script": "smzdm.py",
        "name": "什么值得买 签到",
        "result": "smzdm.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },

    # --- 天翼云盘（cloud.189.cn 每日签到、三次抽奖与容量统计，密码盲登）---
    "cloud189": {
        "id": "cloud189",
        "script": "cloud189.py",
        "name": "天翼云盘 签到",
        "result": "cloud189.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },
    # --- 吾爱破解（52pojie.cn 每日签到、2 吾爱币、积分与资产，固定 CN 出口代理）---
    "52pojie": {
        "id": "52pojie",
        "script": "52pojie.py",
        "name": "吾爱破解 签到",
        "result": "52pojie.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },

    # --- 夸克网盘（pan.quark.cn 每日签到领容量、资产统计与 __puus 滑动保活，
    #     App 抓包串 query 鉴权；2026-09-07 用户提供 kps_wg/sign_wg 抓包后启用）---
    "quark": {
        "id": "quark",
        "script": "quark.py",
        "name": "夸克网盘 签到",
        "result": "quark.json",
        "timeout": 300,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },

    # --- 中国电信（营业厅 / 天翼生活 / 10000 每日签到、免费抽奖、任务金豆与资产统计）---
    "telecom": {
        "id": "telecom",
        "script": "telecom.py",
        "name": "中国电信 签到",
        "result": "telecom.json",
        # 540s: wappark sign chain + 30-task scan + garden/assets; a normal run
        # already takes 264-300s, so the old 300s cap sat right at the edge
        # (2026-10-06 CI). One dead egress also burns a full getSingle timeout.
        "timeout": 540,
        "account": "",
        "tags": ["00:50", "matrix", "daily"],
    },

    # --- 中国电信 等级权益话费抢兑（专项任务，TELECOM_MODE=exchange）---
    # 2026-11-19 改版：金豆商城 getGoodsList 商品目录已下线（恒 999999），
    # 10元话费直充券活动不存在。现行话费兑换 = wappark 乐园等级权益
    # （LV3=1元/LV4=2元/LV5=3元/LV6=5元），每日 0 点限量抢（LV4 每日 102 份），
    # 每用户每月限兑 1 次。调度用 rolling 自排程：任务运行后把 last_credit_ts
    # 写为「目标时刻 - 24h」，due = ts + 24h 精确落在 23:30（0 点场前 30 分钟），
    # 由任务内等待对齐 23:59:20 预检 + 00:00:00 突发——绕开心跳半点量化。
    # rolling 检查先于退避检查，此前一切触发被屏蔽。
    # 退出码 0=今日终局（成功/售罄/限兑/等级不足/本月已兑），1=暂时性失败继续重试。
    "telecom-exchange": {
        "id": "telecom-exchange",
        "script": "telecom.py",
        "name": "中国电信 等级权益话费抢兑",
        "result": "telecom-exchange.json",
        # 任务内可能等待开场最长 31 分钟 + 突发连发，预算 40 分钟
        "timeout": 2400,
        "account": "",
        "env": {"TELECOM_MODE": "exchange"},
        "sched": {"type": "rolling", "period_h": 24},
        # 每日必跑：单日失败次数再多也不自动熔断停用（错过即损失整场，
        # 停用等于永久停跑）。账号保护类人工 `suspend` 仍然有效。
        "no_auto_suspend": True,
        "tags": ["exchange", "daily"],
        # rolling 自排程任务，无到期日，不标 campaign（05-conventions 规则 25）。
    },



    # --- 多账号站点（单 run 阶段 A 内联并发；旧 QStash 回程接力已退役） ---
    "workbuddy-account-1": {
        "id": "workbuddy-account-1",
        "script": "workbuddy.py",
        "name": "WorkBuddy 签到与成长中心 (账号1)",
        "result": "workbuddy-account-1.json",
        "timeout": 1500,
        "account": "1",
        "tags": ["00:50", "workbuddy", "relay", "daily"],
    },
    "workbuddy-account-2": {
        "id": "workbuddy-account-2",
        "script": "workbuddy.py",
        "name": "WorkBuddy 签到与成长中心 (账号2)",
        "result": "workbuddy-account-2.json",
        "timeout": 1500,
        "account": "2",
        "tags": ["00:50", "workbuddy", "relay", "daily"],
    },

    "modelscope": {
        "id": "modelscope",
        "script": "modelscope.py",
        "name": "ModelScope 魔搭社区签到（国内站）",
        "result": "modelscope.json",
        "timeout": 1500,
        "account": "",
        "env": {"MODELSCOPE_SITE": "cn"},
        "tags": ["modelscope", "daily"],
    },

    # --- Latvi（2026-11-01 用户指令下线：24h 动态冷却/18:00 场次/QStash latvi_next_sign
    #     接力随本次清理一并移除；恢复：从 git 历史恢复 scripts/latvi.py + 注册表条目 +
    #     checkin.yml 接线（dispatch 类型/cache 路径/contains 过滤），
    #     GH Secrets LATVI_EMAIL/LATVI_PASSWORD 清理时保留未删）---
}


# === Campaign (limited-time activity) tasks: registry is the single source ===

def _campaign_window(cfg: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """Return (start_day, end_day) for a campaign task, or None if not campaign."""
    camp = cfg.get("campaign")
    if not isinstance(camp, dict):
        return None
    start = str(camp.get("start_day") or "").strip()
    end = str(camp.get("end_day") or "").strip()
    return (start, end) if start and end else None


def campaign_tasks() -> Dict[str, Dict[str, Any]]:
    """All tasks declared as limited campaigns (have a valid campaign block)."""
    return {tid: cfg for tid, cfg in TASKS.items() if _campaign_window(cfg) is not None}


def campaign_active(cfg: Dict[str, Any], today_bjt: str) -> bool:
    """True if cfg is not a campaign, or today falls inside its window (inclusive)."""
    win = _campaign_window(cfg)
    if win is None:
        return True
    start, end = win
    return start <= today_bjt <= end


def campaign_retired(cfg: Dict[str, Any], today_bjt: str) -> bool:
    """True if cfg is a campaign whose end_day is before today_bjt."""
    win = _campaign_window(cfg)
    if win is None:
        return False
    return today_bjt > win[1]


def validate_campaign_declarations() -> List[str]:
    """Validate every campaign block and the matrix/rolling exclusions.

    Returns a list of human-readable problems (empty when healthy):
    - campaign block missing fields / bad shape / start > end;
    - a task with `matrix` tag also declaring campaign (常态任务不设到期日);
    - a rolling-sched task declaring campaign (滚动任务不是限时活动).
    Called by `task_registry --check`.
    """
    import re as _re
    problems: List[str] = []
    pat = _re.compile(r"^\d{4}-\d{2}-\d{2}$")
    for tid, cfg in TASKS.items():
        camp = cfg.get("campaign")
        if camp is None:
            continue
        if not isinstance(camp, dict):
            problems.append(f"{tid}: campaign must be a dict with start_day/end_day")
            continue
        start = str(camp.get("start_day") or "").strip()
        end = str(camp.get("end_day") or "").strip()
        if not pat.match(start) or not pat.match(end):
            problems.append(f"{tid}: campaign start_day/end_day must be YYYY-MM-DD (got {start!r}/{end!r})")
        elif start > end:
            problems.append(f"{tid}: campaign start_day {start} is after end_day {end}")
        if "matrix" in (cfg.get("tags") or []):
            problems.append(f"{tid}: matrix (常态) tasks must not declare campaign")
        if (cfg.get("sched") or {}).get("type") == "rolling":
            problems.append(f"{tid}: rolling tasks must not declare campaign")
    return problems


def get_expected_results() -> Dict[str, str]:
    """返回期望结果文件名到脚本名的映射表（供 unified_report.py 使用）。"""
    return {cfg["result"]: cfg["script"] for cfg in TASKS.values()}


def resolve_execution_queue(input_tasks: str = "") -> List[Dict[str, Any]]:
    """解析显式指定的任务队列（唯一调用方：daily_orchestrator --tasks）。

    支持：逗号分隔的 task_id / 脚本名 / 结果文件名精确匹配，及分组别名
    all / matrix / workbuddy。精确 task_id 命中后不再按脚本名扩散到共用脚本的
    其他任务（"telecom" 是 id 且是 telecom-exchange 的脚本名去扩展名，
    两者共用 telecom.py，2026-12-10 01:45/02:05 BJT 实测）。旧的
    schedule-cron 与 repository_dispatch 映射分支已删除——checkin.yml 的
    Resolve 步骤自行做 dispatch->tasks 映射，
    且原 cron 匹配用带冒号写法（"16:50"）永远匹配不到 GitHub cron 格式，属死代码。
    """
    raw_tasks = (input_tasks or "").strip()
    if not raw_tasks or raw_tasks.lower() in ("none", "null", "nil", "empty", "[]"):
        return []

    wanted_keys = [k.strip() for k in raw_tasks.replace(" ", ",").split(",") if k.strip()]
    if not wanted_keys or all(k.lower() in ("none", "null", "nil", "empty", "[]") for k in wanted_keys):
        return []

    matched: List[Dict[str, Any]] = []
    matched_keys: set[str] = set()

    for key in wanted_keys:
        if key.lower() in ("none", "null", "nil", "empty", "[]"):
            continue
        # 关键字全选 / 分组别名
        if key.lower() in ("all", "full", "all_tasks"):
            for t in TASKS.values():
                if t["id"] not in matched_keys:
                    matched_keys.add(t["id"])
                    matched.append(t)
            continue
        if key.lower() in ("matrix", "basic_matrix"):
            for t in TASKS.values():
                if "matrix" in t["tags"] and t["id"] not in matched_keys:
                    matched_keys.add(t["id"])
                    matched.append(t)
            continue
        if key.lower() in ("workbuddy", "workbuddy_all"):
            for t in TASKS.values():
                if "workbuddy" in t["tags"] and t["id"] not in matched_keys:
                    matched_keys.add(t["id"])
                    matched.append(t)
            continue

        if key in TASKS:
            if key not in matched_keys:
                matched_keys.add(key)
                matched.append(TASKS[key])
            continue
        found = False
        for tid, tcfg in TASKS.items():
            target_keys = (
                tid,
                tcfg["script"],
                tcfg["result"],
                tcfg["script"][:-3] if tcfg["script"].endswith(".py") else "",
            )
            if key in target_keys:
                if tid not in matched_keys:
                    matched_keys.add(tid)
                    matched.append(tcfg)
                found = True
        if not found:
            print(f"⚠️ 未找到匹配的任务定义: {key}", file=sys.stderr)

    if matched:
        return matched
    raise ValueError(f"指定任务 '{raw_tasks}' 未匹配到任何有效注册任务（可选: {', '.join(TASKS.keys())}）")


def main() -> None:
    parser = argparse.ArgumentParser(description="Task Registry & Execution Queue Resolver")
    parser.add_argument("--tasks", type=str, default="", help="Specified task names, comma-separated")
    parser.add_argument("--list", action="store_true", help="List all registered tasks")
    parser.add_argument("--json", action="store_true", help="Output execution queue as raw JSON")
    parser.add_argument("--campaigns", action="store_true", help="List campaign (limited-time) tasks with windows and status")
    parser.add_argument("--check", action="store_true", help="Validate campaign declarations and exit")
    args = parser.parse_args()

    if args.check:
        problems = validate_campaign_declarations()
        if problems:
            print("❌ campaign registry check FAILED:")
            for prob in problems:
                print(f"  • {prob}")
            sys.exit(1)
        print(f"✅ campaign registry check OK ({len(campaign_tasks())} campaign task(s))")
        return

    if args.campaigns:
        from datetime import datetime, timedelta, timezone
        today_bjt = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d")
        camps = campaign_tasks()
        print(f"📋 Campaign tasks ({len(camps)}), today(BJT)={today_bjt}:")
        for tid, cfg in sorted(camps.items()):
            start, end = _campaign_window(cfg) or ("?", "?")
            status = "EXPIRED-RETIRE" if today_bjt > end else ("ACTIVE" if start <= today_bjt <= end else "NOT-STARTED")
            print(f"  • {tid:<22} {start}..{end}  {status:<14} {cfg.get('name','')} -> {cfg.get('script','')}")
        return

    if args.list:
        print(f"📋 已注册全量任务 ({len(TASKS)} 个):")
        for tid, tcfg in TASKS.items():
            print(f"  • {tid:<22} -> 脚本: {tcfg['script']:<22} 超时: {tcfg['timeout']:<5}s 标签: {tcfg['tags']}")
        sys.exit(0)

    queue = resolve_execution_queue(input_tasks=args.tasks or os.getenv("INPUT_TASKS", ""))

    if args.json:
        print(json.dumps(queue, ensure_ascii=False, indent=2))
        return

    # 输出为 GitHub Actions matrix.include 格式
    matrix_include = {
        "include": [
            {
                "id": t["id"],
                "script": t["script"],
                "result": t["result"],
                "timeout": str(t["timeout"]),
                "account": t["account"],
                "name": t["name"],
            }
            for t in queue
        ]
    }

    matrix_json = json.dumps(matrix_include, separators=(",", ":"))
    gh_output = os.getenv("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as fh:
            fh.write(f"matrix={matrix_json}\n")
            fh.write(f"task_count={len(queue)}\n")

    print(f"▶️ 调度队列解析完成（共 {len(queue)} 个任务）:")
    for t in queue:
        acc_str = f" [账号{t['account']}]" if t['account'] else ""
        print(f"  • [{t['id']}] {t['name']}{acc_str} -> {t['script']} (超时: {t['timeout']}s)")


if __name__ == "__main__":
    main()
