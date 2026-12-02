#!/usr/bin/env python3
# new Env("晨间主批次定时排程（QStash）")
"""把「每日 07:00 BJT 晨间主任务批次」注册为 QStash Cron 精准派发。

背景（2026-12-02 全站断档复盘）：
  GitHub Actions `schedule` 的 `0 23 * * *`（= 07:00 BJT）晨间主批次在
  12-01T23:00Z ~ 12-02T09:00Z 之间完全未落地，`*/30` 心跳也大段缺失；白天
  唯一落地的两次 schedule 又被 GitHub 错位投递成 report cron（`0 12 * * *` /
  `30 13 * * *`），命中 unified job 的互斥排除条件而被跳过。结果是 12-02 全天
  20+ 个每日任务（sophnet 等）无一执行，连续签到集体断档。

  日报（setup_report_schedule.py）与 0 点抢兑（setup_rights_schedule.py）早已
  用 QStash Cron 解决同类断档问题，晨间主批次此前仍单点依赖 GitHub cron，
  本脚本补齐这最后一环。

方案：
  - QStash Cron 于 UTC 23:00（07:00 BJT）精准派发
    repository_dispatch(checkin_morning)；
  - checkin.yml 的 action 分支已把 checkin_morning 映射为 CANDIDATES="all"
    （全量巡检），无需改 workflow 的派发映射；
  - GitHub `0 23 * * *` cron 保留为兜底，两者幂等：orchestrator 按
    successful_today / cb 状态去重，重复派发不会重复执行已成功的任务。

用法：
  python3 scripts/setup_morning_schedule.py            # 创建/更新排程（幂等）
  python3 scripts/setup_morning_schedule.py --list     # 查看现有排程
  python3 scripts/setup_morning_schedule.py --delete   # 删除排程

所需环境变量：QSTASH_URL / QSTASH_TOKEN / GH_PAT / GITHUB_REPO
（与 setup_report_schedule.py 一致）。

GH_PAT 权限要求：/repos/{repo}/dispatches API 要求 Contents: write
（fine-grained PAT）或 classic PAT 的 `repo` scope。
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from common import Http, create_qstash_schedule, sanitize_snippet  # noqa: E402

# 固定 ID => 重复执行即原地更新，不会堆积多条排程
SCHEDULE_ID = "cat-checkin-morning"

# 每日 07:00 北京时间（UTC 23:00 前一日）
MORNING_CRON_UTC = "0 23 * * *"

# 派发事件名（checkin.yml 的 action 分支已认此 action -> CANDIDATES="all"）
EVENT_TYPE = "checkin_morning"


def _qstash_base() -> str:
    url = os.getenv("QSTASH_URL") or os.getenv("WORKBUDDY_QSTASH_URL") or ""
    return url.split("/v2/publish", 1)[0].rstrip("/")


def _token() -> str:
    return os.getenv("QSTASH_TOKEN") or os.getenv("WORKBUDDY_QSTASH_TOKEN") or ""


def list_schedules() -> int:
    base, token = _qstash_base(), _token()
    if not base or not token:
        print("❌ 未配置 QSTASH_URL / QSTASH_TOKEN")
        return 1
    resp = Http(proxy="", infer_proxy=False).request(
        "GET", f"{base}/v2/schedules", headers={"Authorization": f"Bearer {token}"}, timeout=15
    )
    if resp.code != 200:
        print(f"❌ 查询排程失败: HTTP {resp.code} {sanitize_snippet(resp.text, 200)}")
        return 1
    data = resp.json()
    schedules = data if isinstance(data, list) else data.get("schedules", [])
    if not schedules:
        print("ℹ️ 当前没有任何 QStash 排程")
        return 0
    print(f"共 {len(schedules)} 条排程：")
    for s in schedules:
        if not isinstance(s, dict):
            continue
        flag = "⭐ " if s.get("scheduleId") == SCHEDULE_ID else "   "
        # destination 可能含 query token：展示前脱敏，不写完整凭据进输出
        dest = sanitize_snippet(str(s.get("destination") or ""), None)
        print(
            f"{flag}id={s.get('scheduleId')}  cron={s.get('cron')}  "
            f"dest={dest}  method={s.get('method', 'POST')}"
        )
    return 0


def delete_schedule() -> int:
    base, token = _qstash_base(), _token()
    if not base or not token:
        print("❌ 未配置 QSTASH_URL / QSTASH_TOKEN")
        return 1
    resp = Http(proxy="", infer_proxy=False).request(
        "DELETE",
        f"{base}/v2/schedules/{SCHEDULE_ID}",
        headers={"Authorization": f"Bearer {token}"},
        timeout=15,
    )
    if resp.code in (200, 202, 204):
        print(f"🗑️ 已删除排程 {SCHEDULE_ID}")
        return 0
    print(f"❌ 删除失败: HTTP {resp.code} {sanitize_snippet(resp.text, 200)}")
    return 1


def create_schedule() -> int:
    repo = os.getenv("GITHUB_REPO", "")
    gh_pat = os.getenv("GH_PAT") or os.getenv("GH_TOKEN") or os.getenv("WORKFLOW_TOKEN")
    missing = [k for k, v in (("GITHUB_REPO", repo), ("GH_PAT", gh_pat)) if not v]
    if missing:
        print(f"❌ 缺少环境变量: {', '.join(missing)}")
        return 1

    destination = f"https://api.github.com/repos/{repo}/dispatches"
    body = json.dumps({"event_type": EVENT_TYPE}, ensure_ascii=False)
    ok, detail = create_qstash_schedule(
        destination,
        MORNING_CRON_UTC,
        body,
        forward_headers={
            "Authorization": f"Bearer {gh_pat}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        schedule_id=SCHEDULE_ID,
        retries=3,  # 派发失败可重试：orchestrator 按状态去重，重复派发不重复执行
    )
    if not ok:
        print(f"❌ 创建排程失败: {detail}")
        return 1
    now = dt.datetime.now(dt.timezone(dt.timedelta(hours=8)))
    print("✅ 晨间主批次定时排程已注册")
    print(f"   scheduleId : {detail or SCHEDULE_ID}")
    print(f"   cron       : {MORNING_CRON_UTC} (UTC) = 每日 07:00 北京时间")
    print(f"   destination: {destination}")
    print(f"   event_type : {EVENT_TYPE}")
    print(f"   当前时间   : {now:%Y-%m-%d %H:%M:%S} BJT")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="晨间主批次 QStash 定时排程管理")
    parser.add_argument("--list", action="store_true", help="列出全部 QStash 排程")
    parser.add_argument("--delete", action="store_true", help="删除晨间主批次排程")
    args = parser.parse_args()
    if args.list:
        return list_schedules()
    if args.delete:
        return delete_schedule()
    return create_schedule()


if __name__ == "__main__":
    sys.exit(main())
