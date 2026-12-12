#!/usr/bin/env python3
# new Env("Guangyao Wangling QStash schedule")
"""Register timed repository_dispatch(checkin_nstars) QStash schedules.

Two daily dispatches at 09:48 and 13:48 BJT (01:48 / 05:48 UTC) land with
a 12-minute lead before the 10:00 / 14:00 rush fields in
``scripts/telecom.py`` (mode ``nstars``). The circles are idempotent (fixed
scheduleIds => update in place). Campaign runs 2026-12-01 .. 2026-12-31;
outside it ``run_nstars_mode`` exits 0 without touching the network.

Usage:
  python3 scripts/setup_nstars_schedule.py            # create/update (idempotent)
  python3 scripts/setup_nstars_schedule.py --list     # list existing schedules
  python3 scripts/setup_nstars_schedule.py --delete   # delete both schedules

Required env: QSTASH_URL / QSTASH_TOKEN / GH_PAT / GITHUB_REPO
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from common import Http, create_qstash_schedule, sanitize_snippet  # noqa: E402

EVENT_TYPE = "checkin_nstars"

# (scheduleId, UTC cron, BJT description)
SCHEDULES = [
    ("cat-checkin-nstars-0948", "48 1 * * *", "Daily 09:48 BJT (10:00 rush lead)"),
    ("cat-checkin-nstars-1348", "48 5 * * *", "Daily 13:48 BJT (14:00 rush lead)"),
]
# Campaign end (BJT date): registration self-retires after this day.
CAMPAIGN_END_DAY = "2026-12-31"


def _qstash_base() -> str:
    url = os.getenv("QSTASH_URL") or os.getenv("WORKBUDDY_QSTASH_URL") or ""
    return url.split("/v2/publish", 1)[0].rstrip("/")


def _token() -> str:
    return os.getenv("QSTASH_TOKEN") or os.getenv("WORKBUDDY_QSTASH_TOKEN") or ""


def _dispatch_body() -> str:
    return json.dumps({"event_type": EVENT_TYPE}, ensure_ascii=False)


def _destination() -> str:
    repo = (os.getenv("GITHUB_REPO") or "").strip()
    return f"https://api.github.com/repos/{repo}/dispatches"


def _forward_headers() -> dict:
    gh_pat = (os.getenv("GH_PAT") or "").strip()
    return {"Authorization": f"Bearer {gh_pat}", "Accept": "application/vnd.github+json"}


LEGACY_SCHEDULE_IDS = ("cat-checkin-nstars-0958", "cat-checkin-nstars-1358")


def _campaign_retired() -> bool:
    from datetime import datetime, timedelta, timezone

    bjt = timezone(timedelta(hours=8))
    return datetime.now(bjt).strftime("%Y-%m-%d") > CAMPAIGN_END_DAY


def _list_schedules() -> int:
    base = _qstash_base()
    token = _token()
    if not base or not token:
        print("未配置 QStash(QSTASH_URL, QSTASH_TOKEN)")
        return 1
    resp = Http(proxy="", infer_proxy=False).request(
        "GET", f"{base}/v2/schedules",
        headers={"Authorization": f"Bearer {token}"}, timeout=15)
    print(sanitize_snippet(resp.text or "", 2000) if resp.code == 200
          else f"列举排程失败 HTTP {resp.code}")
    return 0 if resp.code == 200 else 1


def _delete_schedule(schedule_id: str) -> bool:
    base = _qstash_base()
    token = _token()
    if not base or not token:
        print("未配置 QStash(QSTASH_URL, QSTASH_TOKEN)")
        return False
    resp = Http(proxy="", infer_proxy=False).request(
        "DELETE", f"{base}/v2/schedules/{schedule_id}",
        headers={"Authorization": f"Bearer {token}"}, timeout=15)
    ok = resp.code in (200, 204)
    print(f"{'已删除' if ok else '删除失败 HTTP ' + str(resp.code)}: {schedule_id}")
    return ok


def main() -> int:
    parser = argparse.ArgumentParser(description="Guangyao Wangling QStash schedules")
    parser.add_argument("--list", action="store_true", help="List existing schedules")
    parser.add_argument("--delete", action="store_true", help="Delete both schedules")
    args = parser.parse_args()

    if args.list:
        return _list_schedules()
    if args.delete:
        results = [_delete_schedule(sid) for sid, _cron, _desc in SCHEDULES]
        for legacy in LEGACY_SCHEDULE_IDS:
            results.append(_delete_schedule(legacy))
        return 0 if all(results) else 1
    if _campaign_retired():
        active_ids = [sid for sid, _cron, _desc in SCHEDULES]
        results = {sid: _delete_schedule(sid) for sid in active_ids}
        legacy_results = {lid: _delete_schedule(lid) for lid in LEGACY_SCHEDULE_IDS}
        remaining = [sid for sid, ok in results.items() if not ok]
        if remaining:
            print(f"活动期已结束，但以下排程未能确认删除: {', '.join(remaining)}")
            return 1
        print("活动期已结束（2026-12-31 之后），排程已退役")
        return 0

    gh_pat = (os.getenv("GH_PAT") or "").strip()
    repo = (os.getenv("GITHUB_REPO") or "").strip()
    if not gh_pat or not repo:
        print("未配置 GH_PAT / GITHUB_REPO，无法注册派发排程")
        return 1
    destination = _destination()
    body = _dispatch_body()
    headers = _forward_headers()
    all_ok = True
    for schedule_id, cron, desc in SCHEDULES:
        ok, result = create_qstash_schedule(
            destination, cron, body,
            forward_headers=headers, schedule_id=schedule_id, retries=1)
        print(f"{'已注册' if ok else '注册失败'} {schedule_id}（{desc}）: {result}")
        all_ok = all_ok and ok
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
