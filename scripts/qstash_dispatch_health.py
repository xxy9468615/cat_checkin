#!/usr/bin/env python3
"""Read-only health check for QStash -> GitHub repository_dispatch delivery.

The schedule API only proves that a schedule exists; it does not prove that
GitHub accepted the forwarded dispatch. This module reads each fixed schedule's
recent message history and reports the newest message's state without printing
destinations, forwarded headers, bodies, or full message ids.

A 401/403 anywhere in the newest message is reported as ``auth_failed``
immediately: GitHub answers a rejected credential on the first attempt, and
QStash then retries the same credential for ~30 minutes before the message
reaches ``FAILED``.

Exit status is 0 by default so the workflow can keep running business jobs even
when this diagnostic is degraded. ``--fail-on-issue`` is available for local or
standalone monitoring.

The check runs inside a scheduled workflow, so it cannot report anything when
both QStash delivery and the GitHub cron fallback are down.
"""
from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import sys
from typing import Any, Callable, Dict, Iterable, List, Optional
from urllib.parse import quote

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from common import Http, mask_str  # noqa: E402

SCHEDULES: Dict[str, str] = {
    "cat-checkin-daily-report": "0 12 * * *",
    "cat-checkin-morning": "0 23 * * *",
    "cat-checkin-rights-window": "30 15 * * *",
    "cat-checkin-rights-catchup": "55 15 * * *",
}

# Enough history to see the newest message plus the previous one, so a run in
# progress does not hide the last completed delivery.
LOG_COUNT = 20
LOG_FETCH_TIMEOUT = 15
# QStash returns ``time`` as Unix milliseconds; some clients render it as
# "12/7/2026, 8:00:01 PM GMT+8 (1796644801569)". Both forms are accepted.
_EVENT_EPOCH_RE = re.compile(r"\((\d{10,})\)")


class ControlPlaneError(Exception):
    """A control-plane read failed; ``reason`` is a short non-sensitive code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _qstash_base() -> str:
    url = os.getenv("QSTASH_URL") or os.getenv("WORKBUDDY_QSTASH_URL") or ""
    return url.split("/v2/publish", 1)[0].rstrip("/")


def _qstash_token() -> str:
    return os.getenv("QSTASH_TOKEN") or os.getenv("WORKBUDDY_QSTASH_TOKEN") or ""


def _request_json(path: str) -> Any:
    """GET a QStash control-plane path; never surface the response body."""
    base, token = _qstash_base(), _qstash_token()
    if not base or not token:
        raise ControlPlaneError("missing_credentials")
    try:
        # retries=1: a health read reports the failed attempt as `unknown`;
        # retrying inside the diagnostic would stall the business run.
        resp = Http(proxy="", infer_proxy=False).request(
            "GET",
            f"{base}{path}",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            timeout=LOG_FETCH_TIMEOUT,
            retries=1,
        )
    except Exception:
        raise ControlPlaneError("request_error")
    if resp.code != 200:
        raise ControlPlaneError(f"http_{resp.code}")
    try:
        return resp.json()
    except Exception:
        raise ControlPlaneError("invalid_json")


def _items(data: Any, *keys: str) -> List[Any]:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in keys:
            value = data.get(key)
            if isinstance(value, list):
                return value
    return []


def _event_epoch(event: Dict[str, Any]) -> Optional[int]:
    raw = event.get("time")
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return int(raw)
    text = str(raw or "")
    match = _EVENT_EPOCH_RE.search(text)
    if match:
        return int(match.group(1))
    try:
        return int(dt.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() * 1000)
    except (TypeError, ValueError):
        return None


def _collect_events(value: Any, message_id: str = "") -> Iterable[Dict[str, Any]]:
    """Yield every log entry carrying a state, tagged with its message id.

    ``/v2/logs`` returns flat entries that repeat ``messageId`` per entry; the
    documented grouped shape nests them under ``messageId -> events``. Both are
    flattened here.
    """
    if isinstance(value, list):
        for item in value:
            yield from _collect_events(item, message_id)
        return
    if not isinstance(value, dict):
        return
    current = str(value.get("messageId") or "") or message_id
    children = [item for key in ("events", "logs", "entries")
                for item in (value.get(key) if isinstance(value.get(key), list) else [])]
    if str(value.get("state") or "") and not children:
        yield {"message_id": current, "state": value.get("state"),
               "time": value.get("time"), "responseStatus": value.get("responseStatus")}
        return
    for item in children:
        yield from _collect_events(item, current)


def newest_message(log_data: Any) -> Optional[Dict[str, Any]]:
    """Group log entries by message id and return the newest group.

    Recency is decided by event timestamps, never by the order the API returns
    entries in, so a historical DELIVERED cannot mask a newer failure. If any
    message lacks a readable timestamp the ordering cannot be trusted, so the
    result is marked unreadable instead of guessing.
    """
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for event in _collect_events(log_data):
        groups.setdefault(event["message_id"], []).append(event)
    if not groups:
        return None
    readable = True
    ranked: List[tuple[str, List[Dict[str, Any]], int]] = []
    for message_id, events in groups.items():
        events.sort(key=lambda ev: _event_epoch(ev) or 0)
        epochs = [_event_epoch(ev) for ev in events]
        # One untimed event in a group breaks its internal ordering, and with
        # it the ability to prove which retry state came last.
        if any(e is None for e in epochs):
            readable = False
        known = [e for e in epochs if e is not None]
        ranked.append((message_id, events, max(known) if known else 0))
    message_id, events, epoch = max(ranked, key=lambda item: item[2])
    return {"message_id": message_id, "epoch": epoch, "events": events,
            "readable": readable}


def _classify(state: str, auth_status: Optional[int]) -> tuple[str, str]:
    """Return (severity, detail) for a message's final known state."""
    if state == "DELIVERED":
        return "healthy", "GitHub accepted dispatch"
    if auth_status is not None:
        # A rejected credential is never transient while the message is still
        # pending; do not wait for FAILED to report it.
        return "auth_failed", "GitHub rejected credentials"
    if state == "FAILED":
        return "terminal_delivery_failed", "delivery failed after retries"
    if state in {"RETRY", "ACTIVE", "ERROR", "CREATED", "IN_PROGRESS"}:
        return "unknown", "delivery still pending"
    return "unknown", "delivery state unreadable"


def _state_label(state: str) -> str:
    if state == "DELIVERED":
        return "delivered"
    if state == "FAILED":
        return "failed"
    if state in {"RETRY", "ACTIVE", "ERROR", "CREATED", "IN_PROGRESS"}:
        return "pending"
    return "unknown"


def observe_schedule(message_id: str, events: List[Dict[str, Any]],
                     epoch: Optional[int], readable: bool = True) -> Dict[str, Any]:
    """Classify one message from its own log entries."""
    states = [str(ev.get("state") or "").upper() for ev in events if ev.get("state")]
    statuses = [int(ev["responseStatus"]) for ev in events
                if isinstance(ev.get("responseStatus"), (int, float))]
    last_state = states[-1] if states else "UNKNOWN"
    # A 401/403 in a pending message wins over its transient retry state; a
    # later DELIVERED supersedes it (QStash can recover a single 401 attempt).
    auth_status = next((s for s in statuses if s in (401, 403)), None)
    severity, detail = _classify(last_state, auth_status)
    if not readable:
        severity, detail = "unknown", "message timestamps unreadable"
    return {"message_id": message_id, "epoch": epoch, "state": _state_label(last_state),
            "severity": severity,
            "http_status": None if severity == "healthy" else
            (auth_status if auth_status is not None
             else (statuses[-1] if statuses else None)),
            "detail": detail}


def _row(schedule_id: str, cron: str, severity: str, detail: str,
         chosen: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    message_id = str((chosen or {}).get("message_id") or "")
    return {
        "schedule_id": schedule_id,
        "cron": cron,
        "message_id": mask_str(message_id, keep_start=4, keep_end=4) if message_id else "",
        "http_status": (chosen or {}).get("http_status"),
        "state": (chosen or {}).get("state", "unknown"),
        "severity": severity,
        "detail": detail,
    }


def check_health(
    fetch_schedules: Callable[[], Any] = lambda: _request_json("/v2/schedules"),
    fetch_logs: Callable[[str], Any] = lambda sid: _request_json(
        f"/v2/logs?scheduleId={quote(sid, safe='')}&count={LOG_COUNT}"),
) -> tuple[bool, str, List[Dict[str, Any]]]:
    """Check every required schedule, in stable registry order.

    Returns (schedules_ok, error, rows). A control-plane read failure of the
    schedule list yields no rows; callers report it as ``unknown`` (or
    ``auth_failed`` for credentials) instead of inventing a delivery failure.
    """
    try:
        data = fetch_schedules()
    except ControlPlaneError as exc:
        return False, exc.reason, []
    # A decoded response without a schedule list is not proof that schedules
    # are absent; only an explicit, well-formed empty list is.
    if isinstance(data, dict) and isinstance(data.get("schedules"), list):
        schedule_items = data["schedules"]
    elif isinstance(data, list):
        schedule_items = data
    else:
        return False, "invalid_schedules_response", []
    by_id: Dict[str, Dict[str, Any]] = {}
    for item in schedule_items:
        if isinstance(item, dict) and item.get("scheduleId"):
            by_id[str(item["scheduleId"])] = item

    rows: List[Dict[str, Any]] = []
    for schedule_id, expected_cron in SCHEDULES.items():
        schedule = by_id.get(schedule_id)
        if schedule is None:
            rows.append(_row(schedule_id, "", "missing", "schedule absent"))
            continue
        cron = str(schedule.get("cron") or "")
        if bool(schedule.get("isPaused")):
            rows.append(_row(schedule_id, cron, "paused", "schedule paused"))
            continue
        if cron != expected_cron:
            rows.append(_row(schedule_id, cron, "configuration_error", "cron mismatch"))
            continue
        try:
            log_data = fetch_logs(schedule_id)
        except ControlPlaneError as exc:
            rows.append(_row(schedule_id, cron, "unknown",
                             f"logs unavailable ({exc.reason})"))
            continue
        message = newest_message(log_data)
        if message is None:
            rows.append(_row(schedule_id, cron, "unknown", "no delivery yet"))
            continue
        chosen = observe_schedule(message["message_id"], message["events"],
                                  message["epoch"], message["readable"])
        rows.append(_row(schedule_id, cron, chosen["severity"], chosen["detail"],
                         chosen=chosen))
    return True, "", rows


def summarize(rows: List[Dict[str, Any]], schedules_ok: bool = True,
              schedules_error: str = "") -> tuple[str, str]:
    """Return (overall severity, short reason)."""
    if not schedules_ok:
        if schedules_error == "missing_credentials":
            return "auth_failed", "QStash control-plane credentials missing"
        if schedules_error in {"http_401", "http_403"}:
            return "auth_failed", "QStash control-plane credentials rejected"
        return "unknown", "schedules unavailable"
    severities = {str(r.get("severity") or "unknown") for r in rows}
    for name in ("auth_failed", "missing", "paused", "terminal_delivery_failed",
                 "configuration_error"):
        if name in severities:
            return name, name.replace("_", " ")
    if severities == {"healthy"}:
        return "healthy", "all schedules delivered"
    return "unknown", "delivery health incomplete"


def render_lines(rows: List[Dict[str, Any]], overall: str, reason: str) -> List[str]:
    lines = [f"QStash dispatch health: {overall} ({reason})"]
    for row in rows:
        http = f" http={row['http_status']}" if row.get("http_status") is not None else ""
        msg = f" msg={row['message_id']}" if row.get("message_id") else ""
        lines.append(
            f"- {row['schedule_id']} cron={row['cron']} state={row['state']} "
            f"severity={row['severity']}{http}{msg} ({row['detail']})"
        )
    return lines


def _write_outputs(overall: str, reason: str) -> None:
    gh_output = os.getenv("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as fh:
            fh.write(f"dispatch_health={overall}\n")
            fh.write(f"dispatch_reason={reason}\n")
    summary = os.getenv("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(f"### QStash dispatch: `{overall}`\n\n{reason}\n")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="QStash dispatch delivery health")
    parser.add_argument("--fail-on-issue", action="store_true",
                        help="exit 1 when a definite delivery or configuration issue exists")
    args = parser.parse_args(argv)

    schedules_ok, schedules_error, rows = check_health()
    overall, reason = summarize(rows, schedules_ok=schedules_ok,
                                schedules_error=schedules_error)
    for line in render_lines(rows, overall, reason):
        print(line)
    if overall not in {"healthy", "unknown"}:
        print(f"::error::QStash dispatch health: {overall} ({reason})")
    _write_outputs(overall, reason)
    if args.fail_on_issue and overall not in {"healthy", "unknown"}:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
