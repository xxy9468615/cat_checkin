#!/usr/bin/env python3
"""Read-only health check for QStash -> GitHub repository_dispatch delivery.

The schedule API only proves that a schedule exists; it does not prove that
GitHub accepted the forwarded dispatch. This module inspects the schedule's
recent messages and reports delivery state without printing destinations,
forwarded headers, bodies, or raw provider responses.

Message recency comes from the epoch carried by QStash log events, not from the
key order of ``lastScheduleStates`` (a map whose order is not contractual).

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
    "cat-checkin-rights-catchup": "0 16 * * *",
}

MAX_MESSAGES_PER_SCHEDULE = 5
# QStash log events carry ``time`` either as Unix milliseconds or as a rendered
# "12/7/2026, 8:00:01 PM GMT+8 (1796644801569)" string; ``_event_epoch`` accepts both.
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
        resp = Http(proxy="", infer_proxy=False).request(
            "GET",
            f"{base}{path}",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            timeout=15,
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


def _collect_event_dicts(value: Any) -> Iterable[Dict[str, Any]]:
    """Flatten both flat log entries and the nested ``events`` payload."""
    if isinstance(value, list):
        for item in value:
            yield from _collect_event_dicts(item)
        return
    if not isinstance(value, dict):
        return
    if str(value.get("state") or ""):
        yield value
    for key in ("events", "logs", "entries"):
        nested = value.get(key)
        if isinstance(nested, list):
            for item in nested:
                yield from _collect_event_dicts(item)


def latest_delivery_state(log_data: Any) -> str:
    """Return the latest meaningful QStash state from a logs response."""
    events = [e for e in _collect_event_dicts(log_data) if str(e.get("state") or "")]
    if not events:
        return "unknown"
    events.sort(key=lambda e: _event_epoch(e) or 0)
    last = str(events[-1].get("state") or "").upper()
    if last == "DELIVERED":
        return "delivered"
    if last == "FAILED":
        return "failed"
    if last in {"RETRY", "ACTIVE", "CREATED", "IN_PROGRESS"}:
        return "pending"
    if last in {"ERROR", "CANCEL_REQUESTED", "CANCELLED"}:
        return "error"
    return "unknown"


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


def latest_event_epoch(log_data: Any) -> Optional[int]:
    """Newest epoch embedded in QStash event timestamps, if any."""
    epochs = [_event_epoch(e) for e in _collect_event_dicts(log_data)]
    epochs = [e for e in epochs if e is not None]
    return max(epochs) if epochs else None


def dlq_response_status(data: Any, message_id: str) -> Optional[int]:
    """Find a DLQ entry's HTTP response status without retaining its body."""
    for entry in _items(data, "messages", "dlq", "entries"):
        if not isinstance(entry, dict) or str(entry.get("messageId") or "") != message_id:
            continue
        try:
            return int(entry.get("responseStatus"))
        except (TypeError, ValueError):
            return None
    return None


def _classify(state: str, dlq_ok: bool, dlq_status: Optional[int]) -> tuple[str, str]:
    if state == "delivered":
        return "healthy", "GitHub accepted dispatch"
    if state == "pending":
        return "unknown", "delivery still pending"
    if dlq_status in (401, 403):
        return "auth_failed", "GitHub rejected credentials"
    if state == "failed":
        if not dlq_ok:
            return "terminal_delivery_failed", "delivery failed; DLQ status unavailable"
        return "terminal_delivery_failed", "delivery failed after retries"
    if state == "error":
        # QStash writes ERROR between retry attempts; only a DLQ entry proves
        # the retry budget is exhausted.
        return "unknown", "last attempt errored; retry pending"
    return "unknown", "delivery state unreadable"


def observe_message(message_id: str, fetch_logs, fetch_dlq) -> Dict[str, Any]:
    """Fetch one message's state; read failures stay ``unknown``."""
    try:
        log_data = fetch_logs(message_id)
    except ControlPlaneError as exc:
        return {"message_id": message_id, "epoch": None, "state": "unknown",
                "severity": "unknown", "http_status": None,
                "detail": f"logs unavailable ({exc.reason})"}
    state = latest_delivery_state(log_data)
    dlq_ok, dlq_status = True, None
    if state in {"failed", "error"}:
        try:
            dlq_status = dlq_response_status(fetch_dlq(message_id), message_id)
        except ControlPlaneError:
            dlq_ok = False
    severity, detail = _classify(state, dlq_ok, dlq_status)
    return {"message_id": message_id, "epoch": latest_event_epoch(log_data),
            "state": state, "severity": severity,
            "http_status": dlq_status, "detail": detail}


def select_latest(observations: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Pick the newest observation by event epoch, not by map/key order."""
    if not observations:
        return None
    known = [o for o in observations if o.get("epoch") is not None]
    if known:
        return max(known, key=lambda o: o["epoch"])
    return observations[-1]


def _row(schedule_id: str, cron: str,
         severity: str, detail: str, chosen: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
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
    fetch_logs: Callable[[str], Any] = lambda mid: _request_json(
        f"/v2/logs?messageId={quote(mid, safe='')}"),
    fetch_dlq: Callable[[str], Any] = lambda mid: _request_json(
        f"/v2/dlq?messageId={quote(mid, safe='')}"),
) -> tuple[bool, str, List[Dict[str, Any]]]:
    """Check every required schedule, in stable registry order.

    Returns (schedules_ok, error, rows). A control-plane read failure yields no
    rows; callers report it as ``unknown`` (or ``auth_failed`` for credentials)
    instead of inventing a per-schedule delivery failure.
    """
    try:
        data = fetch_schedules()
    except ControlPlaneError as exc:
        return False, exc.reason, []
    by_id: Dict[str, Dict[str, Any]] = {}
    for item in _items(data, "schedules"):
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
        states = schedule.get("lastScheduleStates")
        message_ids = [str(mid) for mid in list(states)[-MAX_MESSAGES_PER_SCHEDULE:]] \
            if isinstance(states, dict) else []
        if not message_ids:
            rows.append(_row(schedule_id, cron, "unknown", "no delivery yet"))
            continue
        observations = [observe_message(mid, fetch_logs, fetch_dlq) for mid in message_ids]
        chosen = select_latest(observations)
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
