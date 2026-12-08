#!/usr/bin/env python3
"""QStash dispatch health checks: synthetic responses only, no network."""
from __future__ import annotations

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import qstash_dispatch_health as health  # noqa: E402

FAKE_DEST = "https://api.github.com/repos/owner/repo/dispatches"
FAKE_AUTH = "Bearer V1.0FAKEsecret"


def _schedule(schedule_id, cron=None, paused=False, states=None):
    return {
        "scheduleId": schedule_id,
        "cron": cron or health.SCHEDULES[schedule_id],
        "destination": FAKE_DEST,
        "isPaused": paused,
        "lastScheduleStates": states if states is not None else {
            "msg_FAKE000000000001": "FAIL"},
    }


def _payload(*entries):
    return {"schedules": list(entries)}


def _logs(*pairs):
    """Build a logs response from (state, epoch) pairs using Unix-ms timestamps."""
    return {"logs": [{"events": [
        {"state": state, "time": epoch} for state, epoch in pairs]}]}


def _all_schedules(**kwargs):
    return _payload(*[_schedule(sid, **kwargs) for sid in health.SCHEDULES])


class TestDispatchHealth(unittest.TestCase):
    def _run(self, schedules_payload, logs_by_id=None, dlq_by_id=None):
        logs_by_id = logs_by_id or {}
        dlq_by_id = dlq_by_id or {}

        def fetch_logs(mid):
            value = logs_by_id.get(mid)
            if isinstance(value, Exception):
                raise value
            return value if value is not None else _logs(("DELIVERED", 1796644800001))

        def fetch_dlq(mid):
            return dlq_by_id.get(mid, {"messages": []})

        return health.check_health(
            fetch_schedules=lambda: schedules_payload,
            fetch_logs=fetch_logs,
            fetch_dlq=fetch_dlq,
        )

    def test_all_healthy(self):
        ok, err, rows = self._run(_all_schedules())
        overall, _ = health.summarize(rows, schedules_ok=ok, schedules_error=err)
        self.assertEqual(overall, "healthy")
        self.assertEqual({r["severity"] for r in rows}, {"healthy"})

    def test_missing_schedule(self):
        payload = _payload(*[
            _schedule(sid) for sid in list(health.SCHEDULES)[1:]
        ])
        ok, err, rows = self._run(payload)
        overall, _ = health.summarize(rows, schedules_ok=ok, schedules_error=err)
        self.assertEqual(overall, "missing")
        self.assertEqual(len([r for r in rows if r["severity"] == "missing"]), 1)

    def test_paused_schedule(self):
        payload = _payload(*[
            _schedule(sid, paused=(sid == "cat-checkin-morning"))
            for sid in health.SCHEDULES
        ])
        ok, err, rows = self._run(payload)
        overall, _ = health.summarize(rows, schedules_ok=ok, schedules_error=err)
        self.assertEqual(overall, "paused")

    def test_401_in_dlq_is_auth_failed(self):
        mid = "msg_FAKE000000000401"
        payload = _all_schedules(states={mid: "FAIL"})
        logs = {mid: _logs(("ACTIVE", 1796644801001), ("ERROR", 1796644802001),
                           ("RETRY", 1796644803001), ("FAILED", 1796644804001))}
        dlq = {mid: {"messages": [{"messageId": mid, "responseStatus": 401}]}}
        ok, err, rows = self._run(payload, logs, dlq)
        overall, _ = health.summarize(rows, schedules_ok=ok, schedules_error=err)
        self.assertEqual(overall, "auth_failed")
        self.assertEqual(rows[0]["http_status"], 401)

    def test_newest_failure_is_not_masked_by_map_order(self):
        """Newest message is selected by event epoch, not insertion order."""
        old, new = "msg_FAKE00000000OLD0", "msg_FAKE00000000NEW0"
        payload = _payload(*[
            _schedule("cat-checkin-daily-report", states={new: "FAIL", old: "DELIVERED"})
            if sid == "cat-checkin-daily-report" else _schedule(sid)
            for sid in health.SCHEDULES
        ])
        logs = {
            old: _logs(("DELIVERED", 1796644800001)),
            new: _logs(("DELIVERED", 1796644800002), ("FAILED", 1796644800003)),
        }
        dlq = {new: {"messages": [{"messageId": new, "responseStatus": 500}]}}
        ok, err, rows = self._run(payload, logs, dlq)
        overall, _ = health.summarize(rows, schedules_ok=ok, schedules_error=err)
        self.assertEqual(overall, "terminal_delivery_failed")
        row = next(r for r in rows if r["schedule_id"] == "cat-checkin-daily-report")
        self.assertEqual(row["state"], "failed")
        self.assertEqual(row["http_status"], 500)

    def test_error_between_retries_is_unknown_not_failed(self):
        """QStash writes ERROR between attempts; no DLQ entry means not exhausted."""
        mid = "msg_FAKE00000000RETRY"
        payload = _all_schedules(states={mid: "RETRY"})
        logs = {mid: _logs(("ACTIVE", 1796644800001), ("ERROR", 1796644800002),
                           ("RETRY", 1796644800003))}
        ok, err, rows = self._run(payload, logs)
        overall, _ = health.summarize(rows, schedules_ok=ok, schedules_error=err)
        self.assertEqual(overall, "unknown")
        self.assertTrue(all(r["severity"] == "unknown" for r in rows))

    def test_log_read_failure_is_unknown_not_failure(self):
        mid = "msg_FAKE000000000500"
        payload = _all_schedules(states={mid: "FAIL"})
        logs = {mid: health.ControlPlaneError("http_500")}
        ok, err, rows = self._run(payload, logs)
        overall, _ = health.summarize(rows, schedules_ok=ok, schedules_error=err)
        self.assertEqual(overall, "unknown")
        self.assertTrue(all(r["severity"] == "unknown" for r in rows))

    def test_schedules_auth_error_is_actionable(self):
        def raise_auth():
            raise health.ControlPlaneError("http_401")

        ok, err, rows = health.check_health(fetch_schedules=raise_auth)
        overall, _ = health.summarize(rows, schedules_ok=ok, schedules_error=err)
        self.assertEqual(overall, "auth_failed")

    def test_missing_credentials_is_actionable(self):
        def raise_missing():
            raise health.ControlPlaneError("missing_credentials")

        ok, err, rows = health.check_health(fetch_schedules=raise_missing)
        overall, _ = health.summarize(rows, schedules_ok=ok, schedules_error=err)
        self.assertEqual(overall, "auth_failed")

    def test_cron_mismatch_is_configuration_error(self):
        payload = _payload(*[
            _schedule(sid, cron="5 5 * * *") for sid in health.SCHEDULES
        ])
        ok, err, rows = self._run(payload)
        overall, _ = health.summarize(rows, schedules_ok=ok, schedules_error=err)
        self.assertEqual(overall, "configuration_error")

    def test_rendered_timestamp_is_still_accepted(self):
        """Some QStash responses render the time with the epoch in parentheses."""
        mid = "msg_FAKE00000000TEXT"
        payload = _all_schedules(states={mid: "FAIL"})
        logs = {mid: {"logs": [{"events": [
            {"state": "CREATED", "time": "12/7/2026, 8:00:01 PM GMT+8 (1796644801569)"},
            {"state": "FAILED", "time": "12/7/2026, 8:35:34 PM GMT+8 (1796646934964)"},
        ]}]}}
        dlq = {mid: {"messages": [{"messageId": mid, "responseStatus": 401}]}}
        ok, err, rows = self._run(payload, logs, dlq)
        overall, _ = health.summarize(rows, schedules_ok=ok, schedules_error=err)
        self.assertEqual(overall, "auth_failed")

    def test_newest_event_wins_regardless_of_array_order(self):
        """Ordering must follow timestamps even if the API lists newest first."""
        mid = "msg_FAKE00000000DESC"
        payload = _all_schedules(states={mid: "FAIL"})
        logs = {mid: {"logs": [{"events": [
            {"state": "FAILED", "time": 1796646934964},
            {"state": "CREATED", "time": 1796644801569},
        ]}]}}
        dlq = {mid: {"messages": [{"messageId": mid, "responseStatus": 401}]}}
        ok, err, rows = self._run(payload, logs, dlq)
        overall, _ = health.summarize(rows, schedules_ok=ok, schedules_error=err)
        self.assertEqual(overall, "auth_failed")

    def test_no_retry_on_read_failure(self):
        """A failed log read is surfaced once; the reader never retries."""
        mid = "msg_FAKE00000000ONCE"
        calls = []
        payload = _all_schedules(states={mid: "FAIL"})

        def fetch_logs(m):
            calls.append(m)
            raise health.ControlPlaneError("request_error")

        ok, err, rows = health.check_health(
            fetch_schedules=lambda: payload, fetch_logs=fetch_logs,
            fetch_dlq=lambda m: {"messages": []})
        overall, _ = health.summarize(rows, schedules_ok=ok, schedules_error=err)
        self.assertEqual(overall, "unknown")
        self.assertEqual(calls.count(mid), len(health.SCHEDULES))

    def test_delivered_message_skips_dlq(self):
        """A delivered message never triggers a DLQ read."""
        mid = "msg_FAKE0000000DONE"
        dlq_calls = []
        payload = _all_schedules(states={mid: "DELIVERED"})

        def fetch_logs(m):
            return _logs(("DELIVERED", 1796644800001))

        def fetch_dlq(m):
            dlq_calls.append(m)
            return {"messages": []}

        ok, err, rows = health.check_health(
            fetch_schedules=lambda: payload, fetch_logs=fetch_logs, fetch_dlq=fetch_dlq)
        overall, _ = health.summarize(rows, schedules_ok=ok, schedules_error=err)
        self.assertEqual(overall, "healthy")
        self.assertEqual(dlq_calls, [])

    def test_render_lines_do_not_leak_sensitive_data(self):
        mid = "msg_FAKE00000000LEAK"
        payload = _all_schedules(states={mid: "FAIL"})
        logs = {mid: _logs(("FAILED", 1796644800001))}
        dlq = {mid: {"messages": [{
            "messageId": mid, "responseStatus": 401,
            "header": {"Authorization": FAKE_AUTH}, "body": "Bad credentials"}]}}
        ok, err, rows = self._run(payload, logs, dlq)
        overall, reason = health.summarize(rows, schedules_ok=ok, schedules_error=err)
        out = "\n".join(health.render_lines(rows, overall, reason))
        self.assertIn("***", out)
        self.assertNotIn(mid, out)
        self.assertNotIn(FAKE_DEST, out)
        self.assertNotIn(FAKE_AUTH, out)
        self.assertNotIn("Bad credentials", out)

    def test_main_writes_outputs_and_summary(self):
        payload = _all_schedules()
        delivered = _logs(("DELIVERED", 1796644800001))

        def fake_get(path):
            return payload if path == "/v2/schedules" else delivered

        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "out")
            summary_path = os.path.join(tmp, "summary")
            env = {"GITHUB_OUTPUT": out_path, "GITHUB_STEP_SUMMARY": summary_path}
            with mock.patch.object(health, "_request_json", side_effect=fake_get), \
                 mock.patch.dict(os.environ, env, clear=False), \
                 redirect_stdout(io.StringIO()):
                rc = health.main([])
            self.assertEqual(rc, 0)
            self.assertIn("dispatch_health=healthy", Path(out_path).read_text())
            self.assertIn("QStash dispatch", Path(summary_path).read_text())

    def test_main_fail_on_issue_flag(self):
        payload = _payload(*[_schedule(sid) for sid in list(health.SCHEDULES)[1:]])

        def fake_get(path):
            return payload if path == "/v2/schedules" else _logs(("DELIVERED", 1796644800001))

        with mock.patch.object(health, "_request_json", side_effect=fake_get), \
             redirect_stdout(io.StringIO()):
            rc = health.main(["--fail-on-issue"])
        self.assertEqual(rc, 1)

    def test_registry_matches_schedule_creators(self):
        import setup_morning_schedule as morning
        import setup_report_schedule as report
        import setup_rights_schedule as rights

        expected = {report.SCHEDULE_ID: report.REPORT_CRON_UTC,
                    morning.SCHEDULE_ID: morning.MORNING_CRON_UTC}
        expected.update({sid: cron for sid, cron, _, _ in rights.SCHEDULES})
        self.assertEqual(health.SCHEDULES, expected)
        self.assertIn("Contents: write", report.__doc__)

    def test_workflow_wires_empty_health_dispatch(self):
        workflow = (BASE_DIR.parent / ".github" / "workflows" / "checkin.yml").read_text(
            encoding="utf-8")
        self.assertIn("- checkin_health", workflow)
        self.assertRegex(workflow, r'checkin_health\)\s+CANDIDATES="none"')
        self.assertIn("Check QStash dispatch health", workflow)
        self.assertIn("python3 scripts/qstash_dispatch_health.py", workflow)
        self.assertIn("github.event.action != 'checkin_rights'", workflow)
        self.assertIn("repair_dispatch", workflow)
        self.assertIn("INPUT_REPAIR_DISPATCH", workflow)
        self.assertIn('${INPUT_REPAIR_DISPATCH:-false}', workflow)
        self.assertIn('schedule_repo_dispatch("checkin_health", 60)', workflow)


if __name__ == "__main__":
    unittest.main()
