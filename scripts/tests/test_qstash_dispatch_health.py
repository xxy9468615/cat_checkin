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


def _schedule(schedule_id, cron=None, paused=False):
    return {
        "scheduleId": schedule_id,
        "cron": cron or health.SCHEDULES[schedule_id],
        "destination": FAKE_DEST,
        "isPaused": paused,
    }


def _payload(*entries):
    return {"schedules": list(entries)}


def _all_schedules(**kwargs):
    return _payload(*[_schedule(sid, **kwargs) for sid in health.SCHEDULES])


def _logs(*entries):
    """Flat /v2/logs shape: one entry per state, repeating messageId."""
    out = []
    for mid, state, epoch, *rest in entries:
        row = {"messageId": mid, "state": state, "time": epoch}
        if rest and rest[0] is not None:
            row["responseStatus"] = rest[0]
        out.append(row)
    return {"logs": out}


DELIVERED_EPOCH = 1796731200000


class TestDispatchHealth(unittest.TestCase):
    def _run(self, schedules_payload, logs_by_sid=None):
        logs_by_sid = logs_by_sid or {}

        def fetch_logs(sid):
            value = logs_by_sid.get(sid)
            if isinstance(value, Exception):
                raise value
            if value is not None:
                return value
            return _logs(("msg_FAKE_DEFAULT", "DELIVERED", DELIVERED_EPOCH))

        return health.check_health(
            fetch_schedules=lambda: schedules_payload, fetch_logs=fetch_logs)

    def _overall(self, result):
        ok, err, rows = result
        return health.summarize(rows, schedules_ok=ok, schedules_error=err)[0], rows

    def test_all_healthy(self):
        overall, rows = self._overall(self._run(_all_schedules()))
        self.assertEqual(overall, "healthy")
        self.assertEqual({r["severity"] for r in rows}, {"healthy"})

    def test_missing_schedule(self):
        payload = _payload(*[_schedule(sid) for sid in list(health.SCHEDULES)[1:]])
        overall, rows = self._overall(self._run(payload))
        self.assertEqual(overall, "missing")
        self.assertEqual(len([r for r in rows if r["severity"] == "missing"]), 1)

    def test_paused_schedule(self):
        payload = _payload(*[
            _schedule(sid, paused=(sid == "cat-checkin-morning"))
            for sid in health.SCHEDULES
        ])
        overall, _ = self._overall(self._run(payload))
        self.assertEqual(overall, "paused")

    def test_401_during_retry_is_auth_failed_immediately(self):
        """GitHub 401s on the first attempt; do not wait for FAILED."""
        sid = "cat-checkin-daily-report"
        logs = {sid: _logs(
            ("msg_NEW", "CREATED", 1001),
            ("msg_NEW", "ACTIVE", 1002),
            ("msg_NEW", "ERROR", 1003, 401),
            ("msg_NEW", "RETRY", 1004),
        )}
        overall, rows = self._overall(self._run(_all_schedules(), logs))
        self.assertEqual(overall, "auth_failed")
        row = next(r for r in rows if r["schedule_id"] == sid)
        self.assertEqual(row["http_status"], 401)
        self.assertEqual(row["message_id"], health.mask_str("msg_NEW", 4, 4))

    def test_newest_failure_is_not_masked_by_array_order(self):
        """The newest message wins even if older DELIVERED is listed last."""
        sid = "cat-checkin-daily-report"
        logs = {sid: _logs(
            ("msg_NEW", "DELIVERED", 2000),
            ("msg_NEW", "FAILED", 3000, 500),
            ("msg_OLD", "DELIVERED", 1000),
        )}
        overall, rows = self._overall(self._run(_all_schedules(), logs))
        self.assertEqual(overall, "terminal_delivery_failed")
        row = next(r for r in rows if r["schedule_id"] == sid)
        self.assertEqual(row["state"], "failed")
        self.assertEqual(row["http_status"], 500)

    def test_newer_pending_message_reports_pending(self):
        """A newer in-flight message is reported as pending, not as failure."""
        sid = "cat-checkin-daily-report"
        logs = {sid: _logs(
            ("msg_NEW", "RETRY", 5000),
            ("msg_OLD", "FAILED", 4000, 500),
        )}
        overall, rows = self._overall(self._run(_all_schedules(), logs))
        row = next(r for r in rows if r["schedule_id"] == sid)
        self.assertEqual(row["state"], "pending")
        self.assertEqual(overall, "unknown")

    def test_in_flight_is_unknown_not_failed(self):
        sid = "cat-checkin-daily-report"
        logs = {sid: _logs(
            ("msg_X", "CREATED", 1000),
            ("msg_X", "ACTIVE", 1001),
            ("msg_X", "ERROR", 1002),
            ("msg_X", "RETRY", 1003),
        )}
        overall, rows = self._overall(self._run(_all_schedules(), logs))
        self.assertEqual(overall, "unknown")
        row = next(r for r in rows if r["schedule_id"] == sid)
        self.assertEqual(row["severity"], "unknown")

    def test_log_read_failure_is_unknown_not_failure(self):
        sid = "cat-checkin-daily-report"
        logs = {sid: health.ControlPlaneError("http_500")}
        overall, rows = self._overall(self._run(_all_schedules(), logs))
        self.assertEqual(overall, "unknown")
        self.assertEqual(len([r for r in rows if r["severity"] == "unknown"]), 1)

    def test_schedules_auth_error_is_actionable(self):
        def raise_auth():
            raise health.ControlPlaneError("http_401")

        ok, err, rows = health.check_health(fetch_schedules=raise_auth)
        self.assertEqual(health.summarize(rows, schedules_ok=ok,
                                          schedules_error=err)[0], "auth_failed")

    def test_missing_credentials_is_actionable(self):
        def raise_missing():
            raise health.ControlPlaneError("missing_credentials")

        ok, err, rows = health.check_health(fetch_schedules=raise_missing)
        self.assertEqual(health.summarize(rows, schedules_ok=ok,
                                          schedules_error=err)[0], "auth_failed")

    def test_delivered_after_a_401_attempt_is_healthy(self):
        """QStash can recover a single rejected attempt; DELIVERED wins."""
        sid = "cat-checkin-daily-report"
        logs = {sid: _logs(
            ("msg_R", "ERROR", 1000, 401),
            ("msg_R", "RETRY", 1001),
            ("msg_R", "DELIVERED", 1002),
        )}
        overall, rows = self._overall(self._run(_all_schedules(), logs))
        row = next(r for r in rows if r["schedule_id"] == sid)
        self.assertEqual(row["severity"], "healthy")
        self.assertIsNone(row["http_status"])
        self.assertEqual(overall, "healthy")

    def test_unreadable_timestamp_never_reports_healthy(self):
        """Without timestamps the newest message cannot be proven; stay unknown."""
        sid = "cat-checkin-daily-report"
        logs = {sid: {"logs": [
            {"messageId": "msg_U", "state": "DELIVERED", "time": ""},
        ]}}
        overall, rows = self._overall(self._run(_all_schedules(), logs))
        row = next(r for r in rows if r["schedule_id"] == sid)
        self.assertEqual(row["severity"], "unknown")
        self.assertEqual(overall, "unknown")

    def test_partly_untimed_group_is_unknown_not_healthy(self):
        """One untimed event breaks ordering; never report the old DELIVERED."""
        sid = "cat-checkin-daily-report"
        logs = {sid: {"logs": [
            {"messageId": "msg_P", "state": "DELIVERED", "time": 1000},
            {"messageId": "msg_P", "state": "ERROR", "time": "", "responseStatus": 500},
        ]}}
        overall, rows = self._overall(self._run(_all_schedules(), logs))
        row = next(r for r in rows if r["schedule_id"] == sid)
        self.assertEqual(row["severity"], "unknown")
        self.assertEqual(overall, "unknown")

    def test_malformed_schedules_response_is_unknown_not_missing(self):
        overall, rows = self._overall(self._run({"unexpected": {"a": 1}}))
        self.assertEqual(overall, "unknown")
        self.assertEqual(rows, [])

    def test_empty_schedule_list_is_missing(self):
        overall, rows = self._overall(self._run({"schedules": []}))
        self.assertEqual(overall, "missing")
        self.assertEqual(len(rows), len(health.SCHEDULES))

    def test_cron_mismatch_is_configuration_error(self):
        payload = _payload(*[_schedule(sid, cron="5 5 * * *") for sid in health.SCHEDULES])
        overall, _ = self._overall(self._run(payload))
        self.assertEqual(overall, "configuration_error")

    def test_rendered_timestamp_is_accepted(self):
        sid = "cat-checkin-daily-report"
        nested = {"logs": [{"messageId": "msg_T", "events": [
            {"state": "CREATED", "time": "12/7/2026, 8:00:01 PM GMT+8 (1796644801569)"},
            {"state": "ERROR", "time": "12/7/2026, 8:35:34 PM GMT+8 (1796646934964)",
             "responseStatus": 401},
            {"state": "FAILED", "time": "12/7/2026, 8:35:34 PM GMT+8 (1796646934965)"},
        ]}]}
        overall, rows = self._overall(self._run(_all_schedules(), {sid: nested}))
        self.assertEqual(overall, "auth_failed")

    def test_delivered_with_no_status_is_healthy(self):
        sid = "cat-checkin-daily-report"
        logs = {sid: _logs(("msg_D", "DELIVERED", 1000))}
        overall, rows = self._overall(self._run(_all_schedules(), logs))
        row = next(r for r in rows if r["schedule_id"] == sid)
        self.assertEqual(row["severity"], "healthy")
        self.assertIsNone(row["http_status"])

    def test_no_retry_on_read_failure(self):
        """A failed log read is surfaced once per schedule; never retried."""
        calls = []

        def fetch_logs(sid):
            calls.append(sid)
            raise health.ControlPlaneError("request_error")

        ok, err, rows = health.check_health(
            fetch_schedules=lambda: _all_schedules(), fetch_logs=fetch_logs)
        overall = health.summarize(rows, schedules_ok=ok, schedules_error=err)[0]
        self.assertEqual(overall, "unknown")
        self.assertEqual(sorted(calls), sorted(health.SCHEDULES))

    def test_render_lines_do_not_leak_sensitive_data(self):
        sid = "cat-checkin-daily-report"
        logs = {sid: _logs(("msg_FAKE00000000LEAK", "ERROR", 1000, 401),
                           ("msg_FAKE00000000LEAK", "RETRY", 1001))}
        overall, rows = self._overall(self._run(_all_schedules(), logs))
        reason = health.summarize(rows, True, "")[1]
        out = "\n".join(health.render_lines(rows, overall, reason))
        self.assertIn("***", out)
        self.assertNotIn("msg_FAKE00000000LEAK", out)
        self.assertNotIn(FAKE_DEST, out)
        self.assertNotIn(FAKE_AUTH, out)
        self.assertNotIn("Bad credentials", out)

    def test_main_writes_outputs_and_summary(self):
        payload = _all_schedules()
        delivered = _logs(("msg_FAKE_DEFAULT", "DELIVERED", DELIVERED_EPOCH))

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
            return payload if path == "/v2/schedules" else _logs(
                ("msg_FAKE_DEFAULT", "DELIVERED", DELIVERED_EPOCH))

        with mock.patch.object(health, "_request_json", side_effect=fake_get), \
             redirect_stdout(io.StringIO()):
            rc = health.main(["--fail-on-issue"])
        self.assertEqual(rc, 1)

    def test_request_makes_a_single_attempt(self):
        """The diagnostic must not retry inside the run (retries=1)."""
        fake_resp = mock.Mock(code=200)
        fake_resp.json.return_value = {"schedules": []}
        env = {"QSTASH_URL": "https://qstash.example", "QSTASH_TOKEN": "V1.0FAKE"}
        with mock.patch.object(health, "Http") as http_cls, \
             mock.patch.dict(os.environ, env, clear=False):
            http_cls.return_value.request.return_value = fake_resp
            health._request_json("/v2/schedules")
            self.assertEqual(
                http_cls.return_value.request.call_args.kwargs.get("retries"), 1)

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
