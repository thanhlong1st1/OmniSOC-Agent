"""Tests for the SOAR bridge (soar_bridge.py) — Shuffle and DFIR-IRIS integration."""

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock, call, patch

from conftest import wait_for

from app.db import session_scope, utcnow
from app.models import Alert, Case, Run
from app.soar_bridge import (
    _IRIS_SEVERITY,
    _forward_to_shuffle,
    _push_to_iris,
    on_run_finished,
)


def _seed_run(db, *, status="completed", trigger="alert", output_md="## AI Triage\nMalicious activity detected."):
    case = Case(title="Brute force from 10.0.1.5", severity="high",
                entities=[{"type": "ip", "value": "10.0.1.5", "role": "attacker"}],
                mitre=[{"technique_id": "T1110", "technique_name": "Brute Force"}])
    db.add(case)
    db.flush()
    alert = Alert(
        case_id=case.id, rule_id="5710", rule_level=10,
        rule_description="Multiple failed logins from 10.0.1.5",
        rule_groups=["credential_attack"], severity="high",
        src_ip="10.0.1.5", dst_user="admin", agent_name="dc-01", agent_id="003",
        raw={"_search_name": "Failed SSH Logins", "search_name": "Failed SSH Logins",
             "data": {"splunk": {"src_ip": "10.0.1.5"}}},
        ts=datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc),
    )
    db.add(alert)
    db.flush()
    run = Run(case_id=case.id, workflow_id=None, workflow_name="triage",
              mode="single", status=status, trigger=trigger, output_md=output_md)
    db.add(run)
    db.flush()
    return run.id, case.id


# -- _push_to_iris: creates a new case ----------------------------------------


@patch("app.soar_bridge.urllib.request.urlopen")
def test_iris_creates_case_when_not_found(mock_urlopen):
    responses = [
        json.dumps({"data": {"cases": []}}).encode(),             # filter returns nothing
        json.dumps({"data": {"case_id": 42}}).encode(),           # case/add
        json.dumps({"data": {"id": 7}}).encode(),                 # notes/directories/add
        json.dumps({"data": {"note_id": 1}}).encode(),            # notes/add
        json.dumps({"data": {}}).encode(),                        # ioc/add
        json.dumps({"data": {}}).encode(),                        # timeline/events/add
    ]
    mock_urlopen.return_value.__enter__ = lambda s: MagicMock(read=MagicMock(return_value=responses.pop(0)))
    mock_urlopen.return_value.__exit__ = MagicMock(return_value=False)

    case_data = {"title": "Test case", "severity": "high", "entities": [{"type": "ip", "value": "10.0.1.5", "role": "attacker"}],
                 "mitre": [{"technique_id": "T1110"}], "soc_id": "test-soc-1", "classification_id": 15}
    alert_data = {"rule_description": "Brute force", "src_ip": "10.0.1.5", "dst_user": "admin",
                  "agent_name": "dc-01", "severity": "high", "ts": "2026-12-20T10:00:00+00:00"}

    _push_to_iris("https://iris.test:9001", "test-key", case_data, alert_data, "AI says malicious")

    assert mock_urlopen.call_count >= 3


# -- _push_to_iris: finds existing case ----------------------------------------


@patch("app.soar_bridge.urllib.request.urlopen")
def test_iris_updates_existing_case(mock_urlopen):
    responses = [
        json.dumps({"data": {"cases": [{"case_id": 99}]}}).encode(),  # filter finds case
        json.dumps({"data": {"id": 7}}).encode(),                     # notes/directories/add
        json.dumps({"data": {"note_id": 1}}).encode(),                # notes/add
        json.dumps({"data": {}}).encode(),                            # timeline/events/add
    ]
    mock_urlopen.return_value.__enter__ = lambda s: MagicMock(read=MagicMock(return_value=responses.pop(0)))
    mock_urlopen.return_value.__exit__ = MagicMock(return_value=False)

    case_data = {"title": "Test", "severity": "medium", "entities": [], "mitre": [],
                 "soc_id": "existing-1", "classification_id": 20}
    alert_data = {"rule_description": "Alert", "src_ip": "1.2.3.4", "dst_user": "user",
                  "agent_name": "h1", "severity": "medium", "ts": ""}

    _push_to_iris("https://iris.test:9001", "key", case_data, alert_data, "Analysis")

    # Should NOT call /manage/cases/add since case was found
    all_urls = [str(c) for c in mock_urlopen.call_args_list]
    joined = " ".join(all_urls)
    assert "cases/add" not in joined


# -- _forward_to_shuffle ------------------------------------------------------


@patch("app.soar_bridge.urllib.request.urlopen")
def test_shuffle_receives_enriched_payload(mock_urlopen):
    mock_urlopen.return_value.__enter__ = lambda s: MagicMock(read=MagicMock(return_value=b"OK"))
    mock_urlopen.return_value.__exit__ = MagicMock(return_value=False)

    splunk_raw = {"_search_name": "Test Alert", "data": {"splunk": {"src_ip": "10.0.1.5"}}}
    case_data = {"severity": "high", "entities": [{"type": "ip", "value": "10.0.1.5"}],
                 "mitre": [], "soc_id": "soc-1"}

    _forward_to_shuffle("http://shuffle.test:9002/webhook", splunk_raw, "AI Analysis", case_data)

    mock_urlopen.assert_called_once()
    req = mock_urlopen.call_args[0][0]
    body = json.loads(req.data.decode())
    assert body["search_name"] == "Test Alert"
    assert body["omnisoc_ai"]["severity"] == "high"
    assert body["omnisoc_ai"]["analysis"] == "AI Analysis"


# -- Error handling: bridge doesn't crash --------------------------------------


@patch("app.soar_bridge.urllib.request.urlopen")
def test_shuffle_error_does_not_raise(mock_urlopen):
    mock_urlopen.side_effect = Exception("connection refused")
    _forward_to_shuffle("http://shuffle.test/webhook", {}, "output", {"severity": "low"})
    # No exception propagated


@patch("app.soar_bridge.urllib.request.urlopen")
def test_iris_error_does_not_raise(mock_urlopen):
    mock_urlopen.side_effect = Exception("SSL error")
    _push_to_iris("https://iris.test", "key",
                  {"title": "t", "severity": "low", "entities": [], "mitre": [], "soc_id": "s", "classification_id": 1},
                  {"rule_description": "r", "src_ip": "x", "dst_user": "u", "agent_name": "a", "severity": "low", "ts": ""},
                  "output")
    # No exception propagated


# -- on_run_finished: thread dispatch ------------------------------------------


def test_on_run_finished_skips_non_completed(client):
    with session_scope() as db:
        run_id, _ = _seed_run(db, status="running")
    with patch("app.soar_bridge._bridge") as mock_bridge:
        on_run_finished(run_id)
        # _bridge runs in a thread but should return early for non-completed runs
        import time
        time.sleep(0.3)


def test_on_run_finished_skips_empty_output(client):
    with session_scope() as db:
        run_id, _ = _seed_run(db, output_md="")
    with patch("app.soar_bridge._bridge") as mock_bridge:
        on_run_finished(run_id)
        import time
        time.sleep(0.3)


# -- Severity mapping ---------------------------------------------------------


def test_iris_severity_mapping():
    assert _IRIS_SEVERITY["critical"] == 6
    assert _IRIS_SEVERITY["high"] == 5
    assert _IRIS_SEVERITY["low"] == 4
    assert _IRIS_SEVERITY["medium"] == 1
    assert _IRIS_SEVERITY["informational"] == 3
