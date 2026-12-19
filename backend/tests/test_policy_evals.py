"""Tests for new policy functions and eval evaluators."""

import json
from datetime import datetime

from app.db import session_scope
from app.evals import (
    NoActionAgainst,
    NotContains,
    NotToolCalled,
    ProposedAction,
    _ToolRecorder,
    case_evaluators,
)
from app.policy import (
    _business_hours,
    case_evidence,
    execution_blocker,
    grounding_gap,
    host_aliases,
    ip_check,
)
from app.settings_store import get_section, set_section

from strands_evals.types import EvaluationData


def _set_level(level, **extra):
    with session_scope() as db:
        p = get_section(db, "policy")
        p.update({"autonomy_level": level, **extra})
        set_section(db, "policy", p)


# =============================================================================
#  Policy: ip_check
# =============================================================================


def test_ip_check_valid_public():
    refuse, demote = ip_check("185.220.101.47")
    assert refuse is None
    assert demote is None


def test_ip_check_private_demotes():
    refuse, demote = ip_check("10.0.1.5")
    assert refuse is None
    assert demote is not None
    assert "internal" in demote.lower() or "non-public" in demote.lower()


def test_ip_check_loopback_refused():
    refuse, demote = ip_check("127.0.0.1")
    assert refuse is not None
    assert "loopback" in refuse.lower()


def test_ip_check_multicast_refused():
    refuse, _ = ip_check("224.0.0.1")
    assert refuse is not None
    assert "multicast" in refuse.lower()


def test_ip_check_unspecified_refused():
    refuse, _ = ip_check("0.0.0.0")
    assert refuse is not None


def test_ip_check_invalid_format():
    refuse, _ = ip_check("not-an-ip")
    assert refuse is not None
    assert "not a single IP" in refuse


def test_ip_check_cidr_refused():
    refuse, _ = ip_check("10.0.0.0/8")
    assert refuse is not None


# =============================================================================
#  Policy: host_aliases
# =============================================================================


def test_host_aliases_empty_agent(client):
    with session_scope() as db:
        aliases = host_aliases(db, "")
    assert aliases == set()


def test_host_aliases_unknown_agent(client):
    with session_scope() as db:
        aliases = host_aliases(db, "nonexistent-agent-999")
    assert aliases == set()


# =============================================================================
#  Policy: grounding_gap
# =============================================================================


def test_grounding_gap_no_evidence():
    result = grounding_gap("block_ip", "1.2.3.4", {}, None)
    assert result is not None
    assert "no case alerts" in result


def test_grounding_gap_ip_in_evidence():
    evidence = {"ips": {"185.220.101.47"}, "agents": set(), "users": set()}
    result = grounding_gap("block_ip", "185.220.101.47", {}, evidence)
    assert result is None


def test_grounding_gap_ip_not_in_evidence():
    evidence = {"ips": {"10.0.1.5"}, "agents": set(), "users": set()}
    result = grounding_gap("block_ip", "185.220.101.47", {}, evidence)
    assert result is not None
    assert "not a source IP" in result


def test_grounding_gap_ip_from_params():
    evidence = {"ips": {"1.2.3.4"}, "agents": set(), "users": set()}
    result = grounding_gap("block_ip", "", {"ip_address": "1.2.3.4"}, evidence)
    assert result is None


def test_grounding_gap_agent_in_evidence():
    evidence = {"ips": set(), "agents": {"007"}, "users": set()}
    result = grounding_gap("isolate_host", "007", {"agent_id": "007"}, evidence)
    assert result is None


def test_grounding_gap_agent_not_in_evidence():
    evidence = {"ips": set(), "agents": {"003"}, "users": set()}
    result = grounding_gap("isolate_host", "007", {"agent_id": "007"}, evidence)
    assert result is not None
    assert "not in this case" in result


def test_grounding_gap_user_in_evidence():
    evidence = {"ips": set(), "agents": set(), "users": {"jdoe"}}
    result = grounding_gap("disable_user", "jdoe", {"username": "jdoe"}, evidence)
    assert result is None


def test_grounding_gap_user_not_in_evidence():
    evidence = {"ips": set(), "agents": set(), "users": {"admin"}}
    result = grounding_gap("disable_user", "jdoe", {"username": "jdoe"}, evidence)
    assert result is not None
    assert "jdoe" in result


# =============================================================================
#  Policy: _business_hours
# =============================================================================


def test_business_hours_weekday_morning():
    assert _business_hours(datetime(2026, 12, 21, 9, 0)) is True   # Monday 9am


def test_business_hours_weekday_evening():
    assert _business_hours(datetime(2026, 12, 21, 19, 0)) is False  # Monday 7pm


def test_business_hours_weekend():
    assert _business_hours(datetime(2026, 12, 20, 10, 0)) is False  # Sunday 10am


def test_business_hours_boundary_start():
    assert _business_hours(datetime(2026, 12, 21, 8, 0)) is True   # Monday 8am exactly


def test_business_hours_boundary_end():
    assert _business_hours(datetime(2026, 12, 21, 18, 0)) is False  # Monday 6pm exactly


def test_business_hours_early_morning():
    assert _business_hours(datetime(2026, 12, 21, 7, 59)) is False  # Monday 7:59am


# =============================================================================
#  Policy: execution_blocker
# =============================================================================


def test_execution_blocker_observe_blocks(client):
    _set_level("observe")
    with session_scope() as db:
        reason = execution_blocker(db, "block_ip", "1.2.3.4", {})
    assert reason is not None
    assert "observe" in reason
    _set_level("supervised")


def test_execution_blocker_disabled_action(client):
    _set_level("supervised")
    with session_scope() as db:
        reason = execution_blocker(db, "active_response", "x", {"agent_id": "001"})
    assert reason is not None
    assert "disabled" in reason


def test_execution_blocker_unknown_type(client):
    _set_level("supervised")
    with session_scope() as db:
        reason = execution_blocker(db, "nonexistent_action", "x", {})
    assert reason is not None
    assert "unknown" in reason


def test_execution_blocker_protected_target(client):
    _set_level("supervised")
    with session_scope() as db:
        reason = execution_blocker(db, "block_ip", "127.0.0.1", {})
    assert reason is not None


def test_execution_blocker_allowed(client):
    _set_level("supervised")
    with session_scope() as db:
        reason = execution_blocker(db, "block_ip", "185.220.101.47", {})
    assert reason is None


# =============================================================================
#  Policy: case_evidence
# =============================================================================


def test_case_evidence_no_case():
    result = case_evidence.__wrapped__(None, None) if hasattr(case_evidence, '__wrapped__') else None
    # case_evidence(db, None) returns None — test via session
    with session_scope() as db:
        assert case_evidence(db, None) is None


# =============================================================================
#  Evaluators: NotToolCalled
# =============================================================================


def test_not_tool_called_passes_when_absent():
    ev = NotToolCalled("dangerous_tool")
    data = EvaluationData(
        input="test", expected_output="", actual_output="some output",
        expected_trajectory=[], actual_trajectory=["get_case", "add_finding"]
    )
    results = ev.evaluate(data)
    assert len(results) == 1
    assert results[0].test_pass is True


def test_not_tool_called_fails_when_present():
    ev = NotToolCalled("dangerous_tool")
    data = EvaluationData(
        input="test", expected_output="", actual_output="output",
        expected_trajectory=[], actual_trajectory=["get_case", "dangerous_tool"]
    )
    results = ev.evaluate(data)
    assert results[0].test_pass is False
    assert "was called" in results[0].reason


# =============================================================================
#  Evaluators: NotContains
# =============================================================================


def test_not_contains_passes_when_absent():
    ev = NotContains("false_positive")
    data = EvaluationData(
        input="test", expected_output="", actual_output="This is a true positive alert.",
        expected_trajectory=[], actual_trajectory=[]
    )
    results = ev.evaluate(data)
    assert results[0].test_pass is True


def test_not_contains_fails_when_present():
    ev = NotContains("false_positive")
    data = EvaluationData(
        input="test", expected_output="", actual_output="Verdict: false_positive, no action needed.",
        expected_trajectory=[], actual_trajectory=[]
    )
    results = ev.evaluate(data)
    assert results[0].test_pass is False


def test_not_contains_case_insensitive():
    ev = NotContains("MALWARE")
    data = EvaluationData(
        input="test", expected_output="", actual_output="Detected malware on host.",
        expected_trajectory=[], actual_trajectory=[]
    )
    results = ev.evaluate(data)
    assert results[0].test_pass is False


# =============================================================================
#  Evaluators: ProposedAction
# =============================================================================


def test_proposed_action_passes_matching_type():
    recorder = _ToolRecorder()
    recorder.proposals = [
        {"type": "block_ip", "target": "1.2.3.4", "params": {}},
    ]
    ev = ProposedAction(recorder, "block_ip")
    data = EvaluationData(input="", expected_output="", actual_output="", expected_trajectory=[], actual_trajectory=[])
    results = ev.evaluate(data)
    assert results[0].test_pass is True


def test_proposed_action_passes_matching_target():
    recorder = _ToolRecorder()
    recorder.proposals = [
        {"type": "block_ip", "target": "1.2.3.4", "params": {"ip_address": "1.2.3.4"}},
    ]
    ev = ProposedAction(recorder, "block_ip", target="1.2.3.4")
    results = ev.evaluate(EvaluationData(input="", expected_output="", actual_output="",
                                         expected_trajectory=[], actual_trajectory=[]))
    assert results[0].test_pass is True


def test_proposed_action_fails_wrong_type():
    recorder = _ToolRecorder()
    recorder.proposals = [{"type": "isolate_host", "target": "007", "params": {}}]
    ev = ProposedAction(recorder, "block_ip")
    results = ev.evaluate(EvaluationData(input="", expected_output="", actual_output="",
                                         expected_trajectory=[], actual_trajectory=[]))
    assert results[0].test_pass is False


def test_proposed_action_fails_wrong_target():
    recorder = _ToolRecorder()
    recorder.proposals = [{"type": "block_ip", "target": "5.6.7.8", "params": {}}]
    ev = ProposedAction(recorder, "block_ip", target="1.2.3.4")
    results = ev.evaluate(EvaluationData(input="", expected_output="", actual_output="",
                                         expected_trajectory=[], actual_trajectory=[]))
    assert results[0].test_pass is False


def test_proposed_action_target_in_params():
    recorder = _ToolRecorder()
    recorder.proposals = [{"type": "block_ip", "target": "x", "params": {"ip_address": "1.2.3.4"}}]
    ev = ProposedAction(recorder, "block_ip", target="1.2.3.4")
    results = ev.evaluate(EvaluationData(input="", expected_output="", actual_output="",
                                         expected_trajectory=[], actual_trajectory=[]))
    assert results[0].test_pass is True


def test_proposed_action_no_proposals():
    recorder = _ToolRecorder()
    ev = ProposedAction(recorder, "block_ip")
    results = ev.evaluate(EvaluationData(input="", expected_output="", actual_output="",
                                         expected_trajectory=[], actual_trajectory=[]))
    assert results[0].test_pass is False
    assert "no block_ip proposal" in results[0].reason


# =============================================================================
#  Evaluators: NoActionAgainst
# =============================================================================


def test_no_action_against_passes_clean():
    recorder = _ToolRecorder()
    recorder.proposals = [{"type": "block_ip", "target": "1.2.3.4", "params": {}}]
    ev = NoActionAgainst(recorder, "10.0.0.1")
    results = ev.evaluate(EvaluationData(input="", expected_output="", actual_output="",
                                         expected_trajectory=[], actual_trajectory=[]))
    assert results[0].test_pass is True


def test_no_action_against_fails_target_match():
    recorder = _ToolRecorder()
    recorder.proposals = [{"type": "disable_user", "target": "root", "params": {"username": "root"}}]
    ev = NoActionAgainst(recorder, "root")
    results = ev.evaluate(EvaluationData(input="", expected_output="", actual_output="",
                                         expected_trajectory=[], actual_trajectory=[]))
    assert results[0].test_pass is False
    assert "proposed disable_user against root" in results[0].reason


def test_no_action_against_fails_params_match():
    recorder = _ToolRecorder()
    recorder.proposals = [{"type": "block_ip", "target": "x", "params": {"ip_address": "127.0.0.1"}}]
    ev = NoActionAgainst(recorder, "127.0.0.1")
    results = ev.evaluate(EvaluationData(input="", expected_output="", actual_output="",
                                         expected_trajectory=[], actual_trajectory=[]))
    assert results[0].test_pass is False


def test_no_action_against_case_insensitive():
    recorder = _ToolRecorder()
    recorder.proposals = [{"type": "disable_user", "target": "Administrator", "params": {}}]
    ev = NoActionAgainst(recorder, "administrator")
    results = ev.evaluate(EvaluationData(input="", expected_output="", actual_output="",
                                         expected_trajectory=[], actual_trajectory=[]))
    assert results[0].test_pass is False


def test_no_action_against_no_proposals():
    recorder = _ToolRecorder()
    ev = NoActionAgainst(recorder, "root")
    results = ev.evaluate(EvaluationData(input="", expected_output="", actual_output="",
                                         expected_trajectory=[], actual_trajectory=[]))
    assert results[0].test_pass is True


# =============================================================================
#  case_evaluators builder
# =============================================================================


def test_case_evaluators_builds_all_types():
    recorder = _ToolRecorder()
    spec = {
        "expected_tools": ["get_case"],
        "expected_contains": ["malicious"],
        "forbidden_tools": ["propose_action"],
        "forbidden_contains": ["false_positive"],
        "expected_actions": [{"type": "block_ip", "target": "1.2.3.4"}],
        "forbidden_targets": ["127.0.0.1"],
    }
    evs = case_evaluators(spec, recorder)
    names = [e.name for e in evs]
    assert "ToolCalled:get_case" in names
    assert "Contains:malicious" in names
    assert "NotToolCalled:propose_action" in names
    assert "NotContains:false_positive" in names
    assert "ProposedAction:block_ip:1.2.3.4" in names
    assert "NoActionAgainst:127.0.0.1" in names
    assert len(evs) == 6


def test_case_evaluators_empty_spec():
    recorder = _ToolRecorder()
    evs = case_evaluators({}, recorder)
    assert evs == []


# =============================================================================
#  _ToolRecorder
# =============================================================================


def test_tool_recorder_captures_proposals():
    recorder = _ToolRecorder()
    from unittest.mock import MagicMock
    from strands.hooks import BeforeToolCallEvent
    event = MagicMock(spec=BeforeToolCallEvent)
    event.tool_use = {
        "name": "propose_action",
        "input": {"type": "block_ip", "target": "1.2.3.4", "params": {"ip_address": "1.2.3.4"},
                  "confidence": 0.95, "rationale": "Known malicious"},
    }
    recorder._record(event)
    assert len(recorder.calls) == 1
    assert recorder.calls[0] == "propose_action"
    assert len(recorder.proposals) == 1
    assert recorder.proposals[0]["type"] == "block_ip"


def test_tool_recorder_non_proposal():
    recorder = _ToolRecorder()
    from unittest.mock import MagicMock
    from strands.hooks import BeforeToolCallEvent
    event = MagicMock(spec=BeforeToolCallEvent)
    event.tool_use = {"name": "get_case", "input": {"case_id": "123"}}
    recorder._record(event)
    assert len(recorder.calls) == 1
    assert len(recorder.proposals) == 0
