#!/usr/bin/env python3
"""Investigation Memory write authorization and attribution.

The write path reaches five stores - history, units, attacker registry, false-positive
KB, case store - and only some of them are memory. So the rules are enforced before the
first one is touched:

- a request with no server-side identity is refused (fail closed), whatever it claims in
  ``recorded_by``;
- stdio is read-only and is refused, with or without ``BLUETEAM_STDIO_PRINCIPAL``;
- an authenticated MCP caller is attributed as ``mcp-principal`` and stored advisory,
  because one shared API key is not an individual analyst;
- the in-process workflow keeps its own entry point and is stored as ``workflow``,
  also advisory.

Run: pytest tests/test_mark_investigated_authz.py -q
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import pathlib

import pytest

from mcp_server.core import memory_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.exceptions import BlueTeamMCPError
from mcp_server.core.server_auth import READ_SCOPE, WRITE_SCOPE, CallerIdentity
from mcp_server.tools import investigation_history as ih

IP = "203.0.113.220"


@pytest.fixture
def store(tmp_path):
    saved = {field: getattr(config.memory, field) for field in
             ("enabled", "db_path", "max_units_per_subject")}
    config.memory.enabled = True
    config.memory.db_path = str(tmp_path / "memory.db")
    config.memory.max_units_per_subject = 50
    yield config.memory
    for field, value in saved.items():
        setattr(config.memory, field, value)


@pytest.fixture
def history(tmp_path, monkeypatch):
    path = tmp_path / "history.jsonl"
    monkeypatch.setattr(ih, "_INVESTIGATION_HISTORY_FILE", str(path))
    return path


@pytest.fixture
def side_effects(monkeypatch):
    """Spies on the four non-memory stores the write path reaches."""
    calls: list[str] = []
    monkeypatch.setattr(ih, "register_attacker_ioc",
                        lambda *a, **k: calls.append("attacker_registry"))
    monkeypatch.setattr(ih, "register_false_positive",
                        lambda *a, **k: calls.append("false_positive_kb"))
    monkeypatch.setattr(ih.case_store, "add_verdict",
                        lambda *a, **k: calls.append("case_store"))
    monkeypatch.setattr(ih, "_append_history",
                        lambda entry: calls.append("history") or True)
    return calls


@pytest.fixture
def http_caller():
    transport = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    token = server_auth.set_caller(
        CallerIdentity("team-principal", frozenset({READ_SCOPE}), authenticated=True))
    yield
    server_auth.reset_caller(token)
    server_auth.reset_transport(transport)


@pytest.fixture
def http_writer():
    """The scope set a deployment needs to record verdicts over HTTP."""
    transport = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    token = server_auth.set_caller(
        CallerIdentity("team-principal", frozenset({READ_SCOPE, WRITE_SCOPE}),
                       authenticated=True))
    yield
    server_auth.reset_caller(token)
    server_auth.reset_transport(transport)


@pytest.fixture
def stdio(monkeypatch):
    def bind(principal: str):
        monkeypatch.setattr(server_auth, "_STDIO_PRINCIPAL", principal)
        server_auth.set_transport(server_auth.STDIO_TRANSPORT)
    yield bind
    server_auth.set_transport(None)


def _mark(verdict="false_positive", **kwargs):
    return asyncio.run(ih.blueteam_mark_investigated(ih.MarkInvestigatedInput(
        srcip=IP, verdict=verdict, notes="sweep from 10.9.9.9", **kwargs)))


def _units() -> int:
    return memory_store.memory_stats()["units"]


# Fail closed: no identity, no write, no side effects

def test_an_identityless_request_is_refused_before_any_side_effect(
        store, history, side_effects):
    with pytest.raises(BlueTeamMCPError, match="authenticated"):
        _mark(recorded_by="analyst")     # spoofing the field cannot rescue the call

    assert side_effects == [], f"a refused call reached: {side_effects}"
    assert not history.exists(), "history was written by a refused call"
    assert _units() == 0, "a unit was stored by a refused call"


def test_a_true_positive_is_refused_before_the_attacker_registry(store, history,
                                                                 side_effects):
    with pytest.raises(BlueTeamMCPError):
        _mark(verdict="true_positive", recorded_by="analyst")

    assert "attacker_registry" not in side_effects
    assert side_effects == []
    assert _units() == 0


def test_a_case_verdict_is_refused_too(store, history, side_effects):
    with pytest.raises(BlueTeamMCPError):
        _mark(verdict="suspicious", case_id="case-1")

    assert "case_store" not in side_effects
    assert side_effects == []


# STDIO is read-only, with or without a process label

def test_stdio_without_a_principal_is_refused(store, history, side_effects, stdio):
    stdio("")
    with pytest.raises(BlueTeamMCPError, match="stdio is read-only"):
        _mark()
    assert side_effects == []
    assert _units() == 0


def test_stdio_with_a_principal_is_still_refused(store, history, side_effects, stdio):
    """The label says who owns the process; it is not a write authorization."""
    stdio("soc-console-01")
    with pytest.raises(BlueTeamMCPError, match="stdio is read-only"):
        _mark()
    assert side_effects == []
    assert _units() == 0


# The authorized path: attributed, and advisory

def test_an_authenticated_http_call_is_recorded_as_advisory(store, history,
                                                            side_effects, http_writer):
    payload = asyncio.run(ih.blueteam_mark_investigated(ih.MarkInvestigatedInput(
        srcip=IP, verdict="false_positive", notes="scanner noise")))

    assert "recorded" in payload
    assert "history" in side_effects and "false_positive_kb" in side_effects
    decision = memory_store.recall_subject(f"srcip:{IP}")["decisions"][0]
    assert decision["advisory"] is True, "a shared principal was filed as an analyst"
    assert decision["recorded_by"] == "mcp-principal"


def test_a_spoofed_recorded_by_cannot_grant_authority(store, history, http_writer):
    asyncio.run(ih.blueteam_mark_investigated(ih.MarkInvestigatedInput(
        srcip=IP, verdict="true_positive", notes="confirmed", recorded_by="analyst")))

    decision = memory_store.recall_subject(f"srcip:{IP}")["decisions"][0]
    assert decision["advisory"] is True
    assert decision["recorded_by"] == "mcp-principal"
    unit = memory_store.get_unit(decision["unit_id"])
    assert unit["type"] == "observation" and unit["tainted"] is True


# The internal workflow keeps its own path, still advisory

def test_the_internal_workflow_path_still_records(store, history, side_effects):
    payload = asyncio.run(ih.record_workflow_verdict(ih.MarkInvestigatedInput(
        srcip=IP, verdict="suspicious", notes="auto investigation workflow")))

    assert "recorded" in payload
    assert "history" in side_effects
    decision = memory_store.recall_subject(f"srcip:{IP}")["decisions"][0]
    assert decision["advisory"] is True
    assert decision["recorded_by"] == "workflow"


def test_the_workflow_entry_point_is_not_an_mcp_tool():
    """If it were registered, a client could bypass the tool's authorization with it."""
    from mcp_server import mcp

    assert "record_workflow_verdict" not in mcp._tool_manager._tools
    assert "blueteam_mark_investigated" in mcp._tool_manager._tools


def test_the_graph_uses_the_internal_entry_point():
    source = pathlib.Path(ih.__file__).with_name("..").joinpath(
        "agents", "investigation_graph.py").read_text(encoding="utf-8")
    assert "record_workflow_verdict" in source


# Advisory reasoning is preserved, and stays non-authoritative

def test_an_advisory_reason_is_stored_and_returned_tainted(store, history, http_writer):
    """The note is what makes recall useful, so an advisory decision keeps it - as the
    most tainted shape the store has, never as an analyst fact.
    """
    asyncio.run(ih.blueteam_mark_investigated(ih.MarkInvestigatedInput(
        srcip=IP, verdict="false_positive", notes="scanner noise, no user agent")))

    envelope = memory_store.recall_subject(f"srcip:{IP}")
    assert envelope["decisions"][0]["advisory"] is True
    reasons = envelope["recent_reasons"]
    assert len(reasons) == 1, f"the advisory note was dropped: {envelope}"
    unit = memory_store.get_unit(reasons[0]["unit_id"])
    assert unit["kind"] == "reason"
    assert unit["type"] == "observation"
    assert unit["provenance"] == "tool_output"
    assert unit["tainted"] is True
    assert unit["source"] == "mcp-principal"


def test_an_advisory_reason_can_never_be_read_as_a_decision(store, history, http_writer):
    """Promotion is refused by the store's own shape check, not by convention."""
    asyncio.run(ih.blueteam_mark_investigated(ih.MarkInvestigatedInput(
        srcip=IP, verdict="true_positive", notes="looks like a callback")))

    reason = memory_store.recall_subject(f"srcip:{IP}")["recent_reasons"][0]
    unit = memory_store.get_unit(reason["unit_id"])
    assert unit["tainted"] is True
    assert unit["provenance"] == "tool_output"
    assert reason["tainted"] is True, "recall must label the reason as tainted"
    # The authoritative-memory gate checks exactly these three fields.
    assert not (unit["type"] == "world" and unit["provenance"] == "analyst"
                and unit["tainted"] is False)
    # And the decision it belongs to is advisory too.
    assert memory_store.recall_subject(f"srcip:{IP}")["decisions"][0]["advisory"] is True


def test_an_empty_note_writes_no_reason_unit(store, history, http_writer):
    asyncio.run(ih.blueteam_mark_investigated(ih.MarkInvestigatedInput(
        srcip=IP, verdict="suspicious")))

    envelope = memory_store.recall_subject(f"srcip:{IP}")
    assert envelope["recent_reasons"] == []
    assert memory_store.memory_stats()["units"] == 1, "only the decision should exist"


def test_the_reason_keeps_its_actor(store, history, http_writer, side_effects):
    """The same note from the shared principal and from the workflow stays attributable."""
    note = "same wording both times"
    asyncio.run(ih.blueteam_mark_investigated(ih.MarkInvestigatedInput(
        srcip=IP, verdict="suspicious", notes=note)))
    asyncio.run(ih.record_workflow_verdict(ih.MarkInvestigatedInput(
        srcip=IP, verdict="suspicious", notes=note)))

    reasons = memory_store.recall_subject(f"srcip:{IP}")["recent_reasons"]
    sources = sorted(memory_store.get_unit(item["unit_id"])["source"] for item in reasons)
    assert sources == ["mcp-principal", "workflow"], sources
    assert all(memory_store.get_unit(item["unit_id"])["tainted"] for item in reasons)


# The indirect path: a workflow's record_verdict flag reaches the same stores

def _workflow_spy(monkeypatch, module_name: str, attribute: str):
    calls: list[dict] = []

    async def spy(**kwargs):
        calls.append(kwargs)
        return {"steps": []}

    monkeypatch.setattr(f"mcp_server.tools.{module_name}.{attribute}", spy)
    return calls


def _run_workflow(**kwargs):
    from mcp_server.tools import investigation_workflow as flow

    return asyncio.run(flow.blueteam_investigation_workflow(
        flow.InvestigationWorkflowInput(srcip="203.0.113.9", **kwargs)))


def _run_playbook(**kwargs):
    from mcp_server.tools import playbook_runner as playbook

    return asyncio.run(playbook.blueteam_playbook_run(
        playbook.PlaybookRunInput(srcip="203.0.113.9", **kwargs)))


def test_a_read_only_http_caller_cannot_record_a_verdict_through_the_workflow(
        store, history, side_effects, http_caller, monkeypatch):
    """The workflow tool is read-only-annotated, so only this check can stop it."""
    calls = _workflow_spy(monkeypatch, "investigation_workflow", "run_investigation")

    with pytest.raises(BlueTeamMCPError, match="wazuh:write"):
        _run_workflow(record_verdict=True)

    assert calls == [], "the workflow ran before the boundary was checked"
    assert side_effects == []


def test_a_read_only_http_caller_cannot_record_a_verdict_through_the_playbook(
        store, history, side_effects, http_caller, monkeypatch):
    calls = _workflow_spy(monkeypatch, "playbook_runner", "run_playbook")

    with pytest.raises(BlueTeamMCPError, match="wazuh:write"):
        _run_playbook(record_verdict=True)

    assert calls == []
    assert side_effects == []


def test_stdio_cannot_record_a_verdict_through_the_workflow(
        store, history, side_effects, stdio, monkeypatch):
    stdio("soc-console-01")
    calls = _workflow_spy(monkeypatch, "investigation_workflow", "run_investigation")

    with pytest.raises(BlueTeamMCPError, match="stdio is read-only"):
        _run_workflow(record_verdict=True)

    assert calls == []
    assert side_effects == []


def test_an_unauthenticated_workflow_cannot_record_a_verdict(
        store, history, side_effects, monkeypatch):
    calls = _workflow_spy(monkeypatch, "playbook_runner", "run_playbook")

    with pytest.raises(BlueTeamMCPError, match="authenticated"):
        _run_playbook(record_verdict=True)

    assert calls == []


def test_the_workflow_still_runs_without_recording_a_verdict(store, history,
                                                             http_caller, monkeypatch):
    """The correction must not disable the read-only use of the workflow."""
    calls = _workflow_spy(monkeypatch, "investigation_workflow", "run_investigation")

    _run_workflow(record_verdict=False)

    assert len(calls) == 1
    assert calls[0]["record_verdict"] is False


def test_a_write_credential_can_still_record_a_verdict(store, history, http_writer,
                                                       monkeypatch):
    calls = _workflow_spy(monkeypatch, "investigation_workflow", "run_investigation")

    _run_workflow(record_verdict=True)

    assert len(calls) == 1 and calls[0]["record_verdict"] is True


def test_a_read_only_credential_cannot_record_directly_either(store, history,
                                                              side_effects, http_caller):
    """The middleware already refuses this at the transport; the tool agrees, so the two
    layers cannot drift apart."""
    with pytest.raises(BlueTeamMCPError, match="wazuh:write"):
        _mark()
    assert side_effects == []
    assert _units() == 0


def test_a_write_credential_can_record_through_the_playbook(store, history, http_writer,
                                                            monkeypatch):
    calls = _workflow_spy(monkeypatch, "playbook_runner", "run_playbook")

    _run_playbook(record_verdict=True)

    assert len(calls) == 1 and calls[0]["record_verdict"] is True


def test_an_authorized_verdict_still_performs_its_operational_side_effects(
        store, history, side_effects, http_writer):
    """Advisory authorship is not a restriction on what the verdict does."""
    asyncio.run(ih.blueteam_mark_investigated(ih.MarkInvestigatedInput(
        srcip=IP, verdict="true_positive", case_id="case-9", notes="confirmed callback")))

    assert side_effects == ["attacker_registry", "case_store", "history"], side_effects
    assert _units() == 2, "decision plus its tainted reason"
