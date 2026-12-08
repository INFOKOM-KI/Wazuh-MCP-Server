#!/usr/bin/env python3
"""L2 retention is its own policy, not a copy of the snapshot cache.

An analysis is the record of a conclusion. A snapshot is a short-lived copy of one
tool result. They share a database, not a lifetime. These tests pin both, at the store
boundary and through the production engine path, so a later refactor cannot quietly
tie the record's life to a five-minute cache.
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json
import sqlite3
from datetime import datetime

import pytest
from pydantic import BaseModel, ConfigDict

from mcp_server import mcp
from mcp_server.core import memory_engine, memory_store, server_auth
from mcp_server.core.config import MemoryConfig, config
from mcp_server.core.exceptions import ConfigurationError
from mcp_server.core.server_auth import READ_SCOPE, CallerIdentity
from mcp_server.core.tool_decorator import blueteam_tool

NAME = "test_ttl_probe"
ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}
SUBJECT = "srcip:203.0.113.5"
STAMP = "%Y-%m-%dT%H:%M:%SZ"

NINETY_DAYS = 7776000


class _Input(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    value: str = "alpha"
    refresh: bool = False
    response_format: str = "json"


def _seconds(start: str, end: str) -> float:
    return (datetime.strptime(end, STAMP) - datetime.strptime(start, STAMP)).total_seconds()


@pytest.fixture
def memo_db(tmp_path):
    saved = {field: getattr(config.memory, field) for field in
             ("enabled", "db_path", "memo_enabled", "data_namespace", "tenant_id",
              "memo_ttl_seconds", "analysis_ttl_seconds", "memo_db_busy_ms")}
    config.memory.enabled = True
    config.memory.db_path = str(tmp_path / "memory.db")
    config.memory.memo_enabled = True
    config.memory.data_namespace = "test-namespace"
    config.memory.tenant_id = "default"
    config.memory.memo_ttl_seconds = 300
    config.memory.analysis_ttl_seconds = NINETY_DAYS
    config.memory.memo_db_busy_ms = 5000
    yield config.memory.db_path
    for field, value in saved.items():
        setattr(config.memory, field, value)


@pytest.fixture(autouse=True)
def _context():
    transport = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    caller = server_auth.set_caller(
        CallerIdentity("principal-a", frozenset({READ_SCOPE}), authenticated=True))
    yield
    server_auth.reset_caller(caller)
    server_auth.reset_transport(transport)


def _capture():
    @blueteam_tool(name=NAME, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _Input) -> str:
        payload = {"value": params.value}
        memory_engine.set_outcome(memory_engine.ToolOutcome(
            completeness="complete", cacheable=True, payload=payload,
            evidence_locators=[],
            analysis=memory_engine.AnalysisScope(
                analysis_type="triage", claim_class="enrichment", subject=SUBJECT,
                verdict="suspicious", summary="ttl fixture")))
        return json.dumps(payload)

    try:
        asyncio.run(tool(_Input()))
    finally:
        mcp._tool_manager.remove_tool(NAME)


def _partition() -> str:
    return memory_engine.caller_partition(
        CallerIdentity("principal-a", frozenset({READ_SCOPE}), authenticated=True), "read")


def _analysis_ttl_seconds() -> float:
    row = memory_store.analyses_for_subject(SUBJECT, _partition())[0]
    return _seconds(row["created_at"], row["expires_at"])


def _snapshot_ttl_seconds() -> float:
    with sqlite3.connect(config.memory.db_path) as conn:
        created, expires = conn.execute(
            "SELECT created_at, expires_at FROM memory_ref "
            "ORDER BY created_gen DESC LIMIT 1").fetchone()
    return _seconds(created, expires)


# The policy itself

def test_default_analysis_retention_is_ninety_days():
    assert MemoryConfig().analysis_ttl_seconds == NINETY_DAYS
    assert MemoryConfig().memo_ttl_seconds == 300


def test_the_environment_variable_is_read_and_validated(monkeypatch):
    monkeypatch.setenv("BLUETEAM_ANALYSIS_TTL_SECONDS", "86400")
    assert MemoryConfig.from_env().analysis_ttl_seconds == 86400

    monkeypatch.setenv("BLUETEAM_ANALYSIS_TTL_SECONDS", "-1")
    with pytest.raises(ConfigurationError, match="BLUETEAM_ANALYSIS_TTL_SECONDS"):
        MemoryConfig.from_env().validate()


# Both paths

def test_the_store_default_is_the_analysis_ttl_not_the_memo_ttl(memo_db):
    _capture()

    assert _analysis_ttl_seconds() == NINETY_DAYS
    assert _snapshot_ttl_seconds() == 300, "the snapshot keeps the memo TTL"


def test_the_engine_path_passes_the_configured_ttl(memo_db):
    config.memory.analysis_ttl_seconds = 3600

    _capture()

    assert _analysis_ttl_seconds() == 3600


def test_changing_the_policy_changes_expiration(memo_db):
    config.memory.analysis_ttl_seconds = 7200
    _capture()
    assert _analysis_ttl_seconds() == 7200

    config.memory.analysis_ttl_seconds = 600
    STATE_SUBJECT = "srcip:198.51.100.9"
    original = memory_engine.AnalysisScope

    @blueteam_tool(name=NAME, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _Input) -> str:
        payload = {"value": params.value}
        memory_engine.set_outcome(memory_engine.ToolOutcome(
            completeness="complete", cacheable=True, payload=payload,
            evidence_locators=[],
            analysis=original(analysis_type="triage", claim_class="enrichment",
                              subject=STATE_SUBJECT, verdict="suspicious")))
        return json.dumps(payload)

    try:
        asyncio.run(tool(_Input(value="second")))
    finally:
        mcp._tool_manager.remove_tool(NAME)

    rows = memory_store.analyses_for_subject(STATE_SUBJECT, _partition())
    assert _seconds(rows[0]["created_at"], rows[0]["expires_at"]) == 600


def test_an_explicit_override_wins(memo_db):
    manifest_hash, manifest_state = memory_store.evidence_manifest([])
    head = memory_store.allocate_capture_gen()

    memory_engine.record(capture_gen=head, memo_key="override-key",
                         security_partition=_partition(),
                         policy_fingerprint=memory_engine.live_policy_fingerprint(),
                         tool_name="ttl", payload={"v": 1},
                         evidence_manifest_hash=manifest_hash,
                         manifest_state=manifest_state)
    memory_store.record_analysis(
        analysis_id="c" * 40, analysis_type="triage", claim_class="enrichment",
        subject=SUBJECT, subject_kind="srcip", security_partition=_partition(),
        policy_fingerprint=memory_engine.live_policy_fingerprint(),
        payload_id=memory_store.current_head("override-key")["current_payload_id"],
        created_gen=head, assessment_status="complete", freshness_state="open_window",
        evidence_manifest_hash=manifest_hash, manifest_state=manifest_state,
        ttl_seconds=60)

    row = memory_store.get_analysis("c" * 40)
    assert _seconds(row["created_at"], row["expires_at"]) == 60


# Pruning follows the analysis policy, not the cache

def test_pruning_ignores_the_lapsed_snapshot_ttl(memo_db):
    config.memory.memo_ttl_seconds = 0
    _capture()

    report = memory_store.prune_analyses()

    assert report["expired"] == [], "the analysis outlives the snapshot"


def test_pruning_reclaims_after_the_analysis_ttl(memo_db):
    config.memory.analysis_ttl_seconds = 0
    _capture()

    report = memory_store.prune_analyses()

    assert len(report["expired"]) == 1


def test_a_zero_ttl_means_written_already_expired(memo_db):
    config.memory.analysis_ttl_seconds = 0
    _capture()
    # Read it by id: analyses_for_subject filters expired rows by contract, so it
    # could not observe the state this test is about.
    with sqlite3.connect(config.memory.db_path) as conn:
        analysis_id = conn.execute(
            "SELECT analysis_id FROM analysis ORDER BY created_gen DESC LIMIT 1"
        ).fetchone()[0]
    row = memory_store.get_analysis(analysis_id)
    assert row is not None, "fixture: nothing was written"
    assert row["expires_at"] == row["created_at"], "stored, then immediately stale"
    assert memory_engine.analysis_is_current(
        row, _partition(), memory_engine.live_policy_fingerprint()) is False
