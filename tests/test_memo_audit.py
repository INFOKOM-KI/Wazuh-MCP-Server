#!/usr/bin/env python3
"""Both registration patterns leave an audit trail, one entry per invocation.

``@memoized`` had no audit at all: a miss was invisible, and only the hit path in
``begin()`` produced a record. The wrapper now logs the miss and leaves the hit to
``begin()``, so one call is one entry either way.
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json

import pytest
from pydantic import BaseModel, ConfigDict
from typing import Literal, Optional

from mcp_server import mcp
from mcp_server.core import audit, memory_engine, memory_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.server_auth import READ_SCOPE, CallerIdentity
from mcp_server.core.tool_decorator import blueteam_tool

MZ_NAME = "test_audit_memoized"
BT_NAME = "test_audit_blueteam"
NONCE = "zq-audit-nonce-91x"
ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}


class _NestedInput(BaseModel):
    """A tool input with nested, non-scalar parameters."""
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    value: str = "alpha"
    filters: Optional[dict] = None
    layers: Optional[list] = None
    refresh: bool = False
    response_format: Literal["json", "markdown"] = "json"


class _Input(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    value: str = "alpha"
    refresh: bool = False
    response_format: Literal["json", "markdown"] = "json"
    forensic_token: Optional[str] = None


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
    config.memory.analysis_ttl_seconds = 7776000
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


@pytest.fixture
def entries(monkeypatch):
    class _Sink:
        def __init__(self):
            self.items = []

        def put(self, item):
            self.items.append(item)

    sink = _Sink()
    monkeypatch.setattr(audit, "BLUETEAM_AUDIT_LOG", "audit.jsonl")
    monkeypatch.setattr(audit, "_ensure_audit_worker", lambda: None)
    monkeypatch.setattr(audit, "_AUDIT_QUEUE", sink)
    return sink


def _memoized_tool():
    @mcp.tool(name=MZ_NAME, annotations=ANNOTATIONS)
    @memory_engine.memoized(tool_name=MZ_NAME)
    async def tool(params: _Input):
        payload = {"value": params.value}
        memory_engine.set_outcome(memory_engine.ToolOutcome(
            completeness="complete", cacheable=True, payload=payload,
            evidence_locators=[]))
        return json.dumps(payload)

    return tool


def _blueteam_tool():
    @blueteam_tool(name=BT_NAME, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _Input):
        payload = {"value": params.value}
        memory_engine.set_outcome(memory_engine.ToolOutcome(
            completeness="complete", cacheable=True, payload=payload,
            evidence_locators=[]))
        return json.dumps(payload)

    return tool


def test_a_miss_and_a_hit_each_audit_once(memo_db, entries):
    tool = _memoized_tool()
    try:
        asyncio.run(tool(_Input(value="alpha")))     # miss
        asyncio.run(tool(_Input(value="alpha")))     # hit
    finally:
        mcp._tool_manager.remove_tool(MZ_NAME)

    mine = [entry for entry in entries.items if entry.get("tool") == MZ_NAME]
    assert len(mine) == 2, "one entry per invocation, not zero and not two on a hit"
    assert mine[0].get("phase") != "replay"
    assert mine[1].get("phase") == "replay"


def test_a_forensic_token_is_filtered_from_both_paths(memo_db, entries):
    tool = _memoized_tool()
    try:
        asyncio.run(tool(_Input(value="alpha", forensic_token=NONCE)))
        asyncio.run(tool(_Input(value="alpha")))
    finally:
        mcp._tool_manager.remove_tool(MZ_NAME)

    assert NONCE not in json.dumps(entries.items)


def test_the_decorated_path_still_audits(memo_db, entries):
    tool = _blueteam_tool()
    try:
        asyncio.run(tool(_Input(value="beta")))
    finally:
        mcp._tool_manager.remove_tool(BT_NAME)

    mine = [entry for entry in entries.items if entry.get("tool") == BT_NAME]
    assert mine, "blueteam_tool's audit behaviour is unchanged"
    assert NONCE not in json.dumps(mine)


def test_a_memoized_call_does_not_duplicate_the_replay_entry(memo_db, entries):
    tool = _memoized_tool()
    try:
        asyncio.run(tool(_Input(value="gamma")))
        before = len([e for e in entries.items if e.get("tool") == MZ_NAME])
        asyncio.run(tool(_Input(value="gamma")))
        after = len([e for e in entries.items if e.get("tool") == MZ_NAME])
    finally:
        mcp._tool_manager.remove_tool(MZ_NAME)

    assert before == 1 and after == 2


# The audit boundary filters nested secrets itself

def _nested_tool(name, calls):
    @blueteam_tool(name=name, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _NestedInput):
        calls.append(params.value)
        payload = {"value": params.value}
        memory_engine.set_outcome(memory_engine.ToolOutcome(
            completeness="complete", cacheable=True, payload=payload,
            evidence_locators=[]))
        return json.dumps(payload)

    return tool


def test_a_nested_token_never_reaches_the_audit_record(memo_db, entries):
    calls = []
    tool = _nested_tool("test_nested_dict_audit", calls)
    try:
        result = asyncio.run(tool(_NestedInput(
            filters={"forensic_token": NONCE, "rule_ids": ["5710"]})))
    finally:
        mcp._tool_manager.remove_tool("test_nested_dict_audit")

    assert json.loads(result) == {"value": "alpha"}, "the tool still runs"
    assert calls == ["alpha"]
    mine = [entry for entry in entries.items if entry.get("tool") == "test_nested_dict_audit"]
    assert len(mine) == 1, "the audit entry is not suppressed"
    assert NONCE not in json.dumps(mine)
    assert "5710" in json.dumps(mine), "non-secret nested values stay auditable"
    assert memory_store.result_memory_stats()["snapshots"] == 0
    started = asyncio.run(memory_engine.begin(
        memory_engine.MemoPolicy("probe"),
        _NestedInput(filters={"forensic_token": NONCE})))
    assert started.status == "ineligible"
    assert started.detail["reason"] == "forensic_token"


def test_a_nested_token_in_a_list_never_reaches_the_audit_record(memo_db, entries):
    calls = []
    tool = _nested_tool("test_nested_list_audit", calls)
    try:
        asyncio.run(tool(_NestedInput(layers=[{"forensic_token": NONCE}, {"name": "layer-a"}])))
    finally:
        mcp._tool_manager.remove_tool("test_nested_list_audit")

    mine = [entry for entry in entries.items if entry.get("tool") == "test_nested_list_audit"]
    assert len(mine) == 1
    assert NONCE not in json.dumps(mine)
    assert "layer-a" in json.dumps(mine)


def test_the_audit_boundary_enforces_recursive_filtering(entries):
    caller_params = {
        "value": "alpha",
        "filters": {"forensic_token": NONCE, "rule_ids": ["5710"]},
        "layers": [{"key": NONCE}, {"name": "layer-a"}],
        "packages": ({"api_key": NONCE},),
    }

    audit._audit_log("test_direct_audit", caller_params)

    entry = [e for e in entries.items if e.get("tool") == "test_direct_audit"][0]
    assert NONCE not in json.dumps(entry)
    assert "5710" in json.dumps(entry) and "layer-a" in json.dumps(entry)
    assert caller_params["filters"]["forensic_token"] == NONCE, "input not mutated"
    assert caller_params["layers"][0]["key"] == NONCE
