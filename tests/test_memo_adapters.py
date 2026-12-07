#!/usr/bin/env python3
"""Both registration paths against the same engine, and the rules that keep a
snapshot trustworthy.

``@blueteool(memo=True)`` and ``@memoized`` must behave identically where it matters:
lookup before execution, one store after it, nothing cached that the tool did not
declare complete, and no snapshot served outside the caller's security partition.
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json
import sqlite3

import pytest
from pydantic import BaseModel, ConfigDict, Field
from typing import Literal

from mcp_server import mcp
from mcp_server.core import memory_engine, memory_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.server_auth import READ_SCOPE, CallerIdentity
from mcp_server.core.tool_decorator import blueteam_tool

BT_NAME = "test_memo_blueteam_probe"
MZ_NAME = "test_memo_memoized_probe"
ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}


class _ProbeInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    value: str = "alpha"
    refresh: bool = False
    response_format: Literal["json", "toon", "markdown"] = "json"
    bypass_redaction: bool = False


@pytest.fixture
def memo_db(tmp_path):
    saved = {field: getattr(config.memory, field) for field in
             ("enabled", "db_path", "memo_enabled", "data_namespace", "tenant_id",
              "memo_ttl_seconds", "memo_db_busy_ms")}
    config.memory.enabled = True
    config.memory.db_path = str(tmp_path / "memory.db")
    config.memory.memo_enabled = True
    config.memory.data_namespace = "test-namespace"
    config.memory.tenant_id = "default"
    config.memory.memo_ttl_seconds = 300
    config.memory.memo_db_busy_ms = 5000
    yield config.memory.db_path
    for field, value in saved.items():
        setattr(config.memory, field, value)


@pytest.fixture
def caller():
    transport = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    token = server_auth.set_caller(
        CallerIdentity("principal-a", frozenset({READ_SCOPE}), authenticated=True))
    yield lambda name="principal-a", scopes=(READ_SCOPE,): server_auth.set_caller(
        CallerIdentity(name, frozenset(scopes), authenticated=True))
    server_auth.reset_caller(token)
    server_auth.reset_transport(transport)


def _outcome(payload, *, completeness="complete", cacheable=True, locators=()):
    return memory_engine.ToolOutcome(completeness=completeness, cacheable=cacheable,
                                     payload=payload,
                                     evidence_locators=list(locators) if locators is not None else None)


def _execute(calls, params, *, completeness="complete", cacheable=True, locators=()):
    calls.append(params.value)
    payload = {"value": params.value, "length": len(params.value)}
    memory_engine.set_outcome(
        _outcome(payload, completeness=completeness, cacheable=cacheable, locators=locators))
    return json.dumps(payload, indent=2)


@pytest.fixture
def bt(memo_db, caller):
    calls = []
    @blueteam_tool(name=BT_NAME, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _ProbeInput) -> str:
        return _execute(calls, params)
    try:
        yield tool, calls
    finally:
        mcp._tool_manager.remove_tool(BT_NAME)


@pytest.fixture
def mz(memo_db, caller):
    calls = []
    @mcp.tool(name=MZ_NAME, annotations=ANNOTATIONS)
    @memory_engine.memoized(tool_name=MZ_NAME)
    async def tool(params: _ProbeInput) -> str:
        return _execute(calls, params)
    try:
        yield tool, calls
    finally:
        mcp._tool_manager.remove_tool(MZ_NAME)


def _body(text: str) -> dict:
    parsed = json.loads(text)
    parsed.pop("_replay", None)
    return parsed


# Both registration paths

def test_blueteam_tool_serves_a_replay(bt):
    tool, calls = bt
    first = asyncio.run(tool(_ProbeInput(value="alpha")))
    second = asyncio.run(tool(_ProbeInput(value="alpha")))

    assert calls == ["alpha"], "the tool must not run twice for one fingerprint"
    assert json.loads(first) == _body(first)
    assert json.loads(second)["_replay"]["replay"] is True
    assert _body(second) == _body(first)


def test_memoized_adapter_serves_a_replay(mz):
    tool, calls = mz
    first = asyncio.run(tool(_ProbeInput(value="beta")))
    second = asyncio.run(tool(_ProbeInput(value="beta")))

    assert calls == ["beta"]
    assert json.loads(second)["_replay"]["replay"] is True
    assert _body(second) == _body(first)


def test_the_two_paths_share_the_same_store(bt, mz):
    bt_tool, bt_calls = bt
    mz_tool, mz_calls = mz
    asyncio.run(bt_tool(_ProbeInput(value="gamma")))
    asyncio.run(mz_tool(_ProbeInput(value="gamma")))

    # Different tool_name is a different request identity, so both ran and stored.
    assert bt_calls == ["gamma"] and mz_calls == ["gamma"]
    assert memory_store.result_memory_stats()["snapshots"] == 2


def test_the_adapter_preserves_the_fastmcp_schema(memo_db, caller):
    """A wrapped tool must register exactly like an unwrapped one: same argument
    schema, same description, same async flag."""
    plain_name = "test_memo_plain_probe"

    @mcp.tool(name=plain_name, annotations=ANNOTATIONS)
    async def plain(params: _ProbeInput) -> str:
        return "{}"

    @mcp.tool(name=MZ_NAME, annotations=ANNOTATIONS)
    @memory_engine.memoized(tool_name=MZ_NAME)
    async def wrapped(params: _ProbeInput) -> str:
        return "{}"

    try:
        plain_tool = mcp._tool_manager.get_tool(plain_name)
        wrapped_tool = mcp._tool_manager.get_tool(MZ_NAME)
        plain_schema = {k: v for k, v in plain_tool.parameters.items() if k != "title"}
        wrapped_schema = {k: v for k, v in wrapped_tool.parameters.items() if k != "title"}
        # Only the derived arg-model title differs, and it follows the Python
        # function name, not the registered tool name.
        assert wrapped_schema == plain_schema
        assert wrapped_tool.description == plain_tool.description
        assert wrapped_tool.is_async is True
    finally:
        mcp._tool_manager.remove_tool(plain_name)
        mcp._tool_manager.remove_tool(MZ_NAME)


# Hit, miss, expiry, refresh

def test_a_different_parameter_is_a_miss(bt):
    tool, calls = bt
    asyncio.run(tool(_ProbeInput(value="one")))
    asyncio.run(tool(_ProbeInput(value="two")))

    assert calls == ["one", "two"]


def test_expiry_runs_the_tool_again(bt):
    tool, calls = bt
    config.memory.memo_ttl_seconds = 0
    asyncio.run(tool(_ProbeInput(value="alpha")))
    asyncio.run(tool(_ProbeInput(value="alpha")))

    assert calls == ["alpha", "alpha"]


def test_refresh_replaces_the_head_and_keeps_the_old_snapshot(bt):
    tool, calls = bt
    asyncio.run(tool(_ProbeInput(value="alpha")))
    baseline = json.loads(asyncio.run(tool(_ProbeInput(value="alpha"))))
    assert baseline["_replay"]["capture_gen"] == 1

    refreshed = json.loads(asyncio.run(tool(_ProbeInput(value="alpha", refresh=True))))
    # A refresh executes and returns a live result, not a replay.
    assert "_replay" not in refreshed
    assert calls == ["alpha", "alpha"]

    third = json.loads(asyncio.run(tool(_ProbeInput(value="alpha"))))
    assert third["_replay"]["capture_gen"] > baseline["_replay"]["capture_gen"]

    old = memory_store.get_snapshot(baseline["_replay"]["memref"])
    assert old is not None and old["superseded_by"] == third["_replay"]["memref"]


def test_replay_metadata_is_complete(bt):
    tool, _ = bt
    asyncio.run(tool(_ProbeInput(value="alpha")))
    meta = json.loads(asyncio.run(tool(_ProbeInput(value="alpha"))))["_replay"]

    assert set(meta) >= {"hit", "replay", "memref", "fingerprint", "stored_at",
                         "age_seconds", "window", "freshness",
                         "ingest_lag_assumed_seconds", "capture_gen"}
    assert meta["hit"] is True and meta["replay"] is True
    assert meta["memref"].startswith("mem:")


# Exclusion rules

def test_a_privileged_request_is_never_memoized(bt):
    tool, calls = bt
    start = asyncio.run(memory_engine.begin(
        memory_engine.MemoPolicy(BT_NAME), _ProbeInput(value="alpha", bypass_redaction=True)))

    assert start.status == "ineligible"
    assert start.detail["reason"] == "bypass_redaction"
    assert start.capture is None and start.replay is None
    assert memory_store.result_memory_stats()["snapshots"] == 0
    assert calls == []


@pytest.mark.parametrize("completeness", ["partial", "failed_shards", "error", "timeout",
                                          "unknown"])
def test_an_incomplete_result_is_never_cached(memo_db, caller, completeness):
    calls = []
    @blueteam_tool(name=BT_NAME, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _ProbeInput) -> str:
        return _execute(calls, params, completeness=completeness)
    try:
        for _ in range(2):
            assert "_replay" not in json.loads(asyncio.run(tool(_ProbeInput(value="alpha"))))
        assert calls == ["alpha", "alpha"]
        assert memory_store.result_memory_stats()["snapshots"] == 0
    finally:
        mcp._tool_manager.remove_tool(BT_NAME)


def test_a_tool_that_declares_itself_uncacheable_is_not_stored(memo_db, caller):
    calls = []
    @blueteam_tool(name=BT_NAME, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _ProbeInput) -> str:
        return _execute(calls, params, cacheable=False)
    try:
        asyncio.run(tool(_ProbeInput(value="alpha")))
        asyncio.run(tool(_ProbeInput(value="alpha")))
        assert calls == ["alpha", "alpha"]
        assert memory_store.result_memory_stats()["snapshots"] == 0
    finally:
        mcp._tool_manager.remove_tool(BT_NAME)


def test_an_unknown_evidence_manifest_is_not_cached(memo_db, caller):
    calls = []
    @blueteam_tool(name=BT_NAME, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _ProbeInput) -> str:
        return _execute(calls, params, locators=None)
    try:
        asyncio.run(tool(_ProbeInput(value="alpha")))
        asyncio.run(tool(_ProbeInput(value="alpha")))
        assert calls == ["alpha", "alpha"]
        assert memory_store.result_memory_stats()["snapshots"] == 0
    finally:
        mcp._tool_manager.remove_tool(BT_NAME)


# Identity and policy

def test_another_principal_cannot_reuse_a_snapshot(bt):
    tool, calls = bt
    asyncio.run(tool(_ProbeInput(value="alpha")))
    server_auth.set_caller(CallerIdentity("principal-b", frozenset({READ_SCOPE}), authenticated=True))
    result = asyncio.run(tool(_ProbeInput(value="alpha")))

    assert calls == ["alpha", "alpha"]
    assert "_replay" not in json.loads(result)


def test_a_caller_without_the_permission_gets_no_snapshot(bt):
    tool, calls = bt
    asyncio.run(tool(_ProbeInput(value="alpha")))
    server_auth.set_caller(CallerIdentity("principal-a", frozenset({"threatintel:report"}),
                                     authenticated=True))
    result = asyncio.run(tool(_ProbeInput(value="alpha")))

    assert calls == ["alpha", "alpha"]
    assert "_replay" not in json.loads(result)


def test_a_changed_policy_fingerprint_is_a_miss(bt, monkeypatch):
    tool, calls = bt
    monkeypatch.setattr(memory_engine, "live_policy_fingerprint", lambda: "policy-a")
    asyncio.run(tool(_ProbeInput(value="alpha")))
    monkeypatch.setattr(memory_engine, "live_policy_fingerprint", lambda: "policy-b")
    result = asyncio.run(tool(_ProbeInput(value="alpha")))

    assert calls == ["alpha", "alpha"]
    assert "_replay" not in json.loads(result)


# Rendering

def test_markdown_is_its_own_render_class(memo_db, caller):
    calls = []

    @blueteam_tool(name=BT_NAME, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _ProbeInput) -> str:
        calls.append((params.value, params.response_format))
        payload = {"value": params.value}
        memory_engine.set_outcome(_outcome(payload, locators=[]))
        if params.response_format == "markdown":
            return f"body for {params.value}"
        return json.dumps(payload, indent=2)

    try:
        fresh = asyncio.run(tool(_ProbeInput(value="alpha", response_format="markdown")))
        replay = asyncio.run(tool(_ProbeInput(value="alpha", response_format="markdown")))
        structured = asyncio.run(tool(_ProbeInput(value="alpha", response_format="json")))

        # markdown: one execution then a replay. json is a separate render class, so
        # it executes rather than inheriting the markdown entry.
        assert calls == [("alpha", "markdown"), ("alpha", "json")]
        assert replay.split("\n---\n", 1)[1] == fresh
        assert json.loads(replay.split("\n---\n", 1)[0])["replay"] is True
        assert "_replay" not in json.loads(structured)
    finally:
        mcp._tool_manager.remove_tool(BT_NAME)


# Failure behaviour

def test_disabled_memory_runs_the_tool_without_a_store(bt):
    tool, calls = bt
    config.memory.memo_enabled = False
    for _ in range(2):
        assert "_replay" not in json.loads(asyncio.run(tool(_ProbeInput(value="alpha"))))

    assert calls == ["alpha", "alpha"]
    assert memory_store.result_memory_stats() == {"enabled": False}


def test_a_locked_database_does_not_fail_the_tool(bt):
    tool, calls = bt
    config.memory.memo_db_busy_ms = 50
    holder = sqlite3.connect(config.memory.db_path, timeout=5)
    try:
        holder.execute("BEGIN IMMEDIATE")
        result = asyncio.run(tool(_ProbeInput(value="alpha")))
    finally:
        holder.rollback()
        holder.close()

    assert json.loads(result)["value"] == "alpha"
    assert calls == ["alpha"]
