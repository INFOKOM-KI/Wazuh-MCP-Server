#!/usr/bin/env python3
"""Outcome lifetime and exception boundaries in the memo adapters.

The ContextVar must look the same before and after every call, whatever the tool
did: returned, raised, was cancelled, or never ran because a snapshot was served.
Storage failures degrade to a miss or a skipped write; a tool error, a cancellation,
and an authentication refusal keep their own behaviour.
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json

import pytest
from pydantic import BaseModel, ConfigDict

from mcp_server import mcp
from mcp_server.core import memory_engine, memory_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.exceptions import BlueTeamMCPError
from mcp_server.core.server_auth import READ_SCOPE, CallerIdentity
from mcp_server.core.tool_decorator import blueteam_tool

NAME = "test_memo_lifecycle_probe"
ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}
BEHAVIOR = {"mode": "ok"}


class _Input(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    value: str = "alpha"
    refresh: bool = False
    response_format: str = "json"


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
    yield
    server_auth.reset_caller(token)
    server_auth.reset_transport(transport)


@pytest.fixture
def probe(memo_db, caller):
    BEHAVIOR["mode"] = "ok"

    @blueteam_tool(name=NAME, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _Input) -> str:
        if BEHAVIOR["mode"] == "mcp_error":
            raise BlueTeamMCPError("upstream said no")
        if BEHAVIOR["mode"] == "runtime":
            raise RuntimeError("boom")
        if BEHAVIOR["mode"] == "cancel":
            raise asyncio.CancelledError()
        payload = {"value": params.value}
        memory_engine.set_outcome(memory_engine.ToolOutcome(
            completeness="complete", cacheable=True, payload=payload,
            evidence_locators=[]))
        return json.dumps(payload, indent=2)

    try:
        yield tool
    finally:
        mcp._tool_manager.remove_tool(NAME)


def _outcome_is_clean() -> bool:
    outcome = memory_engine.current_outcome()
    return outcome.cacheable is False and outcome.completeness == "unknown"


# A failing tool must still clear the outcome

@pytest.mark.parametrize("mode,error", [
    ("mcp_error", BlueTeamMCPError),
    ("runtime", RuntimeError),
    ("cancel", asyncio.CancelledError),
])
def test_a_failing_tool_clears_the_outcome(probe, mode, error):
    BEHAVIOR["mode"] = mode

    with pytest.raises(error):
        asyncio.run(probe(_Input(value="alpha")))

    assert _outcome_is_clean()
    assert memory_store.result_memory_stats()["snapshots"] == 0


def test_a_failure_does_not_poison_the_next_call(probe):
    BEHAVIOR["mode"] = "runtime"
    with pytest.raises(RuntimeError):
        asyncio.run(probe(_Input(value="alpha")))

    BEHAVIOR["mode"] = "ok"
    first = json.loads(asyncio.run(probe(_Input(value="alpha"))))
    second = json.loads(asyncio.run(probe(_Input(value="alpha"))))

    assert "_replay" not in first
    assert second["_replay"]["replay"] is True
    assert _outcome_is_clean()


# A served snapshot never touches the outcome

def test_a_cache_hit_does_not_install_an_outcome(probe):
    asyncio.run(probe(_Input(value="alpha")))
    assert _outcome_is_clean()

    replay = json.loads(asyncio.run(probe(_Input(value="alpha"))))

    assert replay["_replay"]["replay"] is True
    assert _outcome_is_clean()


# Storage failures degrade, they do not fail the tool

def test_a_failed_commit_returns_the_tool_result(probe, monkeypatch):
    def _explode(**_kwargs):
        raise memory_store.MemoryStoreError("write refused")

    monkeypatch.setattr(memory_store, "record_capture", _explode)
    result = json.loads(asyncio.run(probe(_Input(value="alpha"))))

    assert result["value"] == "alpha"
    assert "_replay" not in result
    assert _outcome_is_clean()


def test_a_failed_generation_allocation_returns_the_tool_result(probe, monkeypatch):
    def _explode():
        raise memory_store.MemoryStoreError("generation refused")

    monkeypatch.setattr(memory_store, "allocate_capture_gen", _explode)
    result = json.loads(asyncio.run(probe(_Input(value="alpha"))))

    assert result["value"] == "alpha"
    assert "_replay" not in result


def test_a_failed_lookup_returns_a_live_result(probe, monkeypatch):
    asyncio.run(probe(_Input(value="alpha")))

    import sqlite3

    def _explode(_payload_id):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(memory_store, "get_payload", _explode)
    result = json.loads(asyncio.run(probe(_Input(value="alpha"))))

    assert "_replay" not in result, "a failed lookup must not serve a snapshot"
    assert result["value"] == "alpha"


def test_a_disabled_store_keeps_the_tool_behaviour(probe):
    config.memory.memo_enabled = False
    result = json.loads(asyncio.run(probe(_Input(value="alpha"))))

    assert result["value"] == "alpha"
    assert "_replay" not in result
    assert memory_store.result_memory_stats() == {"enabled": False}


# Two calls in one task do not share state

def test_consecutive_calls_share_no_outcome_state(probe):
    for value in ("one", "two", "three"):
        asyncio.run(probe(_Input(value=value)))
        assert _outcome_is_clean()
