#!/usr/bin/env python3
"""A replay is output too, and it obeys the same ceiling as a fresh response.

The memo path returns before serialization and truncation, so an oversized stored
body used to come back whole while the fresh call was refused. Redaction is not
re-applied here: the stored text is already sanitized and the layers are not
idempotent.
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json

import pytest
from pydantic import BaseModel, ConfigDict

from mcp_server import mcp
from mcp_server.core import audit, memory_engine, server_auth, tool_decorator
from mcp_server.core.config import config
from mcp_server.core.server_auth import READ_SCOPE, CallerIdentity
from mcp_server.core.tool_decorator import blueteam_tool

NAME = "test_replay_limit"
ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}
LIMIT = 500
BIG = "x" * 2000


class _Input(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    value: str = "alpha"
    refresh: bool = False
    response_format: str = "json"


@pytest.fixture
def memo_db(tmp_path, monkeypatch):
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
    monkeypatch.setattr(audit, "CHARACTER_LIMIT", LIMIT)
    monkeypatch.setattr(tool_decorator, "CHARACTER_LIMIT", LIMIT)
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


def _tool(body_factory):
    @blueteam_tool(name=NAME, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _Input):
        payload = body_factory(params)
        memory_engine.set_outcome(memory_engine.ToolOutcome(
            completeness="complete", cacheable=True, payload=payload,
            evidence_locators=[]))
        return payload

    try:
        yield tool
    finally:
        mcp._tool_manager.remove_tool(NAME)


def _both_calls(response_format):
    for tool in _tool(lambda _p: {"blob": BIG}):
        fresh = asyncio.run(tool(_Input(response_format=response_format)))
        replay = asyncio.run(tool(_Input(response_format=response_format)))
    return fresh, replay


@pytest.mark.parametrize("response_format", ["json", "toon"])
def test_structured_replay_respects_the_character_limit(memo_db, response_format):
    fresh, replay = _both_calls(response_format)

    assert len(fresh) <= LIMIT
    assert len(replay) <= LIMIT, "a replay must not exceed the configured ceiling"
    assert len(replay) < len(BIG)


def test_markdown_replay_respects_the_character_limit(memo_db):
    for tool in _tool(lambda _p: BIG):
        fresh = asyncio.run(tool(_Input(response_format="markdown")))
        replay = asyncio.run(tool(_Input(response_format="markdown")))

    assert len(fresh) <= LIMIT
    assert len(replay) <= LIMIT
    assert BIG not in replay


def test_a_small_replay_is_returned_whole(memo_db):
    for tool in _tool(lambda _p: {"ok": True}):
        asyncio.run(tool(_Input()))
        replay = asyncio.run(tool(_Input()))

    body = json.loads(replay)
    assert body["_replay"]["replay"] is True
    assert body["ok"] is True
