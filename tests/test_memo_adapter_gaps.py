#!/usr/bin/env python3
"""P1 adapter gaps, written as failing tests before any fix.

Three properties the result-memory adapters must hold before any production tool is
memoized. None of them is about storage: they are about what a replay hands back.

1. **Every structured payload replays with a marker.** ``render_replay`` wraps a dict
   body in ``{"_replay": {...}, **body}`` but returns a list or scalar body verbatim, so
   a replay of those shapes is byte-identical to a fresh answer and the caller cannot
   tell 300 s-old data from live data.
2. **A replay obeys the same output ceiling as a fresh response.** ``blueteam_tool``
   truncates; ``memoized`` does not, on either path.
3. **A replay never crosses a security partition.** The guard exists in ``_lookup_sync``;
   these tests pin it on the ``begin()`` path for all four dimensions.

Run: pytest tests/test_memo_adapter_gaps.py -q
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json

import pytest
from pydantic import BaseModel, ConfigDict, Field
from typing import Literal

from mcp_server import CHARACTER_LIMIT, mcp
from mcp_server.core import memory_engine, memory_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.server_auth import READ_SCOPE, WRITE_SCOPE, CallerIdentity
from mcp_server.core.tool_decorator import blueteam_tool

ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}


class _ProbeInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    value: str = Field(default="alpha", max_length=200000)
    refresh: bool = False
    response_format: Literal["json", "markdown"] = Field(default="json")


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
    yield config.memory
    for field, value in saved.items():
        setattr(config.memory, field, value)


@pytest.fixture
def as_caller():
    """Bind the HTTP transport and switch the acting principal mid-test."""
    transport = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    token = server_auth.set_caller(
        CallerIdentity("principal-a", frozenset({READ_SCOPE}), authenticated=True))

    def switch(principal="principal-a", scopes=(READ_SCOPE,)):
        server_auth.set_caller(
            CallerIdentity(principal, frozenset(scopes), authenticated=True))

    yield switch
    server_auth.reset_caller(token)
    server_auth.reset_transport(transport)


@pytest.fixture
def probe(memo_db, as_caller):
    """Register a memoized probe through either adapter, and clean it up."""
    registered = []

    def make(adapter: str, name: str, body):
        calls: list[str] = []

        async def impl(params: _ProbeInput) -> str:
            calls.append(params.value)
            rendered = body(params)
            memory_engine.set_outcome(memory_engine.ToolOutcome(
                completeness="complete", cacheable=True,
                payload=json.loads(rendered), evidence_locators=[]))
            return rendered

        if adapter == "blueteam_tool":
            wrapped = blueteam_tool(name=name, annotations=ANNOTATIONS, memo=True)(impl)
        else:
            wrapped = mcp.tool(name=name, annotations=ANNOTATIONS)(
                memory_engine.memoized(tool_name=name)(impl))
        registered.append(name)
        return wrapped, calls

    yield make
    for name in registered:
        mcp._tool_manager.remove_tool(name)


ADAPTERS = ("blueteam_tool", "memoized")


def _list_body(params: _ProbeInput) -> str:
    return json.dumps([{"k": params.value}, {"k": params.value}], indent=2)


def _scalar_body(params: _ProbeInput) -> str:
    return "42"


def _dict_body(params: _ProbeInput) -> str:
    return json.dumps({"value": params.value}, indent=2)


# 1. A structured replay is always marked, whatever the body shape

@pytest.mark.parametrize("adapter", ADAPTERS)
def test_a_list_payload_replays_with_a_marker(probe, adapter):
    """A list body replays verbatim today, so 300 s-old data looks live."""
    tool, calls = probe(adapter, f"p1_list_{adapter}", _list_body)

    first = asyncio.run(tool(_ProbeInput(value="alpha")))
    second = asyncio.run(tool(_ProbeInput(value="alpha")))

    assert calls == ["alpha"], "fixture: the second call should have replayed"
    replayed = json.loads(second)
    assert isinstance(replayed, dict), (
        f"{adapter}: a list replay carries no marker at all, so the caller cannot "
        f"tell it apart from a fresh response")
    assert replayed.get("_replay", {}).get("replay") is True
    assert isinstance(replayed["_replay"].get("age_seconds"), int)
    assert replayed.get("payload") == json.loads(first), (
        "the replayed body must still be the original payload")


@pytest.mark.parametrize("adapter", ADAPTERS)
def test_a_scalar_payload_replays_with_a_marker(probe, adapter):
    tool, calls = probe(adapter, f"p1_scalar_{adapter}", _scalar_body)

    asyncio.run(tool(_ProbeInput(value="alpha")))
    second = asyncio.run(tool(_ProbeInput(value="alpha")))

    assert calls == ["alpha"]
    replayed = json.loads(second)
    assert isinstance(replayed, dict), (
        f"{adapter}: a scalar replay carries no marker")
    assert replayed["_replay"]["replay"] is True
    assert replayed.get("payload") == 42


@pytest.mark.parametrize("adapter", ADAPTERS)
def test_a_dict_payload_keeps_its_existing_contract(probe, adapter):
    """The dict shape already works; this guards the fix from changing it."""
    tool, calls = probe(adapter, f"p1_dict_{adapter}", _dict_body)

    first = asyncio.run(tool(_ProbeInput(value="alpha")))
    second = asyncio.run(tool(_ProbeInput(value="alpha")))

    assert calls == ["alpha"]
    replayed = json.loads(second)
    assert replayed["_replay"]["replay"] is True
    assert replayed["value"] == json.loads(first)["value"]


# 2. Character-limit parity between the two adapters

def _long_body(params: _ProbeInput) -> str:
    return json.dumps({"value": "x" * (CHARACTER_LIMIT + 1000)}, indent=2)


@pytest.mark.parametrize("adapter", ADAPTERS)
def test_a_fresh_response_respects_the_character_limit(probe, adapter):
    tool, _ = probe(adapter, f"p1_long_fresh_{adapter}", _long_body)

    first = asyncio.run(tool(_ProbeInput()))

    assert len(first) <= CHARACTER_LIMIT, (
        f"{adapter}: a fresh response exceeded BLUETEAM_CHARACTER_LIMIT "
        f"({len(first)} > {CHARACTER_LIMIT})")


@pytest.mark.parametrize("adapter", ADAPTERS)
def test_a_replay_respects_the_character_limit(probe, adapter):
    tool, calls = probe(adapter, f"p1_long_replay_{adapter}", _long_body)

    asyncio.run(tool(_ProbeInput()))
    second = asyncio.run(tool(_ProbeInput()))

    assert calls == ["alpha"], "fixture: the second call should have replayed"
    assert len(second) <= CHARACTER_LIMIT, (
        f"{adapter}: a replay exceeded BLUETEAM_CHARACTER_LIMIT "
        f"({len(second)} > {CHARACTER_LIMIT}); the stored body is not subject to the "
        f"ceiling the fresh path applies")


# 3. A replay never crosses a security partition, on the begin() path

async def _begin(policy_name: str, *, permission: str = "read"):
    started = await memory_engine.begin(
        memory_engine.MemoPolicy(policy_name, permission), _ProbeInput())
    try:
        return started.status, started.capture is not None
    finally:
        if started.capture is not None:
            memory_engine.reset_outcome(started.capture.outcome_token)


def _stored(probe, adapter="blueteam_tool", name="p1_partition"):
    tool, calls = probe(adapter, name, _dict_body)
    asyncio.run(tool(_ProbeInput(value="alpha")))
    assert calls == ["alpha"]
    return name


def test_the_same_principal_replays(probe, as_caller):
    """Control: the partition guard must not block the legitimate case."""
    name = _stored(probe)
    status, captured = asyncio.run(_begin(name))
    assert (status, captured) == ("hit", False)


def test_a_different_principal_does_not_replay(probe, as_caller):
    name = _stored(probe)
    as_caller("principal-b")
    status, captured = asyncio.run(_begin(name))
    assert (status, captured) == ("ok", True), (
        "one principal's snapshot was served to another principal")


def test_a_different_tenant_does_not_replay(probe, as_caller):
    name = _stored(probe)
    config.memory.tenant_id = "tenant-b"
    status, captured = asyncio.run(_begin(name))
    assert (status, captured) == ("ok", True)


def test_a_different_namespace_does_not_replay(probe, as_caller):
    name = _stored(probe)
    config.memory.data_namespace = "other-namespace"
    status, captured = asyncio.run(_begin(name))
    assert (status, captured) == ("ok", True)


def test_a_different_permission_does_not_replay(probe, as_caller):
    """A read capture must not satisfy a write-scoped request for the same tool."""
    name = _stored(probe)
    as_caller("principal-a", (READ_SCOPE, WRITE_SCOPE))
    status, captured = asyncio.run(_begin(name, permission="write"))
    assert (status, captured) == ("ok", True), (
        "a snapshot captured under the read partition satisfied a write-scoped request")


def test_a_caller_without_the_permission_is_refused(probe, as_caller):
    name = _stored(probe)
    as_caller("principal-a", (READ_SCOPE,))
    status, captured = asyncio.run(_begin(name, permission="write"))
    assert (status, captured) == ("forbidden", False)
