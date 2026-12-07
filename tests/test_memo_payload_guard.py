#!/usr/bin/env python3
"""Only the post-redaction result may be stored as a memory payload.

A tool that returns a dict and separately publishes its pre-redaction object as the
outcome gives the memory layer two different truths. The decorator redacts the return
value; the published object keeps the raw values. Storing the published one would put
content into the payload table that the caller never saw, so the write is refused
instead of re-redacting (a second redaction pass corrupts the masks).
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
from mcp_server.core.server_auth import READ_SCOPE, CallerIdentity
from mcp_server.core.tool_decorator import blueteam_tool
from mcp_server.tools.memory import MemoryFetchInput, blueteam_memory_fetch

NAME = "test_payload_guard"
ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}
SUBJECT = "srcip:203.0.113.5"


class _Input(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    value: str = "alpha"
    refresh: bool = False
    response_format: str = "json"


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


def _tool(returned, published):
    @blueteam_tool(name=NAME, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _Input):
        memory_engine.set_outcome(memory_engine.ToolOutcome(
            completeness="complete", cacheable=True, payload=published,
            evidence_locators=[],
            analysis=memory_engine.AnalysisScope(
                analysis_type="triage", claim_class="enrichment", subject=SUBJECT,
                verdict="suspicious")))
        return returned

    try:
        yield tool
    finally:
        mcp._tool_manager.remove_tool(NAME)


def _stats():
    return memory_store.result_memory_stats()


# Divergent published payloads are refused

def test_a_divergent_dict_payload_is_not_stored(memo_db):
    returned = {"ip": "10.1.2.3"}
    published = {"ip": "10.1.2.3", "nested": {"secret": "PUBLISHED-ONLY"}}
    for tool in _tool(returned, published):
        response = json.loads(asyncio.run(tool(_Input())))

    assert response != published, "the caller receives the redacted result"
    stats = _stats()
    assert stats["payloads"] == 0 and stats["snapshots"] == 0
    assert stats["memos"] == 0


def test_a_divergent_list_payload_is_not_stored(memo_db):
    returned = [{"ip": "10.1.2.3"}]
    published = [{"ip": "10.1.2.3", "nested": [{"secret": "PUBLISHED-ONLY"}]}]
    for tool in _tool(returned, published):
        asyncio.run(tool(_Input()))

    assert _stats()["payloads"] == 0


def test_a_divergent_payload_produces_no_analysis(memo_db):
    returned = {"ok": True}
    published = {"ok": True, "unredacted_marker": "PUBLISHED-ONLY"}
    for tool in _tool(returned, published):
        asyncio.run(tool(_Input()))

    partition = memory_engine.caller_partition(
        CallerIdentity("principal-a", frozenset({READ_SCOPE}), authenticated=True), "read")
    assert memory_store.analyses_for_subject(SUBJECT, partition) == []


def test_a_rejected_payload_cannot_be_fetched(memo_db):
    returned = {"ok": True}
    published = {"ok": True, "secret": "PUBLISHED-ONLY"}
    for tool in _tool(returned, published):
        asyncio.run(tool(_Input()))

    payload = json.loads(asyncio.run(blueteam_memory_fetch(
        MemoryFetchInput(memref="mem:" + "a" * 26, response_format="json"))))

    assert payload["status"] == "not_found"


# The guard is not over-broad

def test_an_identical_written_payload_is_stored(memo_db):
    body = {"ok": True, "value": "alpha"}
    for tool in _tool(body, dict(body)):
        asyncio.run(tool(_Input()))

    stats = _stats()
    assert stats["payloads"] == 1 and stats["snapshots"] == 1


def test_an_unpublished_dict_is_stored_as_returned(memo_db):
    body = {"ok": True, "value": "alpha"}
    for tool in _tool(body, None):
        asyncio.run(tool(_Input()))

    assert _stats()["payloads"] == 1


# Canonical comparison: representation counts, key order does not

def test_bool_and_int_are_not_the_same_payload(memo_db):
    for tool in _tool({"flag": 1}, {"flag": True}):
        asyncio.run(tool(_Input()))

    assert _stats()["payloads"] == 0, "true is not 1 on the wire"
    payload = json.loads(asyncio.run(blueteam_memory_fetch(
        MemoryFetchInput(memref="mem:" + "b" * 26, response_format="json"))))
    assert payload["status"] == "not_found"


def test_int_and_float_are_not_the_same_payload(memo_db):
    for tool in _tool({"flag": 1}, {"flag": 1.0}):
        asyncio.run(tool(_Input()))

    assert _stats()["payloads"] == 0, "1 and 1.0 render differently"


def test_a_string_result_is_compared_canonically_too(memo_db):
    for tool in _tool(json.dumps({"flag": 1}), {"flag": True}):
        asyncio.run(tool(_Input()))

    assert _stats()["payloads"] == 0


def test_identical_json_values_are_stored(memo_db):
    for tool in _tool({"flag": 1}, {"flag": 1}):
        asyncio.run(tool(_Input()))

    assert _stats()["payloads"] == 1


def test_key_order_alone_does_not_block_storage(memo_db):
    for tool in _tool({"a": 1, "b": 2}, {"b": 2, "a": 1}):
        asyncio.run(tool(_Input()))

    assert _stats()["payloads"] == 1, "the same object, differently ordered"


def test_an_unserializable_payload_fails_closed(memo_db):
    from datetime import datetime, timezone

    for tool in _tool({"ok": True}, {"ok": True, "at": datetime.now(timezone.utc)}):
        asyncio.run(tool(_Input()))

    assert _stats()["payloads"] == 0, "coercion is refused, not applied"


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_both_sides_unserializable_is_rejected(memo_db, bad):
    """Two failed canonicalizations are not a match.

    NaN and Infinity survive a default ``json.dumps`` but are not JSON, so both sides
    fail canonicalization. Without the explicit None check, ``None == None`` would
    pass and the invalid value would be stored.
    """
    for tool in _tool({"value": bad}, {"value": bad}):
        asyncio.run(tool(_Input()))

    assert _stats()["payloads"] == 0
    assert _stats()["snapshots"] == 0


def test_strict_canonical_refuses_non_json_values():
    from datetime import datetime, timezone

    assert memory_engine._strict_canonical({"at": datetime.now(timezone.utc)}) is None
    assert memory_engine._strict_canonical({"v": float("nan")}) is None
    assert memory_engine._strict_canonical({"v": 1}) == '{"v":1}'
