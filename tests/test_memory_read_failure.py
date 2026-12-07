#!/usr/bin/env python3
"""A storage failure is not a missing record.

Before this, a failed read returned ``None``/``[]`` and the search counted it as
"missing", so an outage looked like a confident, complete result. The scope now fails
and says which read broke.
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json

import pytest
from pydantic import BaseModel, ConfigDict

from mcp_server import mcp
from mcp_server.core import memory_engine, memory_store, rag_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.server_auth import READ_SCOPE, CallerIdentity
from mcp_server.core.tool_decorator import blueteam_tool

NAME = "test_read_failure"
ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}
SUBJECT = "srcip:203.0.113.5"
LOCATORS = [{"source": "wazuh-indexer", "data_namespace": "test-namespace",
             "index_name": "wazuh-alerts-2026.11.29", "doc_id": "doc-a",
             "doc_timestamp": "2026-11-29T10:00:00Z", "doc_sha256": "a" * 64}]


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


def _capture(claim_class="observed_fact"):
    @blueteam_tool(name=NAME, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _Input) -> str:
        memory_engine.set_outcome(memory_engine.ToolOutcome(
            completeness="complete", cacheable=True, payload={"v": 1},
            evidence_locators=LOCATORS,
            analysis=memory_engine.AnalysisScope(
                analysis_type="triage", claim_class=claim_class, subject=SUBJECT,
                verdict="suspicious")))
        return json.dumps({"v": 1})

    try:
        asyncio.run(tool(_Input()))
    finally:
        mcp._tool_manager.remove_tool(NAME)


def _hit(analysis_id, score=0.9):
    return {"source": f"analysis:test:{analysis_id}", "vector_score": score,
            "meta": {"analysis_id": analysis_id}}


def _fake_query(hits):
    async def _query(_text, **_kwargs):
        return hits, None
    return _query


def _search(monkeypatch, hits):
    monkeypatch.setattr(rag_store, "query_scoped", _fake_query(hits))
    return asyncio.run(memory_engine.search_analysis("auth failure"))


def test_an_analysis_read_failure_fails_the_scope(memo_db, monkeypatch):
    real = memory_store.get_analysis
    monkeypatch.setattr(memory_store, "get_analysis",
                        lambda _id: (_ for _ in ()).throw(
                            memory_store.MemoryStoreError("read failed")))

    result = _search(monkeypatch, [_hit("a" * 40)])

    assert result["hits"] == []
    assert result["status"] in ("unavailable", "partial")
    assert result["failed_scopes"] == ["read"]
    assert result["scopes"][0]["error"] == "analysis_read_failed"
    monkeypatch.setattr(memory_store, "get_analysis", real)


def test_an_evidence_read_failure_fails_the_scope(memo_db, monkeypatch):
    _capture()
    row = memory_store.analyses_for_subject(
        SUBJECT, memory_engine.caller_partition(
            CallerIdentity("principal-a", frozenset({READ_SCOPE}), authenticated=True),
            "read"))[0]
    monkeypatch.setattr(memory_store, "evidence_for_analysis",
                        lambda _id: (_ for _ in ()).throw(
                            memory_store.MemoryStoreError("read failed")))

    result = _search(monkeypatch, [_hit(row["analysis_id"])])

    assert result["hits"] == [], "an observed fact is never returned with no evidence"
    assert result["scopes"][0]["error"] == "evidence_read_failed"


def test_a_missing_record_is_still_missing(memo_db, monkeypatch):
    result = _search(monkeypatch, [_hit("b" * 40)])

    assert result["status"] in ("ok", "empty")
    assert result["failed_scopes"] == []
    assert result["scopes"][0]["excluded"]["missing"] == 1
    assert "error" not in result["scopes"][0]


def test_the_digest_does_not_report_a_read_failure_as_empty(memo_db, monkeypatch):
    def _boom(*_args, **_kwargs):
        raise memory_store.MemoryStoreError("read failed")

    monkeypatch.setattr(memory_store, "get_analysis", _boom)
    monkeypatch.setattr(rag_store, "query_scoped", _fake_query([_hit("c" * 40)]))

    result = asyncio.run(memory_engine.build_digest("auth failure"))

    assert result["status"] == "unavailable"
    assert result["hits"] == 0
