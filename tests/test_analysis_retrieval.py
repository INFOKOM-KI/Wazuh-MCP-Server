#!/usr/bin/env python3
"""Scoped analysis retrieval is gated on the record, not on the index.

A RAG chunk can outlive its analysis: unindexing can fail, a purge can be skipped.
Every candidate is therefore checked against the analysis row before it is returned,
so a stale chunk cannot be presented as a current finding.
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json
import sqlite3

import pytest
from pydantic import BaseModel, ConfigDict

from mcp_server import mcp
from mcp_server.core import memory_engine, memory_store, rag_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.server_auth import READ_SCOPE, CallerIdentity
from mcp_server.core.tool_decorator import blueteam_tool

NAME = "test_retrieval_probe"
ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}
SUBJECT = "srcip:203.0.113.5"
LOCATORS = [{"source": "wazuh-indexer", "data_namespace": "test-namespace",
             "index_name": "wazuh-alerts-2026.11.29", "doc_id": "doc-a",
             "doc_timestamp": "2026-11-29T10:00:00Z", "doc_sha256": "a" * 64}]
STATE = {"value": "A"}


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
    config.memory.memo_db_busy_ms = 5000
    yield config.memory.db_path
    for field, value in saved.items():
        setattr(config.memory, field, value)


@pytest.fixture(autouse=True)
def _context():
    transport = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    caller = server_auth.set_caller(
        CallerIdentity("principal-a", frozenset({READ_SCOPE}), authenticated=True))
    STATE["value"] = "A"
    yield
    server_auth.reset_caller(caller)
    server_auth.reset_transport(transport)


@pytest.fixture
def rag(tmp_path, monkeypatch):
    import numpy as np

    saved = (config.rag.enabled, config.rag.db_path)
    config.rag.enabled = True
    config.rag.db_path = str(tmp_path / "rag.db")

    async def _fake_embed(texts):
        rows = []
        for text in texts:
            vec = np.zeros(16, dtype=np.float32)
            for index, char in enumerate(str(text).lower()):
                vec[index % 16] += (ord(char) % 23) / 23.0
            rows.append(vec / (float(np.linalg.norm(vec)) or 1.0))
        return np.vstack(rows), None

    monkeypatch.setattr(rag_store, "embed_texts", _fake_embed)
    rag_store._cache_key = None
    rag_store._cache_rows = None
    rag_store._cache_matrix = None
    yield config.rag.db_path
    config.rag.enabled, config.rag.db_path = saved
    rag_store._cache_key = None
    rag_store._cache_rows = None
    rag_store._cache_matrix = None


def _capture(value="A"):
    @blueteam_tool(name=NAME, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _Input) -> str:
        payload = {"value": value}
        memory_engine.set_outcome(memory_engine.ToolOutcome(
            completeness="complete", cacheable=True, payload=payload,
            evidence_locators=LOCATORS,
            analysis=memory_engine.AnalysisScope(
                analysis_type="triage", claim_class="enrichment", subject=SUBJECT,
                verdict="suspicious", summary="auth failure " + value)))
        return json.dumps(payload)

    try:
        asyncio.run(tool(_Input(value=value)))
    finally:
        mcp._tool_manager.remove_tool(NAME)


def _analyses():
    partition = memory_engine.security_partition("principal-a", "default",
                                                 "test-namespace", "read")
    return memory_store.analyses_for_subject(SUBJECT, partition)


def _search():
    return asyncio.run(memory_engine.search_analysis("auth failure", top_k=10))


def _chunk_sources(rag_path):
    with sqlite3.connect(rag_path) as conn:
        return {row[0] for row in conn.execute("SELECT DISTINCT source FROM chunks")}


def test_a_current_revision_is_returned(memo_db, rag):
    _capture("A")
    row = _analyses()[0]

    result = _search()

    assert result["status"] == "ok"
    assert [hit["analysis_id"] for hit in result["hits"]] == [row["analysis_id"]]
    assert row["content_ref"] in _chunk_sources(rag)


def test_a_superseded_analysis_is_not_returned(memo_db, rag):
    _capture("A")
    _capture("B")                        # same family, new revision
    newest, oldest = _analyses()
    assert oldest["superseded_by"] == newest["analysis_id"]

    result = _search()

    assert [hit["analysis_id"] for hit in result["hits"]] == [newest["analysis_id"]]
    assert oldest["content_ref"] in _chunk_sources(rag), "the stale chunk is still there"
    assert result["scopes"][0]["excluded"]["superseded"] >= 1


def test_an_invalidated_analysis_is_not_returned(memo_db, rag):
    _capture("A")
    row = _analyses()[0]
    with sqlite3.connect(config.memory.db_path) as conn:
        conn.execute("UPDATE analysis SET invalidated_at = '2026-12-01T00:00:00Z', "
                     "invalidated_by = 'analyst' WHERE analysis_id = ?",
                     (row["analysis_id"],))

    result = _search()

    assert result["hits"] == []
    assert result["scopes"][0]["excluded"]["invalidated"] == 1


def test_an_expired_analysis_is_not_returned(memo_db, rag):
    config.memory.analysis_ttl_seconds = 0  # expires_at is immutable once written
    _capture("A")
    _analyses()

    result = _search()

    assert result["hits"] == []
    assert result["scopes"][0]["excluded"]["expired"] == 1


def test_a_soft_deleted_analysis_is_not_returned(memo_db, rag):
    _capture("A")
    row = _analyses()[0]
    with sqlite3.connect(config.memory.db_path) as conn:
        conn.execute("UPDATE analysis SET deleted_at = '2026-12-01T00:00:00Z' "
                     "WHERE analysis_id = ?", (row["analysis_id"],))

    assert _search()["hits"] == []


def test_an_unindex_failure_does_not_expose_a_stale_analysis(memo_db, rag, monkeypatch):
    async def _refuse(_source):
        raise RuntimeError("unindex unavailable")

    _capture("A")
    oldest = _analyses()[0]
    monkeypatch.setattr(rag_store, "delete_source", _refuse)

    report = asyncio.run(memory_engine.prune_analysis_records(now="2099-01-01T00:00:00Z"))
    assert report["unindexed"] == 0, "the unindex failed, as arranged"

    _capture("B")                        # a newer revision, same family
    result = _search()

    sources = {hit["analysis_id"] for hit in result["hits"]}
    assert oldest["analysis_id"] not in sources
    assert oldest["content_ref"] in _chunk_sources(rag)


def test_another_tenant_cannot_retrieve(memo_db, rag):
    _capture("A")
    config.memory.tenant_id = "tenant-b"

    result = _search()

    assert result["hits"] == [], "a different tenant derives a different partition"


def test_another_namespace_cannot_retrieve(memo_db, rag):
    _capture("A")
    config.memory.data_namespace = "another-cluster"

    result = _search()

    assert result["hits"] == []


def test_search_without_an_identity_is_refused(memo_db, monkeypatch):
    monkeypatch.setattr(server_auth, "_STDIO_PRINCIPAL", "")
    server_auth.set_caller(None)
    server_auth.reset_transport(server_auth.set_transport(server_auth.HTTP_TRANSPORT))

    result = asyncio.run(memory_engine.search_analysis("auth failure"))

    assert result["status"] == "unauthenticated"
    assert result["hits"] == []


def test_pruning_unindexes_and_keeps_the_payload_until_purged(memo_db, rag):
    # Two clocks: the analysis expires (so it can be pruned) and the payload's own
    # cache TTL has lapsed, so reclamation has nothing left to protect.
    config.memory.analysis_ttl_seconds = 0
    config.memory.memo_ttl_seconds = 0
    _capture("A")
    # By id: analyses_for_subject excludes an expired row by contract, and this test
    # is about what happens to a row that is already expired.
    with sqlite3.connect(config.memory.db_path) as conn:
        analysis_id = conn.execute(
            "SELECT analysis_id FROM analysis ORDER BY created_gen DESC LIMIT 1"
        ).fetchone()[0]
    row = memory_store.get_analysis(analysis_id)
    assert row is not None, "fixture: nothing was written"
    assert row["content_ref"] in _chunk_sources(rag)

    report = asyncio.run(memory_engine.prune_analysis_records())
    assert report["expired"] == 1
    assert report["unindexed"] >= 1
    assert row["content_ref"] not in _chunk_sources(rag), "the source was unindexed"

    stored = memory_store.get_analysis(row["analysis_id"])
    assert stored["deleted_at"] != "", "the row is soft-deleted"

    memory_store.prune_result_memory()
    assert memory_store.get_payload(row["payload_id"]) is not None, (
        "the payload stays protected until the row is purged")

    memory_store.purge_analysis(row["analysis_id"])
    # The snapshot is a separate reference; drop it so only the analysis mattered.
    with sqlite3.connect(config.memory.db_path) as conn:
        conn.execute("DELETE FROM memory_ref")
        conn.execute("DELETE FROM memo")
    memory_store.prune_result_memory()
    assert memory_store.get_payload(row["payload_id"]) is None
