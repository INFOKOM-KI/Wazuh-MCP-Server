#!/usr/bin/env python3
"""L2 analysis memory: an immutable revision of a conclusion, with its evidence.

The load-bearing rules are that a claim class cannot be forged, that a changed
conclusion becomes a new revision instead of editing the old one, and that a
partition cannot read another partition's analysis.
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

NAME = "test_analysis_probe"
ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}
SUBJECT = "srcip:203.0.113.5"
LOCATORS = [
    {"source": "wazuh-indexer", "data_namespace": "test-namespace",
     "index_name": "wazuh-alerts-2026.11.29", "doc_id": "doc-a",
     "doc_timestamp": "2026-11-29T10:00:00Z", "doc_sha256": "a" * 64},
    {"source": "wazuh-indexer", "data_namespace": "test-namespace",
     "index_name": "wazuh-alerts-2026.11.29", "doc_id": "doc-b",
     "doc_timestamp": "2026-11-29T10:01:00Z", "doc_sha256": "b" * 64},
]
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


@pytest.fixture(autouse=True)
def _transport():
    token = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    yield
    server_auth.reset_transport(token)


@pytest.fixture
def caller():
    token = server_auth.set_caller(
        CallerIdentity("principal-a", frozenset({READ_SCOPE}), authenticated=True))
    yield
    server_auth.reset_caller(token)


@pytest.fixture
def rag(tmp_path, monkeypatch):
    """A real RAG store over SQLite with a deterministic embedding.

    The model itself is not cached in this environment, so ``embed_texts`` is
    replaced by a hash-based vector. Everything below it (the schema, the SQL
    partition filter, the scoring, the cache key) is the production code.
    """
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


def _make_tool(scope_factory, locators=LOCATORS, payload_factory=None):
    STATE["value"] = "A"

    @blueteam_tool(name=NAME, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _Input) -> str:
        payload = (payload_factory or (lambda p: {"value": STATE["value"]}))(params)
        memory_engine.set_outcome(memory_engine.ToolOutcome(
            completeness="complete", cacheable=True, payload=payload,
            evidence_locators=locators, analysis=scope_factory(params)))
        return json.dumps(payload, indent=2)

    try:
        yield tool
    finally:
        mcp._tool_manager.remove_tool(NAME)


def _scope(claim_class="enrichment", confidence=None):
    return memory_engine.AnalysisScope(
        analysis_type="triage", claim_class=claim_class, subject=SUBJECT,
        verdict="suspicious", confidence=confidence, summary="two auth failures")


def _analyses(subject=SUBJECT, identity="principal-a"):
    partition = memory_engine.security_partition(identity, "default", "test-namespace",
                                                 "read")
    return memory_store.analyses_for_subject(subject, partition)


# Claim classes cannot be forged

def test_observed_fact_without_evidence_is_refused(memo_db, caller):
    for tool in _make_tool(lambda p: _scope("observed_fact"), locators=[]):
        result = json.loads(asyncio.run(tool(_Input())))

        assert result["value"] == "A", "the tool result still comes back"
        assert memory_store.get_analysis(_analyses()[0]["analysis_id"]
                                         if _analyses() else "none") is None
        assert _analyses() == []


def test_inferred_assessment_without_confidence_is_refused(memo_db, caller):
    for tool in _make_tool(lambda p: _scope("inferred_assessment", confidence=None)):
        result = json.loads(asyncio.run(tool(_Input())))

        assert result["value"] == "A"
        assert _analyses() == []


def test_a_complete_capture_records_the_analysis_and_its_evidence(memo_db, caller):
    for tool in _make_tool(lambda p: _scope("inferred_assessment", confidence=0.7)):
        asyncio.run(tool(_Input()))

    rows = _analyses()
    assert len(rows) == 1
    row = rows[0]
    assert row["claim_class"] == "inferred_assessment"
    assert row["confidence"] == pytest.approx(0.7)
    assert row["manifest_state"] == "complete"
    assert row["assessment_status"] == "complete"
    assert row["security_partition"]
    evidence = memory_store.evidence_for_analysis(row["analysis_id"])
    assert len(evidence) == len(LOCATORS)
    assert {e["doc_id"] for e in evidence} == {"doc-a", "doc-b"}
    assert all(e["retrieval_state"] == "locatable" for e in evidence)
    assert all(e["doc_sha256"] for e in evidence)


# Revisions

def test_the_same_conclusion_is_recorded_once(memo_db, caller):
    for tool in _make_tool(lambda p: _scope()):
        asyncio.run(tool(_Input()))
        asyncio.run(tool(_Input(refresh=True)))   # forces a second capture

    assert len(_analyses()) == 1


def test_a_changed_conclusion_is_a_new_revision_without_losing_the_old(memo_db, caller):
    STATE["value"] = "A"
    for tool in _make_tool(lambda p: _scope()):
        asyncio.run(tool(_Input()))
        STATE["value"] = "B"
        asyncio.run(tool(_Input(refresh=True)))

    rows = _analyses()
    assert len(rows) == 2
    newest, oldest = rows[0], rows[1]
    assert newest["revision_of"] == oldest["analysis_id"]
    assert oldest["superseded_by"] == newest["analysis_id"]
    assert newest["superseded_by"] == ""
    assert oldest["payload_id"] != newest["payload_id"]
    assert memory_store.get_analysis(oldest["analysis_id"]) is not None


def test_analysis_rows_are_immutable(memo_db, caller):
    for tool in _make_tool(lambda p: _scope()):
        asyncio.run(tool(_Input()))
    analysis_id = _analyses()[0]["analysis_id"]

    with sqlite3.connect(config.memory.db_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="immutable except its lifecycle"):
            conn.execute("UPDATE analysis SET summary = 'rewritten' WHERE analysis_id = ?",
                         (analysis_id,))


def test_evidence_references_are_append_only(memo_db, caller):
    for tool in _make_tool(lambda p: _scope()):
        asyncio.run(tool(_Input()))
    ref = memory_store.evidence_for_analysis(_analyses()[0]["analysis_id"])[0]

    with sqlite3.connect(config.memory.db_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE evidence_ref SET doc_sha256 = 'tampered' WHERE ref_id = ?",
                         (ref["ref_id"],))


# Partition isolation

def test_analysis_history_is_partition_scoped(memo_db, caller):
    for tool in _make_tool(lambda p: _scope()):
        asyncio.run(tool(_Input()))

    assert len(_analyses(identity="principal-a")) == 1
    assert _analyses(identity="principal-b") == []


def test_rag_rows_carry_the_security_partition(memo_db, caller, rag):
    for tool in _make_tool(lambda p: _scope()):
        asyncio.run(tool(_Input()))

    row = _analyses()[0]
    with sqlite3.connect(rag) as conn:
        partitions = [r[0] for r in conn.execute(
            "SELECT DISTINCT partition FROM chunks WHERE source = ?", (row["content_ref"],))]
    assert partitions == [row["security_partition"]]
    assert row["index_state"] == "indexed"


def test_rag_query_cannot_cross_a_partition(memo_db, caller, rag):
    for tool in _make_tool(lambda p: _scope()):
        asyncio.run(tool(_Input()))

    row = _analyses()[0]
    mine, _ = asyncio.run(rag_store.query_scoped(
        "auth failures two", partitions=[row["security_partition"]],
        policies=[row["policy_fingerprint"]]))
    other, _ = asyncio.run(rag_store.query_scoped(
        "auth failures two", partitions=["some-other-partition"],
        policies=[row["policy_fingerprint"]]))

    assert any(hit["source"] == row["content_ref"] for hit in mine)
    assert other == []


# Best-effort

def test_an_analysis_write_failure_does_not_fail_the_tool(memo_db, caller, monkeypatch):
    def _explode(**_kwargs):
        raise memory_store.MemoryStoreError("write refused")

    monkeypatch.setattr(memory_store, "record_analysis", _explode)
    for tool in _make_tool(lambda p: _scope()):
        result = json.loads(asyncio.run(tool(_Input())))

    assert result["value"] == "A"
    assert _analyses() == []
