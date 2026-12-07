#!/usr/bin/env python3
"""blueteam_memory_search: permission-aware retrieval over current analyses.

Every test here goes through the engine path the tool calls. The scoping rule is the
important one: one canonical (partition, policy) pair per permission the caller's own
scopes grant, no generic "read" fallback, and no parameter that could name a partition.
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json
import sqlite3

import pytest
from pydantic import BaseModel, ConfigDict, Field
from typing import Literal, Optional

from mcp_server import mcp
from mcp_server.core import memory_engine, memory_store, rag_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.server_auth import READ_SCOPE, REPORT_SCOPE, CallerIdentity
from mcp_server.core.tool_decorator import blueteam_tool
from mcp_server.tools.memory import MemorySearchInput, blueteam_memory_search

NAME = "test_search_probe"
ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}
SUBJECT = "srcip:203.0.113.5"
LOCATORS = [{"source": "wazuh-indexer", "data_namespace": "test-namespace",
             "index_name": "wazuh-alerts-2026.11.29", "doc_id": "doc-a",
             "doc_timestamp": "2026-11-29T10:00:00Z", "doc_sha256": "a" * 64}]
STATE = {"value": "A", "subject": SUBJECT}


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
    STATE["subject"] = SUBJECT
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


def _capture(value="A", *, claim_class="enrichment", required_permission="read",
             confidence=None, analysis_type="triage"):
    @blueteam_tool(name=NAME, annotations=ANNOTATIONS, memo=True,
                   required_permission=required_permission)
    async def tool(params: _Input) -> str:
        payload = {"value": value, "subject": STATE["subject"]}
        memory_engine.set_outcome(memory_engine.ToolOutcome(
            completeness="complete", cacheable=True, payload=payload,
            evidence_locators=LOCATORS,
            analysis=memory_engine.AnalysisScope(
                analysis_type=analysis_type, claim_class=claim_class,
                subject=STATE["subject"], verdict="suspicious",
                confidence=confidence, summary="auth failure " + value)))
        return json.dumps(payload)

    try:
        asyncio.run(tool(_Input(value=value)))
    finally:
        mcp._tool_manager.remove_tool(NAME)


def _search(**kwargs):
    return asyncio.run(memory_engine.search_analysis("auth failure", **kwargs))


def _analyses(subject=None):
    partition = memory_engine.security_partition("principal-a", "default",
                                                 "test-namespace", "read")
    return memory_store.analyses_for_subject(subject or STATE["subject"], partition)


# Retrieval and filters

def test_semantic_search_returns_a_current_analysis(memo_db, rag):
    _capture("A")

    result = _search()

    assert result["status"] == "ok"
    hit = result["hits"][0]
    assert hit["claim_class"] == "enrichment"
    assert hit["evidence_count"] == len(LOCATORS)
    assert hit["evidence"][0]["doc_sha256"] == LOCATORS[0]["doc_sha256"]
    assert hit["permission"] == "read"


def test_structured_filters_narrow_the_result(memo_db, rag):
    _capture("A", analysis_type="triage")
    _capture("B", analysis_type="beacon")

    assert len(_search()["hits"]) == 2
    assert [h["analysis_type"] for h in _search(analysis_type="beacon")["hits"]] == ["beacon"]
    assert _search(claim_class="observed_fact")["hits"] == []
    assert _search(subject="srcip:198.51.100.9")["hits"] == []


def test_claim_classes_are_never_merged(memo_db, rag):
    # Two different subjects: same family would mean a revision, not a second finding.
    _capture("A", claim_class="inferred_assessment", confidence=0.6)
    STATE["subject"] = "srcip:198.51.100.7"
    _capture("B", claim_class="analyst_conclusion")

    classes = {hit["claim_class"] for hit in _search()["hits"]}

    assert classes == {"inferred_assessment", "analyst_conclusion"}
    assert _search(claim_class="inferred_assessment")["hits"][0]["confidence"] == 0.6


# Permission-aware partitions

def test_each_authorized_permission_is_searched(memo_db, rag):
    server_auth.set_caller(CallerIdentity(
        "principal-a", frozenset({READ_SCOPE, REPORT_SCOPE}), authenticated=True))
    _capture("read-analysis", required_permission="read")
    _capture("report-analysis", required_permission="report")

    result = _search()

    assert {hit["permission"] for hit in result["hits"]} == {"read", "report"}
    assert len({hit["analysis_id"] for hit in result["hits"]}) == 2


def test_a_report_only_caller_cannot_read_memory(memo_db, rag):
    _capture("read-analysis", required_permission="read")
    _capture("report-analysis", required_permission="report")
    server_auth.set_caller(CallerIdentity(
        "principal-a", frozenset({REPORT_SCOPE}), authenticated=True))

    result = _search()

    assert result["status"] == "forbidden", "report does not imply read"
    assert result["hits"] == [] and result.get("scopes") is None


def test_no_read_scope_fails_closed(memo_db, rag):
    _capture("A")
    server_auth.set_caller(CallerIdentity("principal-a", frozenset(), authenticated=True))

    result = _search()

    assert result["status"] == "forbidden"
    assert result["hits"] == []


def test_a_write_only_caller_cannot_read_memory(memo_db, rag):
    _capture("A")
    server_auth.set_caller(CallerIdentity(
        "principal-a", frozenset({"wazuh:write"}), authenticated=True))

    assert _search()["status"] == "forbidden"


def test_read_plus_write_searches_both_partitions(memo_db, rag):
    server_auth.set_caller(CallerIdentity(
        "principal-a", frozenset({READ_SCOPE, "wazuh:write"}), authenticated=True))
    _capture("read-analysis", required_permission="read")
    _capture("write-analysis", required_permission="write")

    result = _search()

    assert result["status"] == "ok"
    assert {hit["permission"] for hit in result["hits"]} == {"read", "write"}


def test_another_principal_cannot_search_this_memory(memo_db, rag):
    _capture("A")
    server_auth.set_caller(CallerIdentity(
        "principal-b", frozenset({READ_SCOPE}), authenticated=True))

    assert _search()["hits"] == []


@pytest.mark.parametrize("field,value", [
    ("tenant_id", "tenant-b"),
    ("data_namespace", "another-cluster"),
])
def test_a_different_tenant_or_namespace_cannot_search(memo_db, rag, field, value):
    _capture("A")
    setattr(config.memory, field, value)

    assert _search()["hits"] == []


# Currentness

def test_superseded_invalidated_deleted_and_expired_are_excluded(memo_db, rag):
    _capture("A")
    _capture("B")                         # supersedes A
    newest = memory_store.get_analysis(_search()["hits"][0]["analysis_id"])
    assert newest["superseded_by"] == ""

    for column, value in (("invalidated_at", "2026-12-01T00:00:00Z"),
                          ("deleted_at", "2026-12-01T00:00:00Z")):
        with sqlite3.connect(config.memory.db_path) as conn:
            conn.execute(f"UPDATE analysis SET {column} = ? WHERE analysis_id = ?",
                         (value, newest["analysis_id"]))
        assert _search()["hits"] == []
        with sqlite3.connect(config.memory.db_path) as conn:
            conn.execute(f"UPDATE analysis SET {column} = '' WHERE analysis_id = ?",
                         (newest["analysis_id"],))

    config.memory.analysis_ttl_seconds = 0
    _capture("C")
    assert _search()["hits"] == []


def test_results_are_ranked_and_deduplicated(memo_db, rag):
    _capture("A")
    _capture("B")

    hits = _search()["hits"]

    assert len({hit["analysis_id"] for hit in hits}) == len(hits)
    scores = [hit["score"] for hit in hits]
    assert scores == sorted(scores, reverse=True)


# Unavailability and partial failure

def test_rag_disabled_reports_every_scope_unavailable(memo_db):
    saved = config.rag.enabled
    config.rag.enabled = False
    try:
        _capture("A")
        result = _search()
    finally:
        config.rag.enabled = saved

    assert result["hits"] == []
    assert result["status"] == "unavailable"
    assert result["failed_scopes"] == ["read"]


def test_one_scope_failing_does_not_hide_the_other(memo_db, rag, monkeypatch):
    server_auth.set_caller(CallerIdentity(
        "principal-a", frozenset({READ_SCOPE, REPORT_SCOPE}), authenticated=True))
    _capture("read-analysis", required_permission="read")
    _capture("report-analysis", required_permission="report")
    real = rag_store.query_scoped

    async def _flaky(text, *, partitions, policies, **kwargs):
        if partitions and partitions[0] == memory_engine.security_partition(
                "principal-a", "default", "test-namespace", "report"):
            raise RuntimeError("scope unavailable")
        return await real(text, partitions=partitions, policies=policies, **kwargs)

    monkeypatch.setattr(rag_store, "query_scoped", _flaky)
    result = _search()

    assert result["status"] == "partial", "one scope failed, so this is not a full success"
    assert [hit["permission"] for hit in result["hits"]] == ["read"]
    assert result["failed_scopes"] == ["report"]
    assert {scope["permission"]: scope["status"] for scope in result["scopes"]}["report"] == "error"


# The tool and its audit trail

def test_the_tool_renders_json_with_provenance(memo_db, rag):
    _capture("A", claim_class="inferred_assessment", confidence=0.42)

    payload = json.loads(asyncio.run(blueteam_memory_search(
        MemorySearchInput(query="auth failure", response_format="json"))))

    assert payload["status"] == "ok"
    hit = payload["hits"][0]
    assert hit["claim_class"] == "inferred_assessment"
    assert hit["confidence"] == 0.42
    assert "_memory" in payload


def test_the_tool_renders_markdown_with_the_claim_class(memo_db, rag):
    _capture("A", claim_class="enrichment")

    text = asyncio.run(blueteam_memory_search(MemorySearchInput(query="auth failure")))

    assert "`enrichment`" in text and "current analyses" in text


def test_search_is_audited_without_a_secret(memo_db, rag, monkeypatch):
    from mcp_server.core import audit

    class _Sink:
        def __init__(self):
            self.entries = []

        def put(self, item):
            self.entries.append(item)

    sink = _Sink()
    monkeypatch.setattr(audit, "BLUETEAM_AUDIT_LOG", "audit.jsonl")
    monkeypatch.setattr(audit, "_ensure_audit_worker", lambda: None)
    monkeypatch.setattr(audit, "_AUDIT_QUEUE", sink)
    _capture("A")

    asyncio.run(blueteam_memory_search(MemorySearchInput(query="auth failure")))

    entries = [e for e in sink.entries if e.get("tool") == "blueteam_memory_search"]
    assert entries and "auth failure" in entries[0]["params"]["query"]
    assert "forensic_token" not in json.dumps(entries[0])


def test_search_and_fetch_refuse_the_same_caller(memo_db, rag, monkeypatch):
    monkeypatch.setattr(server_auth, "_STDIO_PRINCIPAL", "")
    server_auth.set_caller(None)
    server_auth.set_transport(server_auth.HTTP_TRANSPORT)

    search = asyncio.run(memory_engine.search_analysis("auth failure"))
    fetch = asyncio.run(memory_engine.fetch("mem:" + "a" * 26))

    assert search["status"] == "unauthenticated"
    assert fetch["status"] == "unauthenticated"


# The status contract distinguishes complete, partial and unavailable

def test_all_scopes_succeed_with_no_matches_is_empty(memo_db, rag, monkeypatch):
    async def _no_candidates(*_args, **_kwargs):
        return [], None

    monkeypatch.setattr(rag_store, "query_scoped", _no_candidates)
    result = _search()

    assert result["status"] == "empty"
    assert result["hits"] == []
    assert result["failed_scopes"] == []


def test_a_failing_scope_beside_an_empty_one_is_partial(memo_db, rag, monkeypatch):
    server_auth.set_caller(CallerIdentity(
        "principal-a", frozenset({READ_SCOPE, REPORT_SCOPE}), authenticated=True))
    _capture("read-analysis", required_permission="read")
    async def _flaky(text, *, partitions, policies, **kwargs):
        if partitions and partitions[0] == memory_engine.security_partition(
                "principal-a", "default", "test-namespace", "report"):
            raise RuntimeError("scope unavailable")
        return [], None          # the read scope works and has nothing to return

    monkeypatch.setattr(rag_store, "query_scoped", _flaky)
    result = asyncio.run(memory_engine.search_analysis("zzzz unmatched query"))

    assert result["status"] == "partial", "an empty scope plus a failure is not a clean empty"
    assert result["hits"] == []
    assert result["failed_scopes"] == ["report"]


def test_every_scope_failing_is_unavailable(memo_db, rag, monkeypatch):
    async def _always_fails(*_args, **_kwargs):
        raise RuntimeError("no corpus")

    monkeypatch.setattr(rag_store, "query_scoped", _always_fails)
    result = _search()

    assert result["status"] == "unavailable"
    assert result["hits"] == []
    assert result["failed_scopes"] == ["read"]


# Over-fetch: stale candidates must not hide a valid one

def test_stale_candidates_do_not_suppress_a_valid_result(memo_db, rag, monkeypatch):
    _capture("A")
    _capture("B")                       # A is now superseded, B is current
    stale, current = _analyses()[1], _analyses()[0]
    assert stale["superseded_by"] == current["analysis_id"]

    stale_hit = {"source": stale["content_ref"],
                 "meta": {"analysis_id": stale["analysis_id"]}, "vector_score": 0.99}
    valid_hit = {"source": current["content_ref"],
                 "meta": {"analysis_id": current["analysis_id"]}, "vector_score": 0.10}
    # 25 stale chunks fill the first window; the valid row sits just below it.
    corpus = [stale_hit] * 25 + [valid_hit]
    windows = []

    async def _fake_query(text, *, partitions, policies, top_k=None, **kwargs):
        windows.append(top_k)
        return corpus[:top_k], None

    monkeypatch.setattr(rag_store, "query_scoped", _fake_query)
    result = asyncio.run(memory_engine.search_analysis("auth failure", top_k=1))

    assert [hit["analysis_id"] for hit in result["hits"]] == [current["analysis_id"]]
    assert windows[0] < windows[-1], "the window widened to reach past the stale rows"
    assert result["status"] == "ok"


def test_the_search_cap_is_reported(memo_db, rag, monkeypatch):
    _capture("A")
    _capture("B")
    stale = _analyses()[1]
    stale_hit = {"source": stale["content_ref"],
                 "meta": {"analysis_id": stale["analysis_id"]}, "vector_score": 0.99}
    corpus = [stale_hit] * memory_engine.SEARCH_MAX_CANDIDATES

    async def _fake_query(text, *, partitions, policies, top_k=None, **kwargs):
        return corpus[:top_k], None

    monkeypatch.setattr(rag_store, "query_scoped", _fake_query)
    result = asyncio.run(memory_engine.search_analysis("auth failure", top_k=1))

    assert result["hits"] == []
    assert result["cap_reached"] is True
    assert result["candidate_window"] == memory_engine.SEARCH_MAX_CANDIDATES


# One embedding model, so scores are comparable across scopes

def test_a_chunk_from_another_model_is_invisible(memo_db, rag):
    _capture("A")
    row = _analyses()[0]
    with sqlite3.connect(rag) as conn:
        conn.execute("UPDATE chunks SET model = 'some-other-model' WHERE source = ?",
                     (row["content_ref"],))

    assert _search()["hits"] == []


# Each scope widens on its own merits

def _rows(subject, permission="read"):
    partition = memory_engine.security_partition("principal-a", "default",
                                                 "test-namespace", permission)
    return memory_store.analyses_for_subject(subject, partition)


def _hit(row, score):
    return {"source": row["content_ref"], "meta": {"analysis_id": row["analysis_id"]},
            "vector_score": score}


def _query_keyed(read_hits, report_hits, windows):
    read_partition = memory_engine.security_partition("principal-a", "default",
                                                      "test-namespace", "read")
    report_partition = memory_engine.security_partition("principal-a", "default",
                                                        "test-namespace", "report")

    async def _fake(text, *, partitions, policies, top_k=None, **kwargs):
        windows.append((partitions[0], top_k))
        hits = read_hits if partitions[0] == read_partition else report_hits
        return hits[:top_k], None

    return _fake


def _seed_two_scopes():
    """Two current read analyses, plus a report family with a current and a stale row."""
    _capture("r1")
    STATE["subject"] = "srcip:198.51.100.11"
    _capture("r2")
    STATE["subject"] = "srcip:198.51.100.12"
    _capture("rep-old", required_permission="report")
    _capture("rep-new", required_permission="report")
    report_rows = _rows("srcip:198.51.100.12", permission="report")
    return ([_rows(SUBJECT)[0], _rows("srcip:198.51.100.11")[0]],
            report_rows[0], report_rows[1])


def test_a_second_scope_widens_even_when_the_first_is_complete(memo_db, rag, monkeypatch):
    server_auth.set_caller(CallerIdentity(
        "principal-a", frozenset({READ_SCOPE, REPORT_SCOPE}), authenticated=True))
    read_rows, current, stale = _seed_two_scopes()
    assert current["superseded_by"] == "" and stale["superseded_by"]

    read_hits = [_hit(read_rows[0], 0.50), _hit(read_rows[1], 0.40)]
    # 25 stale report chunks fill the first window; the current one scores highest
    # and sits just below it.
    report_hits = [_hit(stale, 0.99)] * 25 + [_hit(current, 0.98)]
    windows = []
    monkeypatch.setattr(rag_store, "query_scoped",
                        _query_keyed(read_hits, report_hits, windows))
    result = asyncio.run(memory_engine.search_analysis("auth failure", top_k=2))

    report_partition = memory_engine.security_partition(
        "principal-a", "default", "test-namespace", "report")
    report_windows = [k for partition, k in windows if partition == report_partition]
    assert len(report_windows) >= 2, "the report scope was widened on its own"
    assert report_windows[0] < report_windows[-1]
    assert result["status"] == "ok"
    assert result["hits"][0]["analysis_id"] == current["analysis_id"], (
        "the recovered candidate ranks first globally")
    assert result["scopes"][1]["window"] == max(report_windows)
    assert result["cap_reached"] is False


def test_a_capped_scope_is_reported_even_when_another_is_complete(memo_db, rag, monkeypatch):
    server_auth.set_caller(CallerIdentity(
        "principal-a", frozenset({READ_SCOPE, REPORT_SCOPE}), authenticated=True))
    read_rows, current, stale = _seed_two_scopes()

    read_hits = [_hit(read_rows[0], 0.50), _hit(read_rows[1], 0.40)]
    report_hits = [_hit(stale, 0.99)] * memory_engine.SEARCH_MAX_CANDIDATES
    windows = []
    monkeypatch.setattr(rag_store, "query_scoped",
                        _query_keyed(read_hits, report_hits, windows))
    result = asyncio.run(memory_engine.search_analysis("auth failure", top_k=2))

    assert result["status"] == "partial", "a capped scope makes the search incomplete"
    assert result["capped_scopes"] == ["report"]
    assert result["failed_scopes"] == [], "a cap is a completeness limit, not a failure"
    assert result["cap_reached"] is True
    assert result["scopes"][1]["cap_reached"] is True
    assert max(k for _partition, k in windows) == memory_engine.SEARCH_MAX_CANDIDATES

    from mcp_server.tools.memory import _search_render
    rendered = _search_render(result, "markdown")
    assert "Partial result" in rendered and "report" in rendered
    assert "Search cap reached" in rendered
    payload = json.loads(_search_render(result, "json"))
    assert payload["status"] == "partial"
    assert payload["_memory"]["capped_scopes"] == ["report"]
    assert payload["_memory"]["failed_scopes"] == []
