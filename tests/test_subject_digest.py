#!/usr/bin/env python3
"""P3: subject-recency retrieval and a digest that carries the analysis itself.

Written before the implementation. At the time `blueteam_memory_digest` reached
retrieval only through RAG, so with `BLUETEAM_RAG_ENABLED=false` it answered `disabled`,
even though every analysis row it needs was already in `BLUETEAM_MEM_DB` with
`analyses_for_subject()` available to read it.

What these tests require:

1. Subject-scoped retrieval works with RAG off.
2. The digest carries the stored `summary`, so the agent can reuse the previous
   conclusion instead of fetching the whole record again.
3. Metadata the agent needs to judge it is in the rendering: subject, type, claim
   class, status, freshness, timestamp and evidence count.
4. Partition, expiry and soft deletion still bind, recency order is deterministic,
   `max_chars` never splits an entry, and an empty or truncated result says so.

Fixture captures are seeded through the real memo path, exactly as a producer does, so
there is no second code path in here to drift from production.

Run: pytest tests/test_subject_digest.py -q
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json

import pytest
from pydantic import BaseModel, ConfigDict, Field
from typing import Literal

from mcp_server import mcp
from mcp_server.core import memory_engine, memory_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.server_auth import READ_SCOPE, CallerIdentity
from mcp_server.core.tool_decorator import blueteam_tool

NAME = "p3_digest_probe"
SUBJECT = "srcip:203.0.113.5"
OTHER_SUBJECT = "srcip:198.51.100.7"
ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}
LOCATORS = [{"source": "wazuh-alerts", "data_namespace": "test-namespace",
             "index_name": "wazuh-alerts-4.x-2026.12.08", "doc_id": "doc-1",
             "doc_timestamp": "2026-12-08T10:00:00Z", "doc_sha256": "a" * 64}]


class _Input(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: str = "alpha"
    response_format: Literal["json", "markdown"] = "json"


@pytest.fixture
def store(tmp_path):
    saved = {field: getattr(config.memory, field) for field in
             ("enabled", "db_path", "memo_enabled", "data_namespace", "tenant_id",
              "memo_ttl_seconds", "memo_db_busy_ms", "memo_max_rows",
              "analysis_ttl_seconds")}
    config.memory.enabled = True
    config.memory.db_path = str(tmp_path / "memory.db")
    config.memory.memo_enabled = True
    config.memory.data_namespace = "test-namespace"
    config.memory.tenant_id = "default"
    config.memory.memo_ttl_seconds = 300
    config.memory.memo_db_busy_ms = 5000
    config.memory.memo_max_rows = 2000
    config.memory.payload_max_bytes = 131072   # padding fixtures need the real cap
    yield config.memory
    for field, value in saved.items():
        setattr(config.memory, field, value)


@pytest.fixture
def rag_off():
    """The milestone runs with retrieval that needs no embedder."""
    saved = (config.rag.enabled, config.rag.db_path)
    config.rag.enabled = False
    config.rag.db_path = ""
    yield
    config.rag.enabled, config.rag.db_path = saved


@pytest.fixture
def caller():
    transport = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    token = server_auth.set_caller(
        CallerIdentity("principal-a", frozenset({READ_SCOPE}), authenticated=True))

    def switch(principal="principal-a"):
        server_auth.set_caller(
            CallerIdentity(principal, frozenset({READ_SCOPE}), authenticated=True))

    yield switch
    server_auth.reset_caller(token)
    server_auth.reset_transport(transport)


TYPES = ("triage", "investigation", "curated_report", "cve_assess", "beacon")


def _seed(value: str, *, subject: str = SUBJECT, summary: str | None = None,
          evidence=LOCATORS, padding: int = 0, analysis_type: str = "triage") -> None:
    """One analysis, written the way a producer writes it.

    ``padding`` inflates the stored payload without touching the summary, which is how
    a real record looks: a full tool body behind a one-sentence conclusion.
    """
    @blueteam_tool(name=NAME, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _Input) -> str:
        payload = {"value": params.value, "body": "z" * padding}
        memory_engine.set_outcome(memory_engine.ToolOutcome(
            completeness="complete", cacheable=True, payload=payload,
            evidence_locators=list(evidence),
            analysis=memory_engine.AnalysisScope(
                analysis_type=analysis_type, claim_class="observed_fact",
                subject=subject, verdict="suspicious",
                summary=summary if summary is not None else f"analysis of {params.value}")))
        return json.dumps(payload)

    try:
        asyncio.run(tool(_Input(value=value)))
    finally:
        mcp._tool_manager.remove_tool(NAME)


def _partition() -> str:
    return memory_engine.security_partition("principal-a", "default",
                                            "test-namespace", "read")


def _digest(**kwargs):
    kwargs.setdefault("subject", SUBJECT)
    return asyncio.run(memory_engine.build_digest("alerts", **kwargs))


def _hits(result):
    return (result.get("search") or {}).get("hits") or []


# Retrieval works without RAG

def test_subject_recency_retrieval_works_with_rag_disabled(store, rag_off, caller):
    _seed("a", analysis_type="triage")
    _seed("b", analysis_type="investigation")

    result = _digest()

    assert config.rag.enabled is False
    assert result["status"] == "ok", f"status={result['status']}: {result.get('search')}"
    assert len(_hits(result)) == 2


def test_another_subject_is_not_returned(store, rag_off, caller):
    _seed("a")
    _seed("b", subject=OTHER_SUBJECT)

    result = _digest()

    subjects = {hit["subject"] for hit in _hits(result)}
    assert subjects == {SUBJECT}


def test_another_principal_sees_nothing(store, rag_off, caller):
    _seed("a")
    caller("principal-b")

    result = _digest()

    assert result["status"] == "empty"
    assert _hits(result) == []


# Digest content

def test_the_digest_carries_the_analysis_summary(store, rag_off, caller):
    _seed("a", summary="Credential stuffing from 203.0.113.5 against /login, rule 600029 "
                       "fired 12 times in 24h; no successful login.")

    digest = _digest()["digest"]

    assert "Credential stuffing from 203.0.113.5" in digest, (
        "the digest omits the stored summary, so the agent must fetch the record again")


def test_the_digest_states_subject_status_classification_and_freshness(store, rag_off,
                                                                       caller):
    _seed("a")

    digest = _digest()["digest"]

    assert SUBJECT in digest
    assert "triage" in digest
    assert "Observed facts" in digest          # the claim-class heading
    assert "open_window" in digest or "settled_after_configured_lag" in digest
    assert "warning" not in digest.lower()  # no placeholder text in place of a value


def test_evidence_references_reach_the_hit(store, rag_off, caller):
    _seed("a")

    hit = _hits(_digest())[0]

    assert hit["evidence_count"] == 1
    assert hit["evidence"][0]["doc_id"] == "doc-1"
    assert hit["evidence"][0]["index_name"] == "wazuh-alerts-4.x-2026.12.08"


# Currentness

def test_expired_analyses_are_excluded(store, rag_off, caller):
    _seed("a", analysis_type="triage")
    config.memory.analysis_ttl_seconds = 0
    _seed("b", analysis_type="investigation")  # written already expired

    result = _digest()

    assert len(_hits(result)) == 1, f"expected only the live analysis: {_hits(result)}"
    assert "analysis of a" in result["digest"]
    assert "analysis of b" not in result["digest"], "an expired analysis was returned"


def test_soft_deleted_analyses_are_excluded(store, rag_off, caller):
    _seed("a")
    memory_store.prune_analyses(now="2100-01-01T00:00:00Z")

    result = _digest()

    assert result["status"] == "empty", "a soft-deleted analysis was returned"


def test_an_empty_result_is_explicit(store, rag_off, caller):
    result = _digest()

    assert result["status"] == "empty"
    assert "No current analysis matched" in result["digest"]


def test_recency_order_is_deterministic(store, rag_off, caller):
    for value, analysis in zip(("a", "b", "c"), TYPES):
        _seed(value, analysis_type=analysis)

    first = [hit["analysis_id"] for hit in _hits(_digest())]
    second = [hit["analysis_id"] for hit in _hits(_digest())]

    assert first == second, "two identical calls returned a different order"
    assert len(first) == 3
    # Newest capture first: 'c' was seeded last, so its summary leads the digest.
    assert _digest()["digest"].index("analysis of c") < _digest()["digest"].index("analysis of a")


# Bounded rendering

def test_max_chars_is_enforced_without_splitting_an_entry(store, rag_off, caller):
    for index, analysis in enumerate(TYPES):
        _seed(str(index), summary=f"summary {index} " + "x" * 300,
              analysis_type=analysis)

    result = _digest(max_chars=900)

    assert len(TYPES) == 5, "fixture assumes five distinct analysis types"
    assert result["chars"] == len(result["digest"])
    assert result["chars"] <= 900
    assert result["truncated"] is True
    assert "Digest truncated" in result["digest"]
    # An entry is one string, so dropping one can never leave its metadata behind
    # without its summary. Every rendered entry must therefore have its summary line.
    lines = result["digest"].splitlines()
    entries = [index for index, line in enumerate(lines) if line.startswith("- `")]
    assert entries, "fixture: nothing rendered"
    for index in entries:
        assert index + 1 < len(lines) and lines[index + 1].startswith("  "), (
            "an entry was rendered without its summary, or was cut in half")


def test_more_matching_records_than_rendered_are_reported(store, rag_off, caller):
    for value, analysis in zip(("a", "b", "c"), TYPES):
        _seed(value, analysis_type=analysis)

    result = _digest(top_k=2)

    assert len(_hits(result)) == 2
    scope_report = (result.get("search") or {}).get("capped_scopes") or []
    assert result.get("truncated") is True or scope_report, (
        "a fourth record could be hidden behind the store limit with nothing to say so")


def test_the_digest_replaces_several_records_with_one_bounded_view(store, rag_off,
                                                                  caller):
    """The intended benefit, measured without pretending to measure tokens.

    Six numbers, kept apart on purpose: how much history exists, how much of it one
    call renders, what those records weigh at the source, what the digest weighs, and
    whether anything was dropped. Character and byte counts bound the context; they are
    not token counts and this test makes no token claim.
    """
    for index, analysis in enumerate(TYPES):
        _seed(str(index), summary=f"finding {index} " + "y" * 120, padding=2000,
              analysis_type=analysis)

    rows = memory_store.analyses_for_subject(SUBJECT, _partition(), limit=100)
    payload_bytes = {row["analysis_id"]: (memory_store.get_payload(row["payload_id"])
                                          or {}).get("content_bytes", 0) for row in rows}
    result = _digest(top_k=8, max_chars=700)
    # "Included" means rendered in the digest, not merely matched: the ceiling can drop
    # entries, and comparing against matched-but-dropped sources would flatter it.
    rendered_ids = [hit["analysis_id"] for hit in _hits(result)
                    if f"id {hit['analysis_id'][:10]}" in result["digest"]]

    report = {
        "records_available": len(rows),
        "source_bytes_all": sum(payload_bytes.values()),
        "records_included": len(rendered_ids),
        "source_bytes_included": sum(payload_bytes.get(i, 0) for i in rendered_ids),
        "digest_chars": result["chars"],
        "omitted": len(rows) - len(rendered_ids),
        "truncated": bool(result.get("truncated", False)),
        "retrieval_calls": 1,
    }
    assert report["records_available"] == 5
    assert 0 < report["records_included"] <= report["records_available"]
    assert report["omitted"] == report["records_available"] - report["records_included"]
    # The digest covers a bounded subset, so compare it against the sources it stands in
    # for, not against the whole table.
    assert report["digest_chars"] < report["source_bytes_included"], report


def test_reaching_the_store_limit_is_reported_as_capped(store, rag_off, caller,
                                                        monkeypatch):
    """One row more than the digest renders is requested, so "there is more" is
    observable. At the store's 100-row ceiling that probe cannot answer, and claiming a
    complete history there would be a false statement rather than a rounding choice.
    """
    rows = [{"analysis_id": f"{index:040d}", "analysis_type": "triage",
             "claim_class": "observed_fact", "subject": SUBJECT, "verdict": "",
             "summary": "bounded", "confidence": None, "freshness_state": "open_window",
             "assessment_status": "complete", "created_at": "2026-12-08T10:00:00Z",
             "revision_of": "", "security_partition": _partition()}
            for index in range(100)]
    monkeypatch.setattr(memory_store, "analyses_for_subject", lambda *a, **k: rows)
    monkeypatch.setattr(memory_store, "evidence_for_analysis", lambda *a, **k: [])

    result = asyncio.run(memory_engine._recent_by_subject(
        server_auth.current_caller(), ["read"], SUBJECT, {}, 100))

    assert len(result["hits"]) == 100
    assert result["status"] == "partial", "a full window was reported as complete"
    assert result["capped_scopes"] == ["read"]


def test_a_superseded_revision_is_not_rendered_as_a_second_answer(store, rag_off, caller):
    """Two runs of the same analysis type are one conclusion, two revisions.

    The store keeps both rows - that history is what ``analyses_for_subject`` is for -
    but a digest that rendered both would present a superseded conclusion as a rival
    answer. Only the current revision may appear, and the history must survive.
    """
    _seed("old", summary="first conclusion")
    _seed("new", summary="corrected conclusion")   # same type, so it supersedes

    rows = memory_store.analyses_for_subject(SUBJECT, _partition(), limit=100)
    assert len(rows) == 2, "fixture: the earlier revision was not kept"
    superseded = [row for row in rows if row["superseded_by"]]
    assert len(superseded) == 1, "fixture: nothing was superseded"

    result = _digest()

    assert len(_hits(result)) == 1, "a superseded revision reached the digest"
    assert "corrected conclusion" in result["digest"]
    assert "first conclusion" not in result["digest"]
