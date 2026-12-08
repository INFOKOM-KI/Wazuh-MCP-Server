#!/usr/bin/env python3
"""P3: `blueteam_wazuh_alert_summarize` as an L1 cache and an L2 observed-fact record.

Written before the implementation. Two questions drive every test here:

- Is a stored summary still a correct answer, given that the window rolls and new
  alerts keep arriving? The key must separate every semantically relevant parameter,
  the TTL must be the staleness bound, and `refresh=true` must always reach the
  indexer.
- Can an alert summary be recorded honestly? A summary is a set of observed facts, so
  the claim class is `observed_fact`, which requires a complete evidence manifest. The
  indexer response already carries `_id` and `_index` per hit and `@timestamp` in the
  source, so the locators exist; the tool currently drops them.

The indexer is faked. Nothing here contacts Wazuh.

Run: pytest tests/test_alert_summarize_memory.py -q
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json

import pytest

from mcp_server.core import memory_engine, memory_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.server_auth import READ_SCOPE, CallerIdentity
from mcp_server.tools import alert_summarize as summary_tool

SRCIP = "8.8.8.8"


def _doc(doc_id: str, rule_id: str, ts: str = "2026-12-08T10:00:00.000Z") -> dict:
    return {"_id": doc_id, "_index": "wazuh-alerts-4.x-2026.12.08",
            "_source": {"@timestamp": ts,
                        "agent": {"name": "thezoo-prod"},
                        "rule": {"id": rule_id, "level": 10,
                                 "description": f"rule {rule_id}",
                                 "groups": ["web"]},
                        "data": {"srcip": SRCIP, "domain": "example.test",
                                 "url": "http://example.test/login",
                                 "user_agent": "curl/8.0"}}}


@pytest.fixture
def store(tmp_path):
    saved = {field: getattr(config.memory, field) for field in
             ("enabled", "db_path", "memo_enabled", "data_namespace", "tenant_id",
              "memo_ttl_seconds", "memo_db_busy_ms", "memo_max_rows",
              "analysis_ttl_seconds", "memo_ingest_lag_seconds")}
    config.memory.enabled = True
    config.memory.db_path = str(tmp_path / "memory.db")
    config.memory.memo_enabled = True
    config.memory.data_namespace = "test-namespace"
    config.memory.tenant_id = "default"
    config.memory.memo_ttl_seconds = 300
    config.memory.memo_db_busy_ms = 5000
    config.memory.memo_max_rows = 2000
    config.memory.memo_ingest_lag_seconds = 900
    yield config.memory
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
def indexer(monkeypatch):
    """A mutable fake indexer: the test decides what the next query returns."""
    state = {"docs": [_doc("doc-a", "600029")], "calls": [], "error": None,
             "total": None}

    async def fake_post(body):
        state["calls"].append(body)
        if state["error"] is not None:
            return state["error"]
        total = len(state["docs"]) if state["total"] is None else state["total"]
        return {"hits": {"total": {"value": total, "relation": "eq"},
                         "hits": state["docs"]}}

    monkeypatch.setattr(summary_tool, "_wazuh_indexer_post", fake_post)
    return state


def _call(**kwargs):
    return asyncio.run(summary_tool.blueteam_wazuh_alert_summarize(
        summary_tool.AlertSummarizeInput(srcip=SRCIP, **kwargs)))


def _meta(markdown: str) -> dict:
    head, sep, _body = markdown.partition("\n---\n")
    assert sep, f"not a markdown replay: {markdown[:80]}"
    return json.loads(head)


def _partition() -> str:
    return memory_engine.security_partition("principal-a", "default",
                                            "test-namespace", "read")


# L1: capture, identity, freshness

def test_a_summary_is_captured_and_replayed(store, caller, indexer):
    first = _call()
    second = _call()

    assert len(indexer["calls"]) == 1, "the second call re-queried the indexer"
    assert _meta(second)["replay"] is True
    assert second.partition("\n---\n")[2] == first


def test_the_window_and_agent_filter_are_part_of_the_identity(store, caller, indexer):
    _call(since="24h")
    _call(since="24h")
    assert len(indexer["calls"]) == 1

    _call(since="1h")
    assert len(indexer["calls"]) == 2, "a different window reused the stored summary"

    _call(since="1h", agent_name="thezoo-prod")
    assert len(indexer["calls"]) == 3, "an agent filter reused the stored summary"


def test_refresh_reaches_the_indexer_and_shows_a_new_alert(store, caller, indexer):
    _call()
    indexer["docs"] = [_doc("doc-a", "600029"), _doc("doc-b", "600030")]

    refreshed = _call(refresh=True)

    assert len(indexer["calls"]) == 2, "refresh served the stored summary"
    assert "600030" in refreshed
    assert "_replay" not in refreshed


def test_an_expired_summary_does_not_hide_new_alerts(store, caller, indexer):
    config.memory.memo_ttl_seconds = 0
    _call()
    # Prove the first call really produced both records before relying on the miss.
    assert memory_store.result_memory_stats()["snapshots"] == 1, "fixture: no snapshot"
    assert memory_store.analyses_for_subject(f"srcip:{SRCIP}", _partition()), (
        "fixture: no analysis stored")

    indexer["docs"] = [_doc("doc-a", "600029"), _doc("doc-b", "600030")]
    second = _call()

    assert len(indexer["calls"]) == 2, "an expired snapshot was served"
    assert "600030" in second


def test_the_capture_records_its_absolute_window(store, caller, indexer):
    _call()
    meta = _meta(_call())

    assert meta["captured_at"] == meta["stored_at"]
    assert meta["window"]["from"], "the capture has no absolute window start"
    assert meta["window"]["to"], "the capture has no absolute window end"


# L2: what gets recorded, and what must not

def test_the_analysis_is_an_observed_fact_with_evidence_from_the_hits(store, caller,
                                                                     indexer):
    _call()

    rows = memory_store.analyses_for_subject(f"srcip:{SRCIP}", _partition())
    assert len(rows) == 1, f"no analysis recorded: {rows}"
    analysis = rows[0]
    assert analysis["claim_class"] == "observed_fact"
    assert analysis["analysis_type"] == "triage"
    assert analysis["summary"], "the analysis carries no summary to retrieve later"

    evidence = memory_store.evidence_for_analysis(analysis["analysis_id"])
    assert {e["doc_id"] for e in evidence} == {"doc-a"}, (
        "the evidence manifest is not built from the indexer hits")


def test_an_indexer_error_records_nothing(store, caller, indexer):
    indexer["error"] = {"error": {"reason": "index_not_found"}}

    body = _call()

    assert len(indexer["calls"]) == 1, "fixture: the query never reached the indexer"
    assert "index_not_found" in body, f"fixture: no error was reported: {body[:120]}"
    assert memory_store.result_memory_stats()["snapshots"] == 0
    assert memory_store.analyses_for_subject(f"srcip:{SRCIP}", _partition()) == []


def test_a_complete_window_is_recorded_and_a_replay_does_not_requery(store, caller,
                                                                    indexer):
    """The positive control for the two negative tests above: the same fixture, no
    error and no truncation, must produce exactly one snapshot and one analysis.
    """
    _call()

    assert len(indexer["calls"]) == 1
    assert memory_store.result_memory_stats()["snapshots"] == 1
    assert len(memory_store.analyses_for_subject(f"srcip:{SRCIP}", _partition())) == 1


def test_a_truncated_window_is_not_recorded_as_a_complete_fact(store, caller, indexer):
    """The indexer matched more alerts than the tool returned, so the summary describes
    a sample. Recording it as a complete observed fact would overstate it.
    """
    indexer["total"] = 500
    body = _call(limit=10)  # 1 document returned, indexer matched 500

    # The fixture really is truncated, and the tool said so.
    assert indexer["calls"][0]["size"] == 10
    assert "Incomplete" in body or "truncated" in body.lower(), (
        f"fixture: the response does not report a partial window: {body[:160]}")
    assert memory_store.analyses_for_subject(f"srcip:{SRCIP}", _partition()) == []
    assert memory_store.result_memory_stats()["snapshots"] == 0


def test_an_agent_filtered_summary_is_cached_but_never_filed_as_the_ip_history(
        store, caller, indexer):
    """One IP, two scopes. The all-agent run is the subject's conclusion; the filtered
    run is a slice of it, so it is cached and states its scope but must not supersede
    the broader analysis - otherwise the digest would read a narrowed summary as the
    complete history of that IP.
    """
    _call()
    rows = memory_store.analyses_for_subject(f"srcip:{SRCIP}", _partition())
    assert len(rows) == 1 and "agents: all" in rows[0]["summary"], (
        "fixture: the all-agent analysis was not recorded")

    _call(agent_name="thezoo-prod")
    replayed = _call(agent_name="thezoo-prod")

    assert len(indexer["calls"]) == 2, "the filtered request was not cached separately"
    assert _meta(replayed)["replay"] is True, "the filtered request was not replayed"

    rows = memory_store.analyses_for_subject(f"srcip:{SRCIP}", _partition())
    assert len(rows) == 1, "an agent slice superseded the all-agent analysis"
    assert "agents: all" in rows[0]["summary"]

    # What the agent actually reads: the digest can only show the all-agent conclusion,
    # and it says which scope that conclusion covers.
    digest = asyncio.run(memory_engine.build_digest(
        "what happened", subject=f"srcip:{SRCIP}"))["digest"]
    assert "agents: all" in digest
    assert "thezoo-prod" not in digest, (
        "an agent-filtered slice was presented as the IP's history")
