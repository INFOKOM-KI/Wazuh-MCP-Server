#!/usr/bin/env python3
"""Digest status, character accounting and the output ceiling.

Three separate claims: an incomplete search stays labelled incomplete even with no
hits, ``chars`` is the length of what was rendered, and the rendered text (header,
headings, separators and notes included) never exceeds ``max_chars``.
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio

import pytest

from mcp_server.core import memory_engine

CLAIMS = ["observed_fact", "enrichment", "analyst_conclusion", "inferred_assessment"]


def _hit(index, claim):
    return {"analysis_id": f"{index:040x}", "analysis_type": "triage",
            "claim_class": claim, "subject": f"srcip:203.0.113.{index}",
            "verdict": "suspicious", "confidence": 0.5,
            "freshness_state": "settled_after_configured_lag",
            "created_at": "2026-12-01T00:00:00Z", "revision_of": "",
            "security_partition": "a" * 64, "permission": "read", "score": 0.9,
            "evidence_count": 1, "evidence": []}


def _fake_search(monkeypatch, *, status, hits, searched=None, failed=None, capped=None):
    result = {"status": status, "hits": hits,
              "searched_scopes": searched if searched is not None else ["read"],
              "failed_scopes": failed or [], "capped_scopes": capped or [],
              "cap_reached": bool(capped), "scopes": []}

    async def _search(*_args, **_kwargs):
        return result

    monkeypatch.setattr(memory_engine, "search_analysis", _search)


def _digest(**kwargs):
    return asyncio.run(memory_engine.build_digest("auth failure", **kwargs))


def test_partial_without_hits_keeps_its_status(monkeypatch):
    _fake_search(monkeypatch, status="partial", hits=[], failed=["report"])

    result = _digest()

    assert result["status"] == "partial", "an incomplete search is not an empty one"
    assert "Retrieval incomplete" in result["digest"]
    assert result["chars"] == len(result["digest"])


def test_empty_retrieval_reports_its_real_length(monkeypatch):
    _fake_search(monkeypatch, status="ok", hits=[])

    result = _digest()

    assert result["status"] == "empty"
    assert result["chars"] == len(result["digest"])
    assert result["chars"] > 0, "a rendered message has a length"
    assert "No current analysis matched" in result["digest"]


def test_all_four_claim_classes_get_their_own_section(monkeypatch):
    hits = [_hit(index, claim) for index, claim in enumerate(CLAIMS)]
    _fake_search(monkeypatch, status="ok", hits=hits)

    digest = _digest(max_chars=4000)["digest"]

    for title in ("Observed facts", "Enrichment", "Analyst conclusions",
                  "Machine inferences"):
        assert f"**{title}**" in digest


@pytest.mark.parametrize("ceiling", [500, 800, 1200, 2000])
def test_the_rendered_digest_never_exceeds_the_ceiling(monkeypatch, ceiling):
    hits = [_hit(index, CLAIMS[index % 4]) for index in range(20)]
    _fake_search(monkeypatch, status="partial", hits=hits, failed=["report"])

    result = _digest(max_chars=ceiling)

    assert len(result["digest"]) <= ceiling
    assert result["chars"] == len(result["digest"])
    assert result["status"] == "partial"


def test_a_long_header_is_measured_too(monkeypatch):
    hits = [_hit(index, CLAIMS[index % 4]) for index in range(12)]
    _fake_search(monkeypatch, status="partial", hits=hits,
                 searched=["read", "write", "report"], failed=["report"],
                 capped=["write"])

    result = _digest(max_chars=500)

    assert len(result["digest"]) <= 500
    assert result["chars"] == len(result["digest"])
    assert "capped: write" in result["digest"] or "unavailable: report" in result["digest"]
    assert result["status"] == "partial"


def test_partial_and_truncated_together_fit(monkeypatch):
    hits = [_hit(index, CLAIMS[index % 4]) for index in range(20)]
    _fake_search(monkeypatch, status="partial", hits=hits, failed=["report"])

    result = _digest(max_chars=600)

    assert result["truncated"] is True
    assert "Digest truncated" in result["digest"]
    assert "Retrieval incomplete" in result["digest"]
    assert len(result["digest"]) <= 600


# Empty results: the truncation flag has to come from the fit, not a constant

LONG_SCOPES = [f"scope-{index:02d}-" + "x" * 50 for index in range(8)]


def test_an_empty_result_with_a_normal_header_reports_no_truncation(monkeypatch):
    _fake_search(monkeypatch, status="ok", hits=[])

    result = _digest(max_chars=500)

    assert result["status"] == "empty"
    assert result["truncated"] is False
    assert result["chars"] == len(result["digest"])
    assert "No current analysis matched" in result["digest"]
    assert len(result["digest"]) <= 500


def test_a_long_header_forces_a_bounded_empty_digest(monkeypatch):
    _fake_search(monkeypatch, status="ok", hits=[], searched=LONG_SCOPES)

    result = _digest(max_chars=500)

    assert len(result["digest"]) <= 500
    assert result["truncated"] is True, "a shortened body must say so"
    assert result["chars"] == len(result["digest"])
    assert result["status"] == "empty"


def test_a_partial_empty_result_with_a_long_header_stays_partial(monkeypatch):
    _fake_search(monkeypatch, status="partial", hits=[], searched=LONG_SCOPES,
                 failed=["report"])

    result = _digest(max_chars=500)

    assert result["status"] == "partial"
    assert result["truncated"] is True
    assert result["chars"] == len(result["digest"])
    assert len(result["digest"]) <= 500
