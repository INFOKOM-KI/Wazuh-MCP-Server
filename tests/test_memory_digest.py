#!/usr/bin/env python3
"""Context digest: a bounded, pull-only view of current analyses.

The digest is where an inference could most easily be laundered into a fact, so these
tests pin claim-class grouping, currentness, scope and completeness. The delivery test
records what the architecture actually supports: a tool response, not injection.
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json

import pytest
from pydantic import BaseModel, ConfigDict
from typing import Literal

from mcp_server import mcp
from mcp_server.core import memory_engine, memory_store, metrics, rag_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.server_auth import READ_SCOPE, REPORT_SCOPE, CallerIdentity
from mcp_server.core.tool_decorator import blueteam_tool
from mcp_server.tools.memory import MemoryDigestInput, blueteam_memory_digest

NAME = "test_digest_probe"
ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}
SUBJECT = "srcip:203.0.113.5"
LOCATORS = [{"source": "wazuh-indexer", "data_namespace": "test-namespace",
             "index_name": "wazuh-alerts-2026.11.29", "doc_id": "doc-a",
             "doc_timestamp": "2026-11-29T10:00:00Z", "doc_sha256": "a" * 64}]
STATE = {"subject": SUBJECT}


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
def _context():
    transport = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    caller = server_auth.set_caller(
        CallerIdentity("principal-a", frozenset({READ_SCOPE}), authenticated=True))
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
             confidence=None, verdict="suspicious"):
    @blueteam_tool(name=NAME, annotations=ANNOTATIONS, memo=True,
                   required_permission=required_permission)
    async def tool(params: _Input) -> str:
        payload = {"value": value}
        memory_engine.set_outcome(memory_engine.ToolOutcome(
            completeness="complete", cacheable=True, payload=payload,
            evidence_locators=LOCATORS,
            analysis=memory_engine.AnalysisScope(
                analysis_type="triage", claim_class=claim_class,
                subject=STATE["subject"], verdict=verdict,
                confidence=confidence, summary="digest fixture " + value)))
        return json.dumps(payload)

    try:
        asyncio.run(tool(_Input(value=value)))
    finally:
        mcp._tool_manager.remove_tool(NAME)


def _digest(**kwargs):
    return asyncio.run(memory_engine.build_digest("auth failure", **kwargs))


# Grouping and currentness

def test_claim_classes_get_their_own_sections(memo_db, rag):
    _capture("A", claim_class="observed_fact")
    STATE["subject"] = "srcip:198.51.100.7"
    _capture("B", claim_class="inferred_assessment", confidence=0.55)

    digest = _digest()["digest"]

    observed = digest.index("**Observed facts**")
    inferred = digest.index("**Machine inferences**")
    assert observed < inferred, "observed facts are listed before inferences"
    assert "conf 0.55" in digest


def test_a_superseded_analysis_never_reaches_the_digest(memo_db, rag):
    _capture("A")
    _capture("B")                        # same family, new revision
    newest = memory_store.analyses_for_subject(
        SUBJECT, memory_engine.security_partition("principal-a", "default",
                                                  "test-namespace", "read"))[0]

    digest = _digest()["digest"]

    assert newest["analysis_id"][:10] in digest
    assert digest.count("id ") == 1, "only the current revision is listed"


def test_the_digest_is_scoped_to_the_caller(memo_db, rag):
    _capture("A")
    server_auth.set_caller(CallerIdentity(
        "principal-b", frozenset({READ_SCOPE}), authenticated=True))

    result = _digest()

    assert result["status"] == "empty"
    assert "No current analysis matched" in result["digest"]


def test_a_caller_without_read_gets_no_digest(memo_db, rag):
    _capture("A")
    server_auth.set_caller(CallerIdentity(
        "principal-a", frozenset({REPORT_SCOPE}), authenticated=True))

    assert _digest()["status"] == "forbidden"


# Completeness and length

def test_partial_retrieval_is_stated_in_the_digest(memo_db, rag, monkeypatch):
    server_auth.set_caller(CallerIdentity(
        "principal-a", frozenset({READ_SCOPE, REPORT_SCOPE}), authenticated=True))
    _capture("A")
    real = rag_store.query_scoped

    async def _flaky(text, *, partitions, policies, **kwargs):
        if partitions and partitions[0] == memory_engine.security_partition(
                "principal-a", "default", "test-namespace", "report"):
            raise RuntimeError("unavailable")
        return await real(text, partitions=partitions, policies=policies, **kwargs)

    monkeypatch.setattr(rag_store, "query_scoped", _flaky)
    result = _digest()

    assert result["status"] == "partial"
    assert "Retrieval incomplete" in result["digest"]
    assert "unavailable: report" in result["digest"]


def test_the_digest_drops_whole_lines_at_the_ceiling(memo_db, rag):
    for index in range(6):
        STATE["subject"] = f"srcip:198.51.100.{index}"
        _capture(f"v{index}")

    result = _digest(max_chars=500)

    assert result["truncated"] is True
    assert "Digest truncated" in result["digest"]
    assert len(result["digest"]) <= 500, "max_chars is a ceiling on the digest"
    for line in result["digest"].splitlines():
        if line.startswith("- `"):
            assert line.rstrip().endswith(line.split("id ")[-1]), "no line is cut short"


# Delivery

def test_the_digest_arrives_as_a_tool_response_not_as_instructions(memo_db, rag):
    nonce = "zzq-nonce-7731"
    _capture("A", verdict=nonce)

    text = asyncio.run(blueteam_memory_digest(
        MemoryDigestInput(query="auth failure", response_format="markdown")))

    assert nonce in text, "the caller receives fresh analysis through the tool result"
    assert mcp.instructions is None, (
        "no caller-scoped memory is placed in the server-wide instructions field")


def test_the_tool_reports_metrics_and_json(memo_db, rag):
    _capture("A")
    before = metrics.snapshot()["digest"]["renders"]

    payload = json.loads(asyncio.run(blueteam_memory_digest(
        MemoryDigestInput(query="auth failure", response_format="json"))))

    assert payload["status"] == "ok"
    assert payload["_memory"]["chars"] == len(payload["digest"])
    assert metrics.snapshot()["digest"]["renders"] == before + 1


def test_the_digest_input_rejects_a_forensic_token():
    with pytest.raises(Exception):
        MemoryDigestInput(query="auth failure", forensic_token="secret")
