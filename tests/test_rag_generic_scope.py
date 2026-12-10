#!/usr/bin/env python3
"""Generic RAG retrieval scope: the partition contract, and the case-source exclusion.

The contract under test:

- An identity-bound caller reads its derived partition plus the legacy ``default``
  bucket. ``default`` is a legacy location, not a boundary.
- A caller with no identity is refused, not defaulted to ``default``.
- A generic read never returns case records. A case is reachable only through the
  explicit ``case_id`` path, which needs its own scope.

Deterministic: stub embedder, no ONNX model, no Wazuh, no network.
"""
from __future__ import annotations
import contextlib
import hashlib
import json
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import sqlite3

import pytest

from mcp_server.agents import fp_validator_graph as fpv
from mcp_server.core import rag_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.memory_engine import (LEGACY_SHARED_PARTITION,
                                           caller_partition, generic_partitions)
from mcp_server.tools import rag_kb

_query = rag_kb.blueteam_rag_query.__wrapped__
_ingest = rag_kb.blueteam_rag_ingest.__wrapped__


class _StubEmbedder:
    def embed(self, texts):
        for text in texts:
            yield [float(text.count("a")) + 1.0, float(text.count("b")) + 1.0,
                   float(len(text) % 5) + 1.0, 1.0]


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def _setup(tmp_path):
    config.rag.enabled = True
    config.rag.db_path = str(tmp_path / "rag.db")
    config.rag.model = "stub-model"
    config.rag.allow_download = False
    config.rag.sha256 = ""
    config.rag.max_candidates = 100
    config.rag.top_k = 10
    config.rag.max_chunks = 50000
    config.rag.parent_child = False
    config.memory.data_namespace = "test-ns"
    config.memory.tenant_id = "default"
    rag_store._embedder = _StubEmbedder()
    rag_store._reason = "ready"
    rag_store.clear_matrix_cache()


@pytest.fixture(autouse=True)
def _dormant():
    config.rag.enabled = False
    config.rag.db_path = ""
    rag_store._embedder = None
    rag_store._reason = "not loaded"
    rag_store.clear_matrix_cache()
    yield
    rag_store.clear_matrix_cache()


@contextlib.contextmanager
def _bound(principal: str, scopes=(server_auth.READ_SCOPE, server_auth.WRITE_SCOPE)):
    identity = server_auth.CallerIdentity(
        principal_hash=hashlib.sha256(principal.encode()).hexdigest(),
        scopes=frozenset(scopes), authenticated=True)
    token_caller = server_auth.set_caller(identity)
    token_transport = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    try:
        yield
    finally:
        server_auth.reset_transport(token_transport)
        server_auth.reset_caller(token_caller)


def _partition(principal: str) -> str:
    with _bound(principal):
        return caller_partition(server_auth.memory_identity(), "read")


async def _chunk(text: str, source: str, partition: str, seq: int = 0) -> None:
    inserted, status = await rag_store.add_documents([{
        "source": source, "seq": seq, "text": text, "partition": partition,
        "meta": {"case_id": "case_x"} if source == "cases" else {}}])
    assert status is None and inserted == 1, (inserted, status)


# The partition contract

def test_an_identity_bound_caller_reads_its_own_partition(tmp_path):
    _setup(tmp_path)
    partition = _partition("analyst-a")
    _run(_chunk("alpha brute force note", "knowledge", partition))

    with _bound("analyst-a"):
        out = _run(_query(rag_kb.RagQueryInput(query="alpha brute force",
                                               response_format="json")))

    assert "alpha brute force note" in json.dumps(json.loads(out)["matches"])


def test_the_legacy_default_bucket_stays_readable_under_t2(tmp_path):
    """The transitional compatibility half: pre-partition corpora keep working."""
    _setup(tmp_path)
    _run(_chunk("alpha legacy playbook", "ir_playbooks", LEGACY_SHARED_PARTITION))

    with _bound("analyst-a"):
        out = _run(_query(rag_kb.RagQueryInput(query="alpha legacy playbook",
                                               response_format="json")))

    assert "alpha legacy playbook" in json.dumps(json.loads(out)["matches"])


def test_another_principals_partition_is_not_readable(tmp_path):
    """The isolation half: a second derived partition stays out of reach."""
    _setup(tmp_path)
    theirs = _partition("analyst-b")
    mine = _partition("analyst-a")
    assert theirs != mine
    _run(_chunk("alpha mine", "knowledge", mine, 0))
    _run(_chunk("alpha theirs", "knowledge", theirs, 1))

    with _bound("analyst-a"):
        out = _run(_query(rag_kb.RagQueryInput(query="alpha", response_format="json")))
    text = json.dumps(json.loads(out)["matches"])

    assert "alpha mine" in text
    assert "alpha theirs" not in text


def test_a_caller_without_an_identity_is_refused(tmp_path):
    """Fail closed. Absence of an identity is not a licence to read the legacy bucket."""
    _setup(tmp_path)
    _run(_chunk("alpha legacy playbook", "ir_playbooks", LEGACY_SHARED_PARTITION))

    with _bound_stdio_none():
        out = _run(_query(rag_kb.RagQueryInput(query="alpha", response_format="json")))
    payload = json.loads(out)

    assert payload["status"] == "generic_scope_required"
    assert payload["matches"] == []


@contextlib.contextmanager
def _bound_stdio_none():
    token = server_auth.set_transport(None)
    try:
        yield
    finally:
        server_auth.reset_transport(token)


def test_generic_partitions_returns_none_without_identity():
    with _bound_stdio_none():
        assert generic_partitions() is None


def test_generic_partitions_includes_the_legacy_bucket_for_a_real_caller():
    config.memory.data_namespace = "test-ns"
    config.memory.tenant_id = "default"
    with _bound("analyst-a"):
        partitions = generic_partitions()

    assert partitions == [_partition("analyst-a"), LEGACY_SHARED_PARTITION]


# Case records are reachable only through the case path

def test_a_generic_read_never_returns_case_records(tmp_path):
    """The requirement that matters most: omitting the source filter is not a way in."""
    _setup(tmp_path)
    partition = _partition("analyst-a")
    _run(_chunk("alpha case conclusion", "cases", partition, 0))
    _run(_chunk("alpha knowledge note", "knowledge", partition, 1))

    with _bound("analyst-a"):
        out = _run(_query(rag_kb.RagQueryInput(query="alpha", response_format="json")))
    payload = json.loads(out)

    assert all(match["source"] != "cases" for match in payload["matches"])
    assert "alpha knowledge note" in json.dumps(payload["matches"])


def test_an_explicit_cases_source_still_demands_a_case_id(tmp_path):
    _setup(tmp_path)
    partition = _partition("analyst-a")
    _run(_chunk("alpha case conclusion", "cases", partition))

    with _bound("analyst-a"):
        out = _run(_query(rag_kb.RagQueryInput(query="alpha", sources=["cases"],
                                              response_format="json")))

    assert json.loads(out)["status"] == "case_scope_required"


def test_the_case_path_still_returns_the_case(tmp_path):
    """The exclusion must not have closed the path it protects."""
    _setup(tmp_path)
    partition = _partition("analyst-a")
    _run(_chunk("alpha case conclusion", "cases", partition))

    with _bound("analyst-a"):
        out = _run(_query(rag_kb.RagQueryInput(query="alpha", case_id="case_x",
                                              response_format="json")))
    payload = json.loads(out)

    assert payload["case_context"]["case_id"] == "case_x"
    assert "alpha case conclusion" in json.dumps(payload["matches"])


# The false-positive validator

def test_fp_validator_reads_its_knowledge_base(tmp_path):
    _setup(tmp_path)
    partition = _partition("analyst-a")
    _run(_chunk("alpha confirmed false positive scanner noise", "false_positives",
                partition))

    with _bound("analyst-a"):
        result = _run(fpv.run_fp_validation("198.51.100.5", "alpha scanner noise"))

    assert result["matches"], "the knowledge base must still be retrievable"
    assert result["evidence"]["corpus_searched"] is True


def test_fp_validator_does_not_reach_case_records(tmp_path):
    """It has no case id, so it must not read case records at all."""
    _setup(tmp_path)
    partition = _partition("analyst-a")
    _run(_chunk("alpha case conclusion only", "cases", partition, 0))
    _run(_chunk("alpha unrelated playbook", "ir_playbooks", partition, 1))

    with _bound("analyst-a"):
        result = _run(fpv.run_fp_validation("198.51.100.5", "alpha case conclusion"))

    sources = {match.get("source") for match in result["matches"]}
    assert "cases" not in sources


def test_fp_validator_refuses_without_an_identity(tmp_path):
    """No identity means no partition, so the corpus read is refused rather than
    silently widened to the legacy bucket."""
    _setup(tmp_path)
    _run(_chunk("alpha confirmed false positive", "false_positives",
                LEGACY_SHARED_PARTITION))

    with _bound_stdio_none():
        result = _run(fpv.run_fp_validation("198.51.100.5", "alpha scanner noise"))

    assert result["evidence"]["corpus_status"] == "scope_required"
    assert result["verdict"] == "validation_incomplete"
    assert result["matches"] == []


# Audit: no other path bypasses the contract

def test_no_other_caller_reaches_rag_store_query_unscoped():
    """A grep-level guard. Every generic call site must pass a partition filter, and
    the only permitted unscoped caller is the one inside rag_store itself."""
    import pathlib
    import re

    root = pathlib.Path(__file__).resolve().parent.parent / "mcp_server"
    offenders = []
    for path in root.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"rag_store\.query\(", text):
            window = text[max(0, match.start() - 500):match.start() + 500]
            lineno = text[:match.start()].count(chr(10)) + 1
            where = f"{path.relative_to(root)}:{lineno}"
            if "partitions=None" in window:
                offenders.append(f"{where} (explicit partitions=None)")
            elif "partitions" not in window:
                offenders.append(f"{where} (no partition filter)")

    assert offenders == [], (
        "unscoped generic RAG reads found: " + ", ".join(offenders))
