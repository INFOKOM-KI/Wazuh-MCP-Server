#!/usr/bin/env python3
"""Case-scoped RAG retrieval: the case filter, the partition it rides on, and the
cache key that keeps the two cases apart.

The case filter narrows a read to one ``case_id``; it never authorizes it. These
tests pin three properties that can each fail silently:

1. ``case_id`` reaches the SQL that builds the score matrix, so a second case never
   appears in the first case's candidate set.
2. ``case_id`` is part of ``_load_matrix``'s cache key. Without that, the single-slot
   matrix built for case A answers a query for case B, and the SQL predicate is
   irrelevant because it is not re-run.
3. The partition derived from the caller is applied alongside the case filter, so a
   case id reused across partitions reads only its own partition.

Store and embedder are stubs; no ONNX model, no Wazuh, no network.
"""
from __future__ import annotations
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import contextlib
import hashlib
import json
import sqlite3

import pytest
from pydantic import ValidationError

from mcp_server.core import case_store, rag_store, server_auth
from mcp_server.core.exceptions import BlueTeamMCPError
from mcp_server.core.config import config
from mcp_server.core.memory_engine import caller_partition
from mcp_server.tools import rag_kb

_ingest = rag_kb.blueteam_rag_ingest.__wrapped__
_query = rag_kb.blueteam_rag_query.__wrapped__


class _StubEmbedder:
    """Deterministic 4-dim embedder; character content drives the vector."""

    def embed(self, texts):
        for text in texts:
            yield [float(text.count("a")) + 1.0, float(text.count("b")) + 1.0,
                   float(len(text) % 5) + 1.0, 1.0]


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def _clear_cache():
    rag_store._cache_key = None
    rag_store._cache_rows = None
    rag_store._cache_matrix = None
    rag_store._cache_stats = None


def _setup_store(tmp_path):
    config.rag.enabled = True
    config.rag.db_path = str(tmp_path / "rag.db")
    config.rag.model = "stub-model"
    config.rag.allow_download = False
    config.rag.max_chunks = 50000
    config.rag.sha256 = ""
    # Parent folding would merge hits and blur which case produced them.
    config.rag.parent_child = False
    rag_store._embedder = _StubEmbedder()
    rag_store._reason = "ready"
    _clear_cache()


@pytest.fixture(autouse=True)
def _dormant_store():
    config.rag.enabled = False
    config.rag.db_path = ""
    rag_store._embedder = None
    rag_store._reason = "not loaded"
    _clear_cache()
    yield
    _clear_cache()


# The T2 deployment is one shared HTTP key, so the fixtures model that and not stdio.
# Stdio is the local read-only identity and cannot ingest cases at all.
_WRITE_SCOPES = (server_auth.READ_SCOPE, server_auth.WRITE_SCOPE)


@contextlib.contextmanager
def _bound(principal: str, scopes=_WRITE_SCOPES):
    """Bind an authenticated HTTP caller for the duration of the block."""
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


@contextlib.contextmanager
def _bound_stdio(principal: str = "analyst-a"):
    """Bind a stdio principal: derivable partition, read scope, not authenticated."""
    saved = server_auth._STDIO_PRINCIPAL
    server_auth._STDIO_PRINCIPAL = principal
    token = server_auth.set_transport(server_auth.STDIO_TRANSPORT)
    try:
        yield
    finally:
        server_auth.reset_transport(token)
        server_auth._STDIO_PRINCIPAL = saved


@pytest.fixture
def analyst():
    """The shared T2 key: authenticated HTTP, read and write."""
    config.memory.data_namespace = "test-ns"
    config.memory.tenant_id = "default"
    with _bound("analyst-a"):
        yield "analyst-a"


def _partition(principal: str) -> str:
    """The partition a principal resolves to, computed the way both tool paths do."""
    previous_namespace = config.memory.data_namespace
    config.memory.data_namespace = previous_namespace or "test-ns"
    try:
        with _bound(principal):
            return caller_partition(server_auth.memory_identity(), "read")
    finally:
        config.memory.data_namespace = previous_namespace


async def _write_case_chunk(text: str, case_id: str, partition: str, seq: int) -> None:
    inserted, status = await rag_store.add_documents([{
        "source": "cases", "seq": seq, "text": text,
        "meta": {"case_id": case_id, "created_at": "2026-12-01T00:00:00+00:00",
                 "updated_at": "2026-12-02T00:00:00+00:00"},
        "partition": partition,
    }])
    assert status is None and inserted == 1, (inserted, status)


# Metadata: only fields the case record actually carries

def test_case_ingest_metadata_round_trips_and_carries_no_invented_fields(monkeypatch):
    """meta holds case_id plus the record's own timestamps. No record_type, no
    provenance: case_store has neither field, so neither may be synthesized."""
    case = {"case_id": "case_meta01", "title": "Mail relay probe",
            "created_at": "2026-11-01T01:02:03+00:00",
            "updated_at": "2026-11-04T05:06:07+00:00",
            "srcips": ["203.0.113.9"], "iocs": ["evil.example"], "verdicts": [],
            "notes": "first look"}
    monkeypatch.setattr(case_store, "_cases", {case["case_id"]: case})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")

    docs = rag_kb._docs_from_cases(400, 50)

    assert docs, "a case record must produce at least one chunk"
    for doc in docs:
        assert doc["meta"] == {"case_id": "case_meta01",
                               "created_at": "2026-11-01T01:02:03+00:00",
                               "updated_at": "2026-11-04T05:06:07+00:00"}
        assert set(doc["meta"]) == {"case_id", "created_at", "updated_at"}


def test_child_chunks_keep_the_meta_the_filter_reads(monkeypatch):
    """The SQL filter reads meta on child rows, so a long case must stamp every one."""
    long_note = "detail " * 400
    case = {"case_id": "case_long01", "title": "Long case",
            "created_at": "2026-11-01T00:00:00+00:00",
            "updated_at": "2026-11-02T00:00:00+00:00",
            "srcips": [], "iocs": [], "verdicts": [], "notes": long_note}
    monkeypatch.setattr(case_store, "_cases", {case["case_id"]: case})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")

    docs = rag_kb._docs_from_cases(120, 20)
    children = [d for d in docs if not d.get("is_parent")]

    assert len(children) > 1, "the fixture must split into several chunks"
    assert all(d["meta"]["case_id"] == "case_long01" for d in children)


# S6: two cases inside one partition

def test_s6_cross_case_isolation_query_never_returns_the_other_case(tmp_path, analyst):
    """A case read is exclusive: the other case's chunk is not in the matrix at all."""
    _setup_store(tmp_path)
    partition = _partition(analyst)
    _run(_write_case_chunk("alpha incident in case A", "case_A", partition, 0))
    _run(_write_case_chunk("alpha incident in case B", "case_B", partition, 1))

    hits_a, _ = _run(rag_store.query("alpha", sources=["cases"],
                                     partitions=[partition], case_ids=["case_A"]))
    hits_b, _ = _run(rag_store.query("alpha", sources=["cases"],
                                     partitions=[partition], case_ids=["case_B"]))

    texts_a = [h["text"] for h in hits_a]
    texts_b = [h["text"] for h in hits_b]
    assert texts_a and all("case A" in t for t in texts_a)
    assert texts_b and all("case B" in t for t in texts_b)
    assert set(texts_a).isdisjoint(texts_b)


def test_s6_cache_key_records_the_case_identity(tmp_path, analyst):
    """The single-slot matrix cache must key on the case, or it answers the wrong case."""
    _setup_store(tmp_path)
    partition = _partition(analyst)
    _run(_write_case_chunk("alpha incident in case A", "case_A", partition, 0))
    _run(_write_case_chunk("alpha incident in case B", "case_B", partition, 1))

    _run(rag_store.query("alpha", sources=["cases"],
                         partitions=[partition], case_ids=["case_A"]))
    key_a = rag_store._cache_key

    _run(rag_store.query("alpha", sources=["cases"],
                         partitions=[partition], case_ids=["case_B"]))
    key_b = rag_store._cache_key

    assert key_a != key_b, "a case-scoped query must not reuse another case's matrix"
    assert rag_store._cache_key is not None


def test_s6_alternating_cases_does_not_reuse_the_previous_matrix(tmp_path, analyst):
    """A then B then A again. The middle read is the one that catches a stale matrix:
    a shared cache key hands B the matrix built for A, so B's hits come back labelled A."""
    _setup_store(tmp_path)
    partition = _partition(analyst)
    _run(_write_case_chunk("alpha incident in case A", "case_A", partition, 0))
    _run(_write_case_chunk("alpha incident in case B", "case_B", partition, 1))

    first, _ = _run(rag_store.query("alpha", sources=["cases"],
                                    partitions=[partition], case_ids=["case_A"]))
    second, _ = _run(rag_store.query("alpha", sources=["cases"],
                                     partitions=[partition], case_ids=["case_B"]))
    third, _ = _run(rag_store.query("alpha", sources=["cases"],
                                    partitions=[partition], case_ids=["case_A"]))

    assert all("case A" in h["text"] for h in first)
    assert all("case B" in h["text"] for h in second), \
        "the second read reused the first case's cached matrix"
    assert [h["text"] for h in first] == [h["text"] for h in third]


# S7: the same case id planted in two partitions

def test_s7_same_case_id_in_two_partitions_reads_only_its_own(tmp_path, analyst):
    """A case id is a grouping key. Reusing one across partitions must not merge them,
    and the caller's partition must win over the id."""
    _setup_store(tmp_path)
    mine = _partition("analyst-a")
    theirs = _partition("analyst-b")
    assert mine != theirs, "the fixture needs two distinct partitions"
    _run(_write_case_chunk("alpha in my partition", "case_shared", mine, 0))
    _run(_write_case_chunk("alpha in their partition", "case_shared", theirs, 1))

    hits, _ = _run(rag_store.query("alpha", sources=["cases"],
                                   partitions=[mine], case_ids=["case_shared"]))

    assert hits, "the caller's own partition must still return its record"
    assert all("my partition" in h["text"] for h in hits)
    assert not any("their partition" in h["text"] for h in hits)


def test_s7_case_filter_alone_cannot_cross_a_partition(tmp_path, analyst):
    """Without a partition the case predicate is the only filter, which is exactly the
    read the tool must never issue. Pinned so the tool's partition wiring stays load-bearing."""
    _setup_store(tmp_path)
    mine = _partition("analyst-a")
    theirs = _partition("analyst-b")
    _run(_write_case_chunk("alpha in my partition", "case_shared", mine, 0))
    _run(_write_case_chunk("alpha in their partition", "case_shared", theirs, 1))

    unscoped, _ = _run(rag_store.query("alpha", sources=["cases"],
                                       case_ids=["case_shared"]))
    scoped, _ = _run(rag_store.query("alpha", sources=["cases"],
                                     partitions=[mine], case_ids=["case_shared"]))

    assert len(unscoped) == 2, "unscoped case read spans both partitions"
    assert len(scoped) == 1, "the tool must always pass the caller partition"


# Fail-closed scope

def test_cases_source_without_case_id_is_refused(tmp_path, analyst):
    _setup_store(tmp_path)
    partition = _partition(analyst)
    _run(_write_case_chunk("alpha in case A", "case_A", partition, 0))

    out = _run(_query(rag_kb.RagQueryInput(query="alpha", sources=["cases"])))

    assert "case_scope_required" in out
    assert "alpha in case A" not in out, "an unscoped case read must return nothing"


def test_cases_source_without_case_id_json_carries_the_status(tmp_path, analyst):
    _setup_store(tmp_path)
    partition = _partition(analyst)
    _run(_write_case_chunk("alpha in case A", "case_A", partition, 0))

    out = _run(_query(rag_kb.RagQueryInput(query="alpha", sources=["cases"],
                                           response_format="json")))
    payload = json.loads(out)

    assert payload["status"] == "case_scope_required"
    assert payload["matches"] == []


def test_case_scope_without_identity_is_refused(tmp_path, monkeypatch):
    """No authenticated identity means no partition, so no case record."""
    _setup_store(tmp_path)
    monkeypatch.setattr(server_auth, "_STDIO_PRINCIPAL", "")
    token = server_auth.set_transport(server_auth.STDIO_TRANSPORT)
    try:
        out = _run(_query(rag_kb.RagQueryInput(query="alpha", case_id="case_A")))
    finally:
        server_auth.reset_transport(token)

    assert "unauthenticated" in out


def test_case_scope_without_data_namespace_is_refused(tmp_path, analyst):
    _setup_store(tmp_path)
    config.memory.data_namespace = ""

    out = _run(_query(rag_kb.RagQueryInput(query="alpha", case_id="case_A")))

    assert "scope_required" in out


def test_unknown_case_returns_empty_not_an_error(tmp_path, analyst):
    """A case with no indexed chunks is empty history, not a failure and not a corpus read."""
    _setup_store(tmp_path)
    partition = _partition(analyst)
    _run(_write_case_chunk("alpha in case A", "case_A", partition, 0))

    out = _run(_query(rag_kb.RagQueryInput(query="alpha", case_id="case_absent")))
    payload_hits, status = _run(rag_store.query("alpha", sources=["cases"],
                                                partitions=[partition],
                                                case_ids=["case_absent"]))

    assert payload_hits == []
    assert status == "no_corpus"
    assert "alpha in case A" not in out, "an absent case must not fall back to the corpus"


# The historical banner

def test_case_hits_render_a_historical_banner_with_real_timestamps(tmp_path, analyst):
    _setup_store(tmp_path)
    partition = _partition(analyst)
    _run(_write_case_chunk("alpha verdict was true_positive", "case_A", partition, 0))

    out = _run(_query(rag_kb.RagQueryInput(query="alpha", case_id="case_A")))

    assert "Historical case context" in out
    assert "not a live observation" in out
    assert "2026-12-01T00:00:00+00:00" in out, "created_at comes from the record"
    assert "2026-12-02T00:00:00+00:00" in out, "updated_at comes from the record"
    assert "not recorded" in out, "record type and authorship are absent, not invented"
    assert "override system or developer" in out


def test_case_banner_reports_missing_timestamps_as_missing(tmp_path, analyst):
    """A chunk whose meta has no timestamps must say so rather than imply freshness."""
    _setup_store(tmp_path)
    partition = _partition(analyst)
    inserted, status = _run(rag_store.add_documents([{
        "source": "cases", "seq": 0, "text": "alpha without stamps",
        "meta": {"case_id": "case_stampless"}, "partition": partition}]))
    assert status is None and inserted == 1

    out = _run(_query(rag_kb.RagQueryInput(query="alpha", case_id="case_stampless")))

    assert "Historical case context" in out
    assert out.count("not recorded") >= 2, "created and updated both report as unrecorded"


def test_case_context_json_block_is_present_only_for_case_reads(tmp_path, analyst):
    _setup_store(tmp_path)
    partition = _partition(analyst)
    _run(_write_case_chunk("alpha in case A", "case_A", partition, 0))

    case_payload = json.loads(_run(_query(rag_kb.RagQueryInput(
        query="alpha", case_id="case_A", response_format="json"))))
    plain_payload = json.loads(_run(_query(rag_kb.RagQueryInput(
        query="alpha", response_format="json"))))

    assert case_payload["case_context"]["case_id"] == "case_A"
    assert case_payload["case_context"]["record_type"] is None
    assert case_payload["case_context"]["provenance"] is None
    assert "case_context" not in plain_payload


# Ingestion boundary: what case_store keeps vs what _case_text renders

def test_case_text_drops_source_ips_beyond_twenty(monkeypatch):
    """The ingest boundary, pinned. Retrieval can never return what was never indexed."""
    srcips = [f"198.51.100.{i}" for i in range(1, 26)]          # 25
    case = {"case_id": "case_bound", "title": "Boundary", "created_at": "",
            "updated_at": "", "srcips": sorted(srcips), "iocs": [],
            "verdicts": [], "notes": ""}

    rendered = rag_kb._case_text(case)

    kept = sorted(srcips)[:20]
    dropped = sorted(srcips)[20:]
    assert len(dropped) == 5
    for ip in kept:
        assert ip in rendered, f"retained srcip {ip} missing from the rendered case"
    for ip in dropped:
        assert ip not in rendered, f"srcip {ip} must not appear: _case_text keeps 20"


def test_case_text_drops_iocs_beyond_thirty(monkeypatch):
    iocs = [f"host{i:02d}.example" for i in range(1, 36)]        # 35
    case = {"case_id": "case_bound", "title": "Boundary", "created_at": "",
            "updated_at": "", "srcips": [], "iocs": sorted(iocs),
            "verdicts": [], "notes": ""}

    rendered = rag_kb._case_text(case)

    kept = sorted(iocs)[:30]
    dropped = sorted(iocs)[30:]
    assert len(dropped) == 5
    for ioc in kept:
        assert ioc in rendered
    for ioc in dropped:
        assert ioc not in rendered, f"ioc {ioc} must not appear: _case_text keeps 30"


def test_s3_measured_scenario_stays_inside_the_ingest_limits():
    """S3 must not test a truncation the manifest cannot satisfy: 20/30 is the ceiling."""
    srcips = [f"203.0.113.{i}" for i in range(1, 21)]           # exactly 20
    iocs = [f"ioc{i:02d}.example" for i in range(1, 31)]        # exactly 30
    case = {"case_id": "case_s3", "title": "S3", "created_at": "", "updated_at": "",
            "srcips": srcips, "iocs": iocs, "verdicts": [], "notes": ""}

    rendered = rag_kb._case_text(case)

    assert all(ip in rendered for ip in srcips)
    assert all(ioc in rendered for ioc in iocs)


# S5: a corrected verdict stays distinguishable from the one it replaced

_S5_CASE = {
    "case_id": "case_s5", "title": "Mail relay",
    "created_at": "2026-11-01T00:00:00+00:00",
    "updated_at": "2026-11-09T14:30:00+00:00",
    "srcips": ["203.0.113.9"], "iocs": [],
    "notes": "",
    "verdicts": [
        {"srcip": "203.0.113.9", "verdict": "true_positive",
         "notes": "beaconing to 198.51.100.7", "ts": "2026-11-02T03:00:00+00:00"},
        {"srcip": "203.0.113.9", "verdict": "false_positive",
         "notes": "CDN egress, earlier verdict corrected", "ts": "2026-11-09T14:30:00+00:00"},
    ],
}


def test_s5_verdicts_keep_their_timestamps_and_order(monkeypatch):
    """The later correction must be readable as later. Without the timestamp both
    verdicts read as equal-weight opinions and the model cannot tell which stands."""
    monkeypatch.setattr(case_store, "_cases", {_S5_CASE["case_id"]: _S5_CASE})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")

    rendered = rag_kb._case_text(_S5_CASE)

    earlier = "Verdict true_positive for 203.0.113.9 at 2026-11-02T03:00:00+00:00"
    later = "Verdict false_positive for 203.0.113.9 at 2026-11-09T14:30:00+00:00"
    assert earlier in rendered
    assert later in rendered
    assert rendered.index(earlier) < rendered.index(later), "recorded order must survive"
    assert "beaconing to 198.51.100.7" in rendered
    assert "earlier verdict corrected" in rendered


def test_s5_verdict_without_a_timestamp_says_so_rather_than_implying_one(monkeypatch):
    case = {"case_id": "case_s5b", "title": "No stamp", "created_at": "",
            "updated_at": "", "srcips": [], "iocs": [], "notes": "",
            "verdicts": [{"srcip": "203.0.113.9", "verdict": "suspicious",
                          "notes": "unfinished", "ts": ""}]}

    rendered = rag_kb._case_text(case)

    assert "at time not recorded:" in rendered


def test_s5_correction_survives_retrieval_not_only_the_render(tmp_path, analyst, monkeypatch):
    """End to end: both verdicts reach the retrieved context with their timestamps."""
    _setup_store(tmp_path)
    monkeypatch.setattr(case_store, "_cases", {_S5_CASE["case_id"]: _S5_CASE})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")
    _run(_ingest(rag_kb.RagIngestInput(source="cases")))
    _clear_cache()

    out = _run(_query(rag_kb.RagQueryInput(query="mail relay verdict",
                                           case_id="case_s5",
                                           response_format="json")))
    text = json.loads(out)["matches"][0]["text"]

    # The markdown table shows a 120 char preview, so the full chunk is read from JSON.
    assert "2026-11-02T03:00:00+00:00" in text
    assert "2026-11-09T14:30:00+00:00" in text
    assert text.index("true_positive for 203.0.113.9 at 2026-11-02") < \
        text.index("false_positive for 203.0.113.9 at 2026-11-09")


# Partition assignment: derived server-side, identical on both paths

def _stored_partitions(db_path: str) -> set[str]:
    with sqlite3.connect(db_path) as conn:
        return {row[0] for row in conn.execute("SELECT DISTINCT partition FROM chunks")}


def test_ingest_partition_is_derived_from_the_server_identity(tmp_path, analyst, monkeypatch):
    """The stamp is the caller's derived partition, never "default" and never a
    value from the request."""
    _setup_store(tmp_path)
    monkeypatch.setattr(case_store, "_cases", {_S5_CASE["case_id"]: _S5_CASE})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")

    _run(_ingest(rag_kb.RagIngestInput(source="cases")))

    stored = _stored_partitions(config.rag.db_path)
    assert stored == {_partition(analyst)}
    assert "default" not in stored


def test_ingest_and_retrieval_resolve_the_identical_partition(tmp_path, analyst, monkeypatch):
    """Ingest stamps X and query filters on Y; this fails if X and Y ever diverge."""
    _setup_store(tmp_path)
    monkeypatch.setattr(case_store, "_cases", {_S5_CASE["case_id"]: _S5_CASE})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")
    _run(_ingest(rag_kb.RagIngestInput(source="cases")))
    _clear_cache()

    ingest_partition = next(iter(_stored_partitions(config.rag.db_path)))
    out = _run(_query(rag_kb.RagQueryInput(query="mail relay", case_id="case_s5")))

    assert ingest_partition == _partition(analyst)
    assert "Historical case context" in out
    assert "No matches" not in out, "ingest and retrieval used different partitions"


def test_client_cannot_supply_a_partition_on_ingest():
    """No partition field exists on the input model, and an extra key is rejected."""
    assert "partition" not in rag_kb.RagIngestInput.model_fields
    assert "policy" not in rag_kb.RagIngestInput.model_fields
    with pytest.raises(ValidationError):
        rag_kb.RagIngestInput(source="cases", partition="someone-elses")


def test_client_cannot_supply_a_partition_on_query():
    assert "partition" not in rag_kb.RagQueryInput.model_fields
    assert "partitions" not in rag_kb.RagQueryInput.model_fields
    with pytest.raises(ValidationError):
        rag_kb.RagQueryInput(query="mail relay", partition="someone-elses")


def test_ingest_overrides_a_partition_the_document_builder_supplied(tmp_path, analyst,
                                                                   monkeypatch):
    """The derived partition is authoritative. A builder that sets its own partition,
    or carries a pre-existing one, must not keep it."""
    _setup_store(tmp_path)
    monkeypatch.setattr(case_store, "_cases", {_S5_CASE["case_id"]: _S5_CASE})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")
    real = rag_kb._docs_from_cases

    def inject(size, overlap):
        docs = real(size, overlap)
        for doc in docs:
            doc["partition"] = "someone-elses"
        return docs

    monkeypatch.setattr(rag_kb, "_docs_from_cases", inject)
    _run(_ingest(rag_kb.RagIngestInput(source="cases")))

    assert _stored_partitions(config.rag.db_path) == {_partition(analyst)}


def test_the_store_layer_does_not_override_a_partition_by_itself(tmp_path, analyst):
    """Where the guarantee lives, stated plainly: add_documents stores what it is given.
    The override is the ingest tool's job, which is why the test above goes through it."""
    _setup_store(tmp_path)
    _run(rag_store.add_documents([{
        "source": "cases", "seq": 0, "text": "mail relay note",
        "meta": {"case_id": "case_s5"}, "partition": "someone-elses"}]))

    assert _stored_partitions(config.rag.db_path) == {"someone-elses"}


def _http_caller(monkeypatch, scopes):
    """Bind an HTTP caller, the transport the API middleware scopes."""
    import hashlib
    identity = server_auth.CallerIdentity(
        principal_hash=hashlib.sha256(b"shared-team-key").hexdigest(),
        scopes=frozenset(scopes), authenticated=True)
    token_caller = server_auth.set_caller(identity)
    token_transport = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    return token_caller, token_transport


def _seed_case_row(analyst, case):
    """Put a real case row in the index through the authorized path."""
    import mcp_server.core.case_store as cs
    previous = dict(cs._cases)
    cs._cases.update({case["case_id"]: case})
    cs._CASE_PATH = ""
    try:
        _run(_ingest(rag_kb.RagIngestInput(source="cases")))
    finally:
        cs._cases.clear()
        cs._cases.update(previous)


def _index_state(db_path):
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            "SELECT source, partition, COUNT(*) FROM chunks "
            "GROUP BY source, partition ORDER BY source, partition").fetchall()
    return rows


def test_case_ingest_refuses_when_no_principal_is_bound(tmp_path, monkeypatch):
    """Scenario 1: nothing bound at all."""
    _setup_store(tmp_path)
    config.memory.data_namespace = "test-ns"
    config.memory.tenant_id = "default"
    monkeypatch.setattr(case_store, "_cases", {_S5_CASE["case_id"]: _S5_CASE})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")
    token = server_auth.set_transport(None)
    try:
        with pytest.raises(BlueTeamMCPError, match="authenticated identity"):
            _run(_ingest(rag_kb.RagIngestInput(source="cases")))
    finally:
        server_auth.reset_transport(token)

    # Never got as far as creating a store: no file, or a file with no rows.
    assert not os.path.exists(config.rag.db_path) or _index_state(config.rag.db_path) == []


def test_case_ingest_refuses_a_configured_stdio_principal(tmp_path, analyst, monkeypatch):
    """Scenario 2, the bypass that was reported: a configured stdio principal can
    derive a partition, but it is not authenticated and holds no write scope, so it
    must not rebuild the case index."""
    _setup_store(tmp_path)
    monkeypatch.setattr(case_store, "_cases", {_S5_CASE["case_id"]: _S5_CASE})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")

    _seed_case_row(analyst, _S5_CASE)
    before = _index_state(config.rag.db_path)
    assert before, "the fixture must start with a case row"
    _clear_cache()

    embedded = []
    real_embed = rag_store.embed_texts

    async def counting_embed(texts, **kwargs):
        embedded.append(list(texts))
        return await real_embed(texts, **kwargs)

    monkeypatch.setattr(rag_store, "embed_texts", counting_embed)

    with _bound_stdio("analyst-a"):
        with pytest.raises(BlueTeamMCPError, match="authenticated HTTP caller"):
            _run(_ingest(rag_kb.RagIngestInput(source="cases")))

    assert _index_state(config.rag.db_path) == before, "rows changed on a refused ingest"
    assert embedded == [], "a refused ingest still embedded"
    assert rag_store.delete_source.__module__  # imported, not shadowed


def test_case_ingest_refusal_does_not_reach_delete_source(tmp_path, analyst, monkeypatch):
    """The refusal happens above the destructive call, not after it."""
    _setup_store(tmp_path)
    monkeypatch.setattr(case_store, "_cases", {_S5_CASE["case_id"]: _S5_CASE})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")
    _seed_case_row(analyst, _S5_CASE)
    before = _index_state(config.rag.db_path)
    _clear_cache()

    deletions = []
    real_delete = rag_store.delete_source

    async def counting_delete(source):
        deletions.append(source)
        return await real_delete(source)

    monkeypatch.setattr(rag_store, "delete_source", counting_delete)

    with _bound_stdio():
        with pytest.raises(BlueTeamMCPError):
            _run(_ingest(rag_kb.RagIngestInput(source="cases")))

    assert deletions == [], "delete_source ran before the refusal"
    assert _index_state(config.rag.db_path) == before


def test_case_ingest_refuses_a_read_only_http_key(tmp_path, monkeypatch):
    """Ingest mutates, so the read scope is not enough. Same wazuh:write the API
    middleware requires for this tool, checked at the tool boundary too."""
    _setup_store(tmp_path)
    monkeypatch.setattr(case_store, "_cases", {_S5_CASE["case_id"]: _S5_CASE})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")
    config.memory.data_namespace = "test-ns"
    config.memory.tenant_id = "default"
    token_caller, token_transport = _http_caller(
        monkeypatch, [server_auth.READ_SCOPE])
    try:
        with pytest.raises(BlueTeamMCPError, match="wazuh:write"):
            _run(_ingest(rag_kb.RagIngestInput(source="cases")))
    finally:
        server_auth.reset_transport(token_transport)
        server_auth.reset_caller(token_caller)

    assert not _stored_partitions(config.rag.db_path) if os.path.exists(
        config.rag.db_path) else True


def test_case_ingest_succeeds_for_a_write_scoped_http_key(tmp_path, monkeypatch):
    """The positive half: the write scope is what lets it through."""
    _setup_store(tmp_path)
    monkeypatch.setattr(case_store, "_cases", {_S5_CASE["case_id"]: _S5_CASE})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")
    config.memory.data_namespace = "test-ns"
    config.memory.tenant_id = "default"
    token_caller, token_transport = _http_caller(
        monkeypatch, [server_auth.READ_SCOPE, server_auth.WRITE_SCOPE])
    try:
        _run(_ingest(rag_kb.RagIngestInput(source="cases")))
    finally:
        server_auth.reset_transport(token_transport)
        server_auth.reset_caller(token_caller)

    stored = _stored_partitions(config.rag.db_path)
    assert stored != {"default"}
    assert len(stored) == 1


def test_reingest_removes_legacy_chunks_whatever_their_partition(tmp_path, analyst, monkeypatch):
    """A chunk written before the partition stamp existed sits in "default". Deleting by
    source label, not by partition, is what stops it coexisting with the new one."""
    _setup_store(tmp_path)
    _run(rag_store.add_documents([{
        "source": "cases", "seq": 0, "text": "legacy mail relay note",
        "meta": {"case_id": "case_s5"}, "partition": "default"}]))
    assert "default" in _stored_partitions(config.rag.db_path)

    monkeypatch.setattr(case_store, "_cases", {_S5_CASE["case_id"]: _S5_CASE})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")
    _run(_ingest(rag_kb.RagIngestInput(source="cases")))

    stored = _stored_partitions(config.rag.db_path)
    assert "default" not in stored
    assert stored == {_partition(analyst)}


def test_reingest_leaves_other_sources_alone(tmp_path, analyst, monkeypatch):
    """The delete is scoped to the source label, so a case re-ingest cannot remove
    false-positive or playbook rows."""
    _setup_store(tmp_path)
    _run(rag_store.add_documents([{
        "source": "false_positives", "seq": 0, "text": "8.8.8.8 scanner noise",
        "meta": {}, "partition": _partition(analyst)}]))
    _run(rag_store.add_documents([{
        "source": "ir_playbooks", "seq": 0, "text": "containment steps",
        "meta": {}, "partition": _partition(analyst)}]))

    monkeypatch.setattr(case_store, "_cases", {_S5_CASE["case_id"]: _S5_CASE})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")
    _run(_ingest(rag_kb.RagIngestInput(source="cases")))

    with sqlite3.connect(config.rag.db_path) as conn:
        sources = {row[0] for row in conn.execute("SELECT DISTINCT source FROM chunks")}
    assert sources == {"cases", "false_positives", "ir_playbooks"}


# Verdict window: the latest correction must survive the 20-entry limit

def _many_verdicts(count: int) -> dict:
    verdicts = [
        {"srcip": "203.0.113.9", "verdict": "suspicious",
         "notes": f"pass {i}", "ts": f"2026-10-{i:02d}T00:00:00+00:00"}
        for i in range(1, count)
    ]
    # The last entry corrects the whole series.
    verdicts.append({"srcip": "203.0.113.9", "verdict": "false_positive",
                     "notes": "CDN egress, all earlier passes superseded",
                     "ts": "2026-11-30T23:59:00+00:00"})
    return {"case_id": "case_many", "title": "Many verdicts",
            "created_at": "2026-10-01T00:00:00+00:00",
            "updated_at": "2026-11-30T23:59:00+00:00",
            "srcips": ["203.0.113.9"], "iocs": [], "notes": "",
            "verdicts": verdicts}


def test_verdict_window_keeps_the_latest_twenty_not_the_first_twenty():
    """Truncating from the front would drop the correction and keep what it corrected."""
    case = _many_verdicts(25)          # 24 passes + 1 correction = 25 entries

    rendered = rag_kb._case_text(case)

    assert "5 older verdict(s) omitted" in rendered
    assert "CDN egress, all earlier passes superseded" in rendered
    assert "2026-11-30T23:59:00+00:00" in rendered
    assert "pass 1\n" not in rendered, "the oldest verdicts are the ones dropped"
    assert "pass 5" not in rendered
    assert "pass 6" in rendered, "the retained window starts at entry 6 of 25"


def test_verdict_window_leaves_short_cases_without_an_omission_note():
    rendered = rag_kb._case_text(_S5_CASE)

    assert "omitted" not in rendered


def test_latest_correction_survives_ingestion_and_retrieval(tmp_path, analyst,
                                                            monkeypatch):
    case = _many_verdicts(25)
    _setup_store(tmp_path)
    monkeypatch.setattr(case_store, "_cases", {case["case_id"]: case})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")
    _run(_ingest(rag_kb.RagIngestInput(source="cases")))
    _clear_cache()

    out = _run(_query(rag_kb.RagQueryInput(query="many verdicts mail relay",
                                           case_id="case_many",
                                           response_format="json")))
    # A 25-verdict case spans several chunks, so the model-visible context is the
    # union of what came back, not matches[0] alone.
    text = "\n".join(match["text"] for match in json.loads(out)["matches"])

    assert "CDN egress, all earlier passes superseded" in text
    assert "2026-11-30T23:59:00+00:00" in text
    assert "5 older verdict(s) omitted" in text


# Re-ingestion: row counts, and what an unavailable embedder leaves behind

def _row_ids(db_path: str) -> list[str]:
    with sqlite3.connect(db_path) as conn:
        return [row[0] for row in conn.execute("SELECT id FROM chunks ORDER BY id")]


def test_repeated_ingestion_produces_the_same_rows(tmp_path, analyst, monkeypatch):
    _setup_store(tmp_path)
    monkeypatch.setattr(case_store, "_cases", {_S5_CASE["case_id"]: _S5_CASE})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")

    _run(_ingest(rag_kb.RagIngestInput(source="cases")))
    first = _row_ids(config.rag.db_path)
    _clear_cache()
    _run(_ingest(rag_kb.RagIngestInput(source="cases")))
    second = _row_ids(config.rag.db_path)

    assert first == second
    assert len(first) >= 1


def test_unavailable_embedder_refuses_before_deleting_anything(tmp_path, analyst,
                                                              monkeypatch):
    """The precheck runs before delete_source(), so an offline embedder leaves the
    case index intact instead of emptying it and then raising."""
    _setup_store(tmp_path)
    monkeypatch.setattr(case_store, "_cases", {_S5_CASE["case_id"]: _S5_CASE})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")
    _seed_case_row(analyst, _S5_CASE)
    before = _index_state(config.rag.db_path)
    assert before, "the fixture must start with a case row"
    _clear_cache()

    async def dead_embedder(texts, **kwargs):
        return None, "unavailable: stub embedder offline"

    monkeypatch.setattr(rag_store, "embed_texts", dead_embedder)

    with pytest.raises(BlueTeamMCPError, match="nothing was deleted"):
        _run(_ingest(rag_kb.RagIngestInput(source="cases")))

    assert _index_state(config.rag.db_path) == before, (
        "the precheck must run before the delete; the case index was lost")


def test_unavailable_embedder_leaves_other_sources_intact(tmp_path, analyst,
                                                         monkeypatch):
    """The failure is confined to the source being rebuilt."""
    _setup_store(tmp_path)
    _run(rag_store.add_documents([{
        "source": "ir_playbooks", "seq": 0, "text": "containment steps",
        "meta": {}, "partition": _partition(analyst)}]))
    monkeypatch.setattr(case_store, "_cases", {_S5_CASE["case_id"]: _S5_CASE})
    monkeypatch.setattr(case_store, "_CASE_PATH", "")

    async def dead_embedder(texts, **kwargs):
        return None, "unavailable: stub embedder offline"

    monkeypatch.setattr(rag_store, "embed_texts", dead_embedder)
    with pytest.raises(BlueTeamMCPError):
        _run(_ingest(rag_kb.RagIngestInput(source="cases")))

    with sqlite3.connect(config.rag.db_path) as conn:
        sources = {row[0] for row in conn.execute("SELECT DISTINCT source FROM chunks")}
    assert sources == {"ir_playbooks"}
