#!/usr/bin/env python3
"""Identity, family, and ownership invariants for analysis memory.

Four boundaries are pinned here: the policy fingerprint is part of an analysis id,
RAG retrieval is scoped by partition *and* policy, a supersession edge stays inside
one revision family, and an evidence or payload row must belong to the analysis that
claims it.
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import contextlib
import json
import sqlite3

import pytest
from pydantic import BaseModel, ConfigDict

from mcp_server import mcp
from mcp_server.core import memory_engine, memory_store, rag_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.server_auth import READ_SCOPE, CallerIdentity
from mcp_server.core.tool_decorator import blueteam_tool

NAME = "test_integrity_probe"
ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}
SUBJECT = "srcip:203.0.113.5"
LOCATORS = [{"source": "wazuh-indexer", "data_namespace": "test-namespace",
             "index_name": "wazuh-alerts-2026.11.29", "doc_id": "doc-a",
             "doc_timestamp": "2026-11-29T10:00:00Z", "doc_sha256": "a" * 64}]
STATE = {"subject": SUBJECT, "value": "A"}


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


def _tool(claim_class="enrichment", confidence=None, locators=LOCATORS):
    @blueteam_tool(name=NAME, annotations=ANNOTATIONS, memo=True)
    async def tool(params: _Input) -> str:
        payload = {"value": STATE["value"]}
        memory_engine.set_outcome(memory_engine.ToolOutcome(
            completeness="complete", cacheable=True, payload=payload,
            evidence_locators=locators,
            analysis=memory_engine.AnalysisScope(
                analysis_type="triage", claim_class=claim_class,
                subject=STATE["subject"], verdict="suspicious",
                confidence=confidence, summary="one auth failure")))
        return json.dumps(payload, indent=2)

    try:
        yield tool
    finally:
        mcp._tool_manager.remove_tool(NAME)


def _partition(identity="principal-a") -> str:
    return memory_engine.security_partition(identity, "default", "test-namespace", "read")


def _analyses(subject=SUBJECT, identity="principal-a"):
    return memory_store.analyses_for_subject(subject, _partition(identity))


def _run_once(**kwargs):
    for tool in _tool(**kwargs):
        asyncio.run(tool(_Input()))


# Identity includes the policy fingerprint

def test_policy_fingerprint_is_part_of_the_analysis_identity(memo_db, monkeypatch):
    monkeypatch.setattr(memory_engine, "live_policy_fingerprint", lambda: "policy-a")
    _run_once()
    monkeypatch.setattr(memory_engine, "live_policy_fingerprint", lambda: "policy-b")
    for tool in _tool():
        asyncio.run(tool(_Input(refresh=True)))

    rows = _analyses()
    assert len(rows) == 2
    assert {row["policy_fingerprint"] for row in rows} == {"policy-a", "policy-b"}
    assert len({row["analysis_id"] for row in rows}) == 2
    assert all(row["superseded_by"] == "" for row in rows), "different policies are not revisions"


def test_a_retry_cannot_change_immutable_metadata(memo_db):
    _run_once()
    row = _analyses()[0]
    evidence = memory_store.evidence_for_analysis(row["analysis_id"])

    with pytest.raises(memory_store.MemoryStoreError, match="idempotency conflict"):
        memory_store.record_analysis(
            analysis_id=row["analysis_id"], analysis_type=row["analysis_type"],
            claim_class=row["claim_class"], subject=row["subject"],
            subject_kind=row["subject_kind"],
            security_partition=row["security_partition"],
            policy_fingerprint=row["policy_fingerprint"], payload_id=row["payload_id"],
            created_gen=row["created_gen"],
            assessment_status=row["assessment_status"],
            freshness_state=row["freshness_state"],
            evidence_manifest_hash=row["evidence_manifest_hash"],
            manifest_state=row["manifest_state"], params_hash=row["params_hash"],
            summary="a different conclusion", verdict=row["verdict"],
            confidence=row["confidence"], evidence=evidence)


# RAG scope: partition and policy

def test_rag_chunks_carry_the_policy_fingerprint(memo_db, rag):
    _run_once()
    row = _analyses()[0]

    with sqlite3.connect(rag) as conn:
        values = {r[0] for r in conn.execute(
            "SELECT DISTINCT policy_fingerprint FROM chunks WHERE source = ?",
            (row["content_ref"],))}
    assert values == {row["policy_fingerprint"]}


def test_rag_query_cannot_cross_a_policy(memo_db, rag):
    _run_once()
    row = _analyses()[0]

    mine, _ = asyncio.run(rag_store.query_scoped(
        "auth failure", partitions=[row["security_partition"]],
        policies=[row["policy_fingerprint"]]))
    other, _ = asyncio.run(rag_store.query_scoped(
        "auth failure", partitions=[row["security_partition"]],
        policies=["some-other-policy"]))

    assert any(hit["source"] == row["content_ref"] for hit in mine)
    assert other == []


@pytest.mark.parametrize("partitions,policies", [
    ([], ["p"]), (["x"], []), (None, ["p"]), (["x"], None), ([], []), (None, None),
])
def test_analysis_retrieval_fails_closed_without_a_scope(partitions, policies):
    hits, status = asyncio.run(rag_store.query_scoped(
        "anything", partitions=partitions, policies=policies))

    assert hits == []
    assert status == "scope_required"


# The revision family

def _insert_analysis(analysis_id, *, subject=SUBJECT, policy=None, gen=500,
                     revision_of="", payload_id=None, partition=None):
    """Insert a row directly, bypassing the writer, for trigger tests."""
    connected = _analyses()[0] if _analyses() else None
    payload = payload_id or (connected["payload_id"] if connected else None)
    policy = policy or (connected["policy_fingerprint"] if connected else "policy-a")
    with sqlite3.connect(config.memory.db_path) as conn:
        conn.execute(
            "INSERT INTO analysis(analysis_id, revision_of, superseded_by, analysis_type, "
            "claim_class, subject, subject_kind, security_partition, policy_fingerprint, "
            "params_hash, payload_id, summary, verdict, confidence, assessment_status, "
            "freshness_state, window_start, window_end, evidence_manifest_hash, "
            "manifest_state, created_gen, created_at, expires_at) "
            "VALUES(?,?,'','triage','enrichment',?,'srcip',?,?,'params',?,'','','',"
            "'complete','open_window','','',?,'complete',?,'2026-01-01T00:00:00Z',"
            "'2099-01-01T00:00:00Z')",
            (analysis_id, revision_of, subject, partition or _partition(), policy, payload,
             _analyses()[0]["evidence_manifest_hash"] if _analyses() else "m" * 64, gen))
    return analysis_id


def test_a_revision_cannot_cross_into_another_subject(memo_db):
    _run_once()
    current = _analyses()[0]

    with pytest.raises(sqlite3.IntegrityError, match="earlier analysis in the same family"):
        _insert_analysis("b" * 40, subject="host:web-01", gen=501,
                         revision_of=current["analysis_id"])


def test_a_revision_cannot_cross_into_another_policy(memo_db):
    _run_once()
    current = _analyses()[0]

    with pytest.raises(sqlite3.IntegrityError, match="earlier analysis in the same family"):
        _insert_analysis("c" * 40, policy="policy-z", gen=502,
                         revision_of=current["analysis_id"])


def test_a_revision_must_reference_an_existing_analysis(memo_db):
    _run_once()

    with pytest.raises(sqlite3.IntegrityError, match="earlier analysis in the same family"):
        _insert_analysis("e" * 40, gen=503, revision_of="no-such-analysis")


def test_a_revision_must_reference_an_earlier_generation(memo_db):
    _run_once()
    current = _analyses()[0]

    with pytest.raises(sqlite3.IntegrityError, match="earlier analysis in the same family"):
        # Same family, but the "previous" row would be newer than its successor.
        _insert_analysis("f" * 40, gen=current["created_gen"] - 1,
                         revision_of=current["analysis_id"])


def test_a_second_unlinked_root_is_rejected(memo_db):
    """One family, one root. A later analysis must reference the head, so a
    disconnected chain cannot be started."""
    _run_once()

    with pytest.raises(sqlite3.IntegrityError, match="already has history"):
        _insert_analysis("d" * 40, gen=504, revision_of="")


def test_the_first_root_in_a_new_family_is_accepted(memo_db):
    _run_once()

    # A different subject is a different family, so it may start with a root.
    root = _insert_analysis("d5" * 20, subject="host:web-01", gen=506, revision_of="")

    rows = _rows()
    assert rows[root][1] == "" and rows[root][2] == ""


def test_a_family_keeps_exactly_one_head_after_a_child(memo_db):
    _run_once()
    parent = _analyses()[0]
    child = _insert_analysis("d6" * 20, gen=507, revision_of=parent["analysis_id"])

    rows = _rows()
    heads = [row for row in rows.values() if row[2] == ""]
    assert len(heads) == 1 and heads[0][0] == child


def test_an_edge_outside_the_family_is_rejected(memo_db):
    """A hand-written edge across subjects fails one of the two guards; which one
    depends on the row's revision_of, and either is a refusal."""
    _run_once()
    current = _analyses()[0]
    foreign = _insert_analysis("a" * 40, subject="host:web-01", gen=505, revision_of="")

    with sqlite3.connect(config.memory.db_path) as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE analysis SET superseded_by = ? WHERE analysis_id = ?",
                         (foreign, current["analysis_id"]))


# Ownership of evidence and payloads

def test_evidence_requires_an_existing_analysis(memo_db):
    memory_store.result_memory_stats()   # create the schema first
    with sqlite3.connect(config.memory.db_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="existing analysis"):
            conn.execute(
                "INSERT INTO evidence_ref(ref_id, analysis_id, security_partition, source, "
                "data_namespace, index_name, doc_id, doc_timestamp, doc_sha256, captured_at) "
                "VALUES('r1','no-such-analysis',?,'wazuh-indexer','ns','idx','doc','ts','h','t')",
                (_partition(),))


def test_evidence_requires_the_same_partition_as_its_analysis(memo_db):
    _run_once()
    current = _analyses()[0]

    with sqlite3.connect(config.memory.db_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="existing analysis"):
            conn.execute(
                "INSERT INTO evidence_ref(ref_id, analysis_id, security_partition, source, "
                "data_namespace, index_name, doc_id, doc_timestamp, doc_sha256, captured_at) "
                "VALUES('r2',?,?,'wazuh-indexer','ns','idx','doc','ts','h','t')",
                (current["analysis_id"], _partition("principal-b")))


def test_analysis_payload_must_belong_to_its_partition(memo_db):
    _run_once()
    current = _analyses()[0]
    other_partition = _partition("principal-b")
    manifest_hash, state = memory_store.evidence_manifest(LOCATORS)
    foreign = memory_engine.record(
        capture_gen=memory_store.allocate_capture_gen(), memo_key="foreign-key",
        security_partition=other_partition,
        policy_fingerprint=memory_engine.live_policy_fingerprint(),
        tool_name="other", payload={"v": 2}, evidence_manifest_hash=manifest_hash,
        manifest_state=state, ttl_seconds=300)

    with sqlite3.connect(config.memory.db_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="same security partition"):
            conn.execute(
                "INSERT INTO analysis(analysis_id, revision_of, superseded_by, analysis_type, "
                "claim_class, subject, subject_kind, security_partition, policy_fingerprint, "
                "params_hash, payload_id, summary, verdict, confidence, assessment_status, "
                "freshness_state, window_start, window_end, evidence_manifest_hash, "
                "manifest_state, created_gen, created_at, expires_at) "
                "VALUES('f'||?,'','','triage','enrichment',?,'srcip',?,?,'p',?,'','','',"
                "'complete','open_window','','',?,'complete',504,'t','t')",
                ("0" * 38, current["subject"], current["security_partition"],
                 current["policy_fingerprint"], foreign["payload_id"],
                 current["evidence_manifest_hash"]))


def test_observed_fact_without_references_is_refused(memo_db, monkeypatch):
    """The manifest is recomputed from the references, so a caller cannot claim
    evidence completeness it does not have."""
    for tool in _tool(claim_class="observed_fact", locators=[]):
        asyncio.run(tool(_Input()))

    assert _analyses() == []


def test_a_manifest_that_does_not_match_its_references_is_refused(memo_db):
    _run_once()
    row = _analyses()[0]
    evidence = memory_store.evidence_for_analysis(row["analysis_id"])
    unrelated = memory_store.evidence_manifest(
        [dict(LOCATORS[0], doc_sha256="f" * 64)])[0]

    with pytest.raises(memory_store.MemoryStoreError,
                       match="manifest does not match the supplied references"):
        memory_store.record_analysis(
            analysis_id="9" * 40, analysis_type=row["analysis_type"],
            claim_class="observed_fact", subject=row["subject"],
            subject_kind=row["subject_kind"],
            security_partition=row["security_partition"],
            policy_fingerprint=row["policy_fingerprint"], payload_id=row["payload_id"],
            created_gen=505, assessment_status="complete",
            freshness_state="open_window", evidence_manifest_hash=unrelated,
            manifest_state="complete", evidence=evidence)


# One family, one active head

def _heads_in_family(row) -> list:
    with sqlite3.connect(config.memory.db_path) as conn:
        return conn.execute(
            "SELECT analysis_id FROM analysis WHERE security_partition = ? "
            "AND policy_fingerprint = ? AND analysis_type = ? AND subject = ? "
            "AND subject_kind = ? AND superseded_by = '' AND deleted_at = ''",
            (row["security_partition"], row["policy_fingerprint"], row["analysis_type"],
             row["subject"], row["subject_kind"])).fetchall()


def test_a_corrected_run_with_new_parameters_supersedes_its_revision(memo_db):
    """The revision family does not include the request parameters, so a corrected
    run still finds and supersedes its predecessor instead of leaving two heads."""
    for tool in _tool():
        asyncio.run(tool(_Input(value="alpha")))
        asyncio.run(tool(_Input(value="beta")))   # different params, same family

    rows = _analyses()
    assert len(rows) == 2
    newest, oldest = rows[0], rows[1]
    assert newest["params_hash"] != oldest["params_hash"]
    assert newest["revision_of"] == oldest["analysis_id"]
    assert oldest["superseded_by"] == newest["analysis_id"]
    assert len(_heads_in_family(newest)) == 1


# Generic retrieval cannot reach analysis chunks

def test_a_generic_query_cannot_see_analysis_chunks(memo_db, rag):
    _run_once()
    row = _analyses()[0]
    assert row["index_state"] == "indexed"

    unscoped, _ = asyncio.run(rag_store.query("auth failure"))

    assert unscoped == [], "analysis rows must not surface through the generic path"


def test_a_scoped_query_sees_only_its_own_pair(memo_db, rag):
    _run_once()                                   # principal-a, current policy
    mine = _analyses()[0]
    server_auth.set_caller(
        CallerIdentity("principal-b", frozenset({READ_SCOPE}), authenticated=True))
    for tool in _tool():
        asyncio.run(tool(_Input(value="beta")))
    theirs = _analyses(identity="principal-b")[0]

    hits, _ = asyncio.run(rag_store.query_scoped(
        "auth failure", partitions=[mine["security_partition"]],
        policies=[mine["policy_fingerprint"]]))

    sources = {hit["source"] for hit in hits}
    assert mine["content_ref"] in sources
    assert theirs["content_ref"] not in sources


def test_an_unauthorized_partition_policy_pair_is_refused(memo_db):
    hits, status = asyncio.run(rag_store.query_scoped(
        "anything", partitions=["partition-a", "partition-b"],
        policies=["policy-1", "policy-2"]))

    assert hits == []
    assert status == "scope_invalid"


# A payload survives while an analysis references it

def test_pruning_keeps_a_payload_an_analysis_still_needs(memo_db):
    config.memory.memo_ttl_seconds = 0
    _run_once()
    row = _analyses()[0]
    payload_id = row["payload_id"]

    # The analysis is the only remaining reference: the memo and its snapshot are gone.
    with sqlite3.connect(config.memory.db_path) as conn:
        conn.execute("DELETE FROM memory_ref")
        conn.execute("DELETE FROM memo")

    memory_store.prune_result_memory()

    assert memory_store.get_payload(payload_id) is not None, (
        "a retained analysis must keep the payload it points at")


def test_purging_the_analysis_releases_its_payload(memo_db):
    config.memory.memo_ttl_seconds = 0
    _run_once()
    row = _analyses()[0]
    with sqlite3.connect(config.memory.db_path) as conn:
        conn.execute("DELETE FROM memory_ref")
        conn.execute("DELETE FROM memo")

    memory_store.prune_analyses(now="2099-01-01T00:00:00Z")
    memory_store.purge_analysis(row["analysis_id"])
    memory_store.prune_result_memory()

    assert memory_store.get_payload(row["payload_id"]) is None


# The generic source filter cannot be used to reach analysis rows

def test_a_generic_query_with_an_explicit_analysis_source_gets_nothing(memo_db, rag):
    _run_once()
    row = _analyses()[0]

    hits, _ = asyncio.run(rag_store.query("auth failure", sources=[row["content_ref"]]))

    assert hits == [], "naming an analysis source must not bypass the exclusion"


def test_a_mixed_source_list_yields_only_the_ordinary_sources(memo_db, rag):
    _run_once()
    analysis = _analyses()[0]
    asyncio.run(rag_store.add_documents([{"source": "cases", "text": "auth failure case"}]))

    hits, _ = asyncio.run(rag_store.query(
        "auth failure", sources=["cases", analysis["content_ref"]]))

    assert {hit["source"] for hit in hits} == {"cases"}


# The revision link is written by the insert, not by a second statement

def _rows():
    with sqlite3.connect(config.memory.db_path) as conn:
        return {row[0]: row for row in conn.execute(
            "SELECT analysis_id, revision_of, superseded_by, created_gen "
            "FROM analysis ORDER BY created_gen")}


def test_a_direct_insert_of_a_revision_links_its_parent(memo_db):
    _run_once()
    parent = _analyses()[0]

    _insert_analysis("a1" * 20, gen=900, revision_of=parent["analysis_id"])

    rows = _rows()
    child = rows["a1" * 20]
    assert child[1] == parent["analysis_id"], "the child records its parent"
    assert rows[parent["analysis_id"]][2] == "a1" * 20, "the parent was linked by the insert"


def test_a_second_child_of_the_same_parent_is_refused(memo_db):
    _run_once()
    parent = _analyses()[0]
    _insert_analysis("b2" * 20, gen=901, revision_of=parent["analysis_id"])

    with pytest.raises(sqlite3.IntegrityError, match="earlier analysis in the same family"):
        _insert_analysis("c3" * 20, gen=902, revision_of=parent["analysis_id"])


def test_a_committed_child_cannot_leave_its_parent_unlinked(memo_db):
    """There is no statement sequencing that produces a one-sided link: the insert
    stamps the parent inside the same transaction, and a later edit of the parent
    would trip the pairing trigger."""
    _run_once()
    parent = _analyses()[0]
    child = _insert_analysis("d4" * 20, gen=903, revision_of=parent["analysis_id"])

    rows = _rows()
    assert rows[child][2] == ""
    assert rows[parent["analysis_id"]][2] == child

    # Clearing the parent's link is refused by the write-once rule; pointing it
    # elsewhere is refused by the pairing rule. Neither leaves a one-sided child.
    with sqlite3.connect(config.memory.db_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="write-once"):
            conn.execute("UPDATE analysis SET superseded_by = '' WHERE analysis_id = ?",
                         (parent["analysis_id"],))


# Retention lifecycle

def test_deleted_at_is_not_null_with_an_empty_default(memo_db):
    memory_store.result_memory_stats()
    with sqlite3.connect(config.memory.db_path) as conn:
        info = {row[1]: row for row in conn.execute("PRAGMA table_info(analysis)")}
    assert info["deleted_at"][3] == 1, "deleted_at must be NOT NULL"
    assert info["deleted_at"][4] == "''", "the unset state is the empty string"


def test_a_retained_analysis_keeps_its_payload(memo_db):
    config.memory.memo_ttl_seconds = 0
    _run_once()
    row = _analyses()[0]

    memory_store.prune_result_memory()

    assert memory_store.get_payload(row["payload_id"]) is not None


def test_an_expired_analysis_keeps_its_payload_until_purged(memo_db):
    """Soft delete is bookkeeping, not disposal: the payload is the evidence behind
    the row and stays until the row is purged."""
    config.memory.memo_ttl_seconds = 0
    _run_once()
    row = _analyses()[0]
    with sqlite3.connect(config.memory.db_path) as conn:
        conn.execute("DELETE FROM memory_ref")
        conn.execute("DELETE FROM memo")

    report = memory_store.prune_analyses(now="2099-01-01T00:00:00Z")
    assert [item["analysis_id"] for item in report["expired"]] == [row["analysis_id"]]

    memory_store.prune_result_memory()
    assert memory_store.get_payload(row["payload_id"]) is not None, (
        "expiry alone must not release the evidence")

    memory_store.purge_analysis(row["analysis_id"])
    memory_store.prune_result_memory()
    assert memory_store.get_payload(row["payload_id"]) is None


# The scoped path is the only door to analysis chunks

def test_a_generic_query_has_no_analysis_visibility_flag(memo_db):
    with pytest.raises(TypeError):
        rag_store.query("anything", analysis_only=True)
    with pytest.raises(TypeError):
        rag_store.query("anything", include_analysis=True)


def test_capture_and_retrieval_derive_the_same_partition(memo_db):
    _run_once()
    identity = CallerIdentity("principal-a", frozenset({READ_SCOPE}), authenticated=True)

    assert _analyses()[0]["security_partition"] == memory_engine.caller_partition(
        identity, "read")
    assert memory_engine.security_partition("principal-a", "default", "test-namespace",
                                            "read") == memory_engine.caller_partition(
        identity, "read")


# The revision-family columns are NOT NULL, and the triggers agree on that

FAMILY_COLUMNS = ("security_partition", "policy_fingerprint", "analysis_type",
                  "subject", "subject_kind")


def test_the_revision_family_columns_are_not_null(memo_db):
    memory_store.result_memory_stats()
    with sqlite3.connect(config.memory.db_path) as conn:
        info = {row[1]: row for row in conn.execute("PRAGMA table_info(analysis)")}

    for column in FAMILY_COLUMNS:
        assert info[column][3] == 1, f"{column} must be NOT NULL"
        assert info[column][4] is None, f"{column} must have no default"


@pytest.mark.parametrize("column", ["subject", "subject_kind"])
def test_a_null_family_value_is_rejected_by_the_schema(memo_db, column):
    _run_once()
    row = _analyses()[0]
    values = {
        "analysis_id": "7" * 40, "analysis_type": "triage", "claim_class": "enrichment",
        "subject": "srcip:198.51.100.9", "subject_kind": "srcip",
        "security_partition": row["security_partition"],
        "policy_fingerprint": row["policy_fingerprint"], "payload_id": row["payload_id"],
        "assessment_status": "complete", "freshness_state": "open_window",
        "evidence_manifest_hash": row["evidence_manifest_hash"],
        "manifest_state": "complete", "created_gen": 601,
        "created_at": "2026-01-01T00:00:00Z", "expires_at": "2099-01-01T00:00:00Z",
    }
    values[column] = None
    columns = ", ".join(values)
    marks = ",".join("?" * len(values))

    with pytest.raises(sqlite3.IntegrityError,
                       match=f"NOT NULL constraint failed: analysis.{column}"):
        with sqlite3.connect(config.memory.db_path) as conn:
            conn.execute(f"INSERT INTO analysis({columns}) VALUES({marks})",
                         tuple(values.values()))


def test_the_three_family_triggers_use_the_same_comparison():
    """NULL-safe ``IS`` in all three, so a future relaxation cannot split them."""
    with open(memory_store.__file__, encoding="utf-8") as handle:
        source = handle.read()

    for trigger in ("analysis_single_root", "analysis_revision_of_valid",
                    "analysis_superseded_same_family"):
        block = source[source.index(trigger):]
        block = block[:block.index("END")] if "END" in block else block
        assert "IS NEW.security_partition" in block, f"{trigger} is not NULL-safe"
        assert "= NEW.security_partition" not in block, f"{trigger} uses plain equality"


# Evidence belongs to the citing analysis, not to the document alone

def test_two_analyses_may_cite_the_same_document(memo_db):
    """Same partition, same Wazuh document, two subjects: each keeps its own
    reference. Before this, the second row's reference was silently dropped and the
    analysis still reported a complete manifest."""
    shared = dict(LOCATORS[0])

    for index, subject in enumerate(("srcip:203.0.113.1", "srcip:203.0.113.2")):
        STATE["subject"] = subject
        for tool in _tool(claim_class="observed_fact", locators=[shared]):
            # A distinct request value keeps the two captures in separate request
            # identities, as a real tool's subject parameter would.
            asyncio.run(tool(_Input(value=f"capture-{index}")))

    first = _analyses("srcip:203.0.113.1")[0]
    second = _analyses("srcip:203.0.113.2")[0]
    first_refs = memory_store.evidence_for_analysis(first["analysis_id"])
    second_refs = memory_store.evidence_for_analysis(second["analysis_id"])

    assert len(first_refs) == 1, "the first analysis keeps its reference"
    assert len(second_refs) == 1, "the second analysis keeps its own"
    assert first_refs[0]["ref_id"] != second_refs[0]["ref_id"]
    assert first_refs[0]["doc_id"] == second_refs[0]["doc_id"] == "doc-a"
    with sqlite3.connect(config.memory.db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM evidence_ref").fetchone()[0] == 2


def test_a_retry_of_the_same_analysis_keeps_one_evidence_row(memo_db):
    manifest_hash, manifest_state = memory_store.evidence_manifest(LOCATORS)
    partition = _partition()
    gen = memory_store.allocate_capture_gen()
    memory_engine.record(capture_gen=gen, memo_key="retry-key",
                         security_partition=partition,
                         policy_fingerprint=memory_engine.live_policy_fingerprint(),
                         tool_name="retry", payload={"v": 1},
                         evidence_manifest_hash=manifest_hash,
                         manifest_state=manifest_state)
    payload_id = memory_store.current_head("retry-key")["current_payload_id"]
    evidence = memory_engine._evidence_rows(LOCATORS, partition, "e" * 40)

    def _write():
        return memory_store.record_analysis(
            analysis_id="e" * 40, analysis_type="triage", claim_class="enrichment",
            subject=SUBJECT, subject_kind="srcip", security_partition=partition,
            policy_fingerprint=memory_engine.live_policy_fingerprint(),
            payload_id=payload_id, created_gen=gen, assessment_status="complete",
            freshness_state="open_window", evidence_manifest_hash=manifest_hash,
            manifest_state=manifest_state, evidence=evidence)

    first = _write()
    second = _write()

    assert first["created"] is True and second["created"] is False
    assert len(memory_store.evidence_for_analysis("e" * 40)) == len(LOCATORS)


def test_an_evidence_conflict_rolls_back_the_whole_analysis(memo_db, monkeypatch):
    """A reference that cannot be inserted must take the analysis row with it.

    The analysis insert, the reference inserts and the count check share one
    transaction, so a conflict leaves nothing behind: no analysis claiming evidence,
    and no half-written reference set.
    """
    for tool in _tool(claim_class="enrichment"):
        asyncio.run(tool(_Input(value="first")))
    first = _analyses()[0]
    ref = memory_store.evidence_for_analysis(first["analysis_id"])[0]

    # Forge the next analysis's reference onto the row this one already owns.
    forged = {key: ref[key] for key in ("ref_id", "source", "data_namespace",
                                        "index_name", "doc_id", "doc_timestamp",
                                        "doc_sha256")}
    monkeypatch.setattr(memory_engine, "_evidence_rows", lambda *_a, **_k: [forged])

    STATE["subject"] = "srcip:198.51.100.55"
    STATE["value"] = "second"
    for tool in _tool(claim_class="enrichment"):
        asyncio.run(tool(_Input(value="second")))

    assert _analyses("srcip:198.51.100.55") == [], "the analysis row was rolled back"
    with sqlite3.connect(config.memory.db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM evidence_ref").fetchone()[0] == 1
    assert memory_store.get_analysis(first["analysis_id"]) is not None, (
        "the existing analysis is untouched")


# A retry under a new generation is idempotent

def test_a_retry_under_a_new_generation_is_idempotent(memo_db, caplog):
    for tool in _tool(claim_class="enrichment"):
        asyncio.run(tool(_Input(value="same")))
        original = _analyses()[0]
        with caplog.at_level("WARNING", logger="blue_team_mcp.memory_engine"):
            asyncio.run(tool(_Input(value="same", refresh=True)))

    rows = _analyses()
    assert len(rows) == 1, "no duplicate analysis row"
    assert rows[0]["created_gen"] == original["created_gen"], (
        "the stored generation is not rewritten by a retry")
    assert len(memory_store.evidence_for_analysis(rows[0]["analysis_id"])) == 1
    assert "analysis skipped" not in caplog.text


def test_a_retry_with_conflicting_metadata_is_still_rejected(memo_db):
    for tool in _tool(claim_class="enrichment"):
        asyncio.run(tool(_Input(value="same")))
    row = _analyses()[0]
    evidence = memory_store.evidence_for_analysis(row["analysis_id"])

    with pytest.raises(memory_store.MemoryStoreError, match="idempotency conflict"):
        memory_store.record_analysis(
            analysis_id=row["analysis_id"], analysis_type=row["analysis_type"],
            claim_class=row["claim_class"], subject=row["subject"],
            subject_kind=row["subject_kind"], security_partition=row["security_partition"],
            policy_fingerprint=row["policy_fingerprint"], payload_id=row["payload_id"],
            created_gen=row["created_gen"] + 5,
            assessment_status=row["assessment_status"],
            freshness_state=row["freshness_state"],
            evidence_manifest_hash=row["evidence_manifest_hash"],
            manifest_state=row["manifest_state"], params_hash=row["params_hash"],
            summary="a different conclusion", evidence=evidence)


# Evidence deletion and purge lifecycle

def test_live_analysis_evidence_cannot_be_deleted(memo_db):
    for tool in _tool():
        asyncio.run(tool(_Input(value="live")))
    ref = memory_store.evidence_for_analysis(_analyses()[0]["analysis_id"])[0]

    with sqlite3.connect(config.memory.db_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="active analysis"):
            conn.execute("DELETE FROM evidence_ref WHERE ref_id = ?", (ref["ref_id"],))


def test_purge_refuses_a_live_analysis(memo_db):
    for tool in _tool():
        asyncio.run(tool(_Input(value="live")))
    row = _analyses()[0]

    with pytest.raises(memory_store.MemoryStoreError, match="soft-delete"):
        memory_store.purge_analysis(row["analysis_id"])


def test_purge_after_a_soft_delete_removes_evidence_and_analysis(memo_db):
    for tool in _tool():
        asyncio.run(tool(_Input(value="live")))
    row = _analyses()[0]

    memory_store.prune_analyses(now="2099-01-01T00:00:00Z")
    assert memory_store.purge_analysis(row["analysis_id"]) is True

    assert memory_store.get_analysis(row["analysis_id"]) is None
    assert memory_store.evidence_for_analysis(row["analysis_id"]) == []


def test_a_purge_storage_failure_is_a_typed_error(memo_db, monkeypatch):
    """A failing database is not an unknown id, and it must not half-delete."""
    for tool in _tool():
        asyncio.run(tool(_Input(value="live")))
    row = _analyses()[0]
    memory_store.prune_analyses(now="2099-01-01T00:00:00Z")
    evidence_before = len(memory_store.evidence_for_analysis(row["analysis_id"]))

    @contextlib.contextmanager
    def _broken():
        raise sqlite3.OperationalError("disk I/O error")
        yield  # pragma: no cover - unreachable, keeps this a generator

    monkeypatch.setattr(memory_store, "_store", _broken)
    with pytest.raises(memory_store.MemoryStoreError, match="purge failed"):
        memory_store.purge_analysis(row["analysis_id"])

    monkeypatch.undo()
    assert memory_store.get_analysis(row["analysis_id"]) is not None, "row survived"
    assert len(memory_store.evidence_for_analysis(row["analysis_id"])) == evidence_before


def test_a_failing_analysis_delete_rolls_back_the_evidence_delete(memo_db):
    """Evidence goes first in the transaction; a later failure must undo it."""
    for tool in _tool():
        asyncio.run(tool(_Input(value="live")))
    row = _analyses()[0]
    memory_store.prune_analyses(now="2099-01-01T00:00:00Z")
    evidence_before = memory_store.evidence_for_analysis(row["analysis_id"])
    assert evidence_before, "the fixture must leave evidence to delete"

    with sqlite3.connect(config.memory.db_path) as conn:
        conn.execute("CREATE TRIGGER test_block_analysis_delete BEFORE DELETE ON analysis "
                     "BEGIN SELECT RAISE(ABORT, 'blocked for test'); END")
    try:
        with pytest.raises(memory_store.MemoryStoreError, match="purge failed") as caught:
            memory_store.purge_analysis(row["analysis_id"])
    finally:
        with sqlite3.connect(config.memory.db_path) as conn:
            conn.execute("DROP TRIGGER test_block_analysis_delete")

    assert isinstance(caught.value.__cause__, sqlite3.IntegrityError), (
        "the original SQLite failure is preserved as the cause")
    assert memory_store.get_analysis(row["analysis_id"]) is not None, "analysis survived"
    after = memory_store.evidence_for_analysis(row["analysis_id"])
    assert [ref["ref_id"] for ref in after] == [ref["ref_id"] for ref in evidence_before], (
        "the evidence delete was rolled back, not committed on its own")
