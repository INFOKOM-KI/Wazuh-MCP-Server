#!/usr/bin/env python3
"""Supersession is a DAG, not a line, and the database enforces it.

Out-of-order completion, concurrent writers, and a late older capture can all make
several historical snapshots point at the same head. What must hold regardless: no
self-reference, no cycle, every edge pointing at a strictly newer capture, exactly
one head per request, and a superseded reference that can never reopen.
"""
from __future__ import annotations
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import sqlite3
import threading
import pytest

from mcp_server.core import memory_engine as engine
from mcp_server.core import memory_store
from mcp_server.core.config import config

PARTITION = engine.security_partition("principal-hash", "default", "test-namespace", "read")
POLICY = engine.policy_fingerprint(policy="full", layer_flags=[True] * 6,
                                   reveal_identities=False, salt_hash="salt",
                                   owned_domains_hash="owned")
KEY = "key-" + "3" * 60


@pytest.fixture
def store(tmp_path):
    saved = {field: getattr(config.memory, field) for field in
             ("enabled", "db_path", "memo_enabled", "data_namespace", "tenant_id",
              "memo_ttl_seconds", "memo_db_busy_ms")}
    config.memory.enabled = True
    config.memory.db_path = str(tmp_path / "memory.db")
    config.memory.memo_enabled = True
    config.memory.data_namespace = "test-namespace"
    config.memory.tenant_id = "default"
    config.memory.memo_ttl_seconds = 300
    config.memory.memo_db_busy_ms = 10000
    yield config.memory.db_path
    for field, value in saved.items():
        setattr(config.memory, field, value)


def _capture(gen: int, payload) -> dict:
    manifest_hash, manifest_state = engine.evidence_manifest([])
    return engine.record(capture_gen=gen, memo_key=KEY, security_partition=PARTITION,
                         policy_fingerprint=POLICY, tool_name="probe", payload=payload,
                         evidence_manifest_hash=manifest_hash,
                         manifest_state=manifest_state)


def _assert_dag(refs: list[dict]) -> None:
    by_memref = {ref["memref"]: ref for ref in refs}
    heads = [ref for ref in refs if not ref["superseded_by"]]
    assert len(heads) == 1, f"expected exactly one head, got {len(heads)}"

    for ref in refs:
        target_memref = ref["superseded_by"]
        assert target_memref != ref["memref"], "self-reference"
        if not target_memref:
            continue
        target = by_memref[target_memref]
        assert target["created_gen"] > ref["created_gen"], "edge points backwards"

        seen, cursor = set(), ref
        while cursor["superseded_by"]:
            assert cursor["memref"] not in seen, "cycle"
            seen.add(cursor["memref"])
            cursor = by_memref[cursor["superseded_by"]]


# Ordering

def test_a_late_older_capture_does_not_replace_the_head(store):
    newer = _capture(2, {"verdict": "B"})
    older = _capture(1, {"verdict": "A"})

    head = memory_store.current_head(KEY)
    assert head["current_memref"] == newer["memref"]

    refs = {ref["memref"]: ref for ref in memory_store.snapshot_history(KEY, 10)}
    assert refs[older["memref"]]["superseded_by"] == newer["memref"]
    assert refs[newer["memref"]]["superseded_by"] == ""
    _assert_dag(list(refs.values()))


def test_historical_snapshots_may_share_one_head(store):
    first = _capture(3, {"verdict": "C"})
    _capture(1, {"verdict": "A"})   # late, older
    _capture(2, {"verdict": "B"})   # late, older

    refs = memory_store.snapshot_history(KEY, 10)
    pointing_at_head = [ref for ref in refs if ref["superseded_by"] == first["memref"]]
    assert len(pointing_at_head) == 2
    _assert_dag(refs)


def test_a_multi_generation_sequence_stays_acyclic(store):
    for gen in range(1, 9):
        _capture(gen, {"verdict": gen})

    refs = memory_store.snapshot_history(KEY, 50)
    assert len(refs) == 8
    _assert_dag(refs)
    assert memory_store.current_head(KEY)["current_gen"] == 8


# Concurrency

def test_concurrent_captures_keep_one_head_and_a_clean_graph(store):
    results, errors = [], []
    barrier = threading.Barrier(8)

    def worker(index: int) -> None:
        try:
            barrier.wait(timeout=10)
            gen = memory_store.allocate_capture_gen()
            results.append(_capture(gen, {"worker": index}))
        except Exception as exc:  # noqa: BLE001 - collected, asserted below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert not errors, f"concurrent writers raised: {errors}"
    assert len(results) == 8
    assert len({result["memref"] for result in results}) == 8

    refs = memory_store.snapshot_history(KEY, 50)
    assert len(refs) == 8
    _assert_dag(refs)


# Database-enforced invariants

def test_a_reference_cannot_supersede_itself(store):
    ref = _capture(1, {"verdict": "A"})
    with sqlite3.connect(store) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="cannot supersede itself"):
            conn.execute("UPDATE memory_ref SET superseded_by = memref WHERE memref = ?",
                         (ref["memref"],))


def test_a_reference_cannot_supersede_towards_an_older_capture(store):
    newer = _capture(2, {"verdict": "B"})
    older = _capture(1, {"verdict": "A"})
    with sqlite3.connect(store) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="newer capture"):
            conn.execute("UPDATE memory_ref SET superseded_by = ? WHERE memref = ?",
                         (older["memref"], newer["memref"]))


def test_a_superseded_reference_is_terminal(store):
    first = _capture(1, {"verdict": "A"})
    _capture(2, {"verdict": "B"})
    with sqlite3.connect(store) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="write-once"):
            conn.execute("UPDATE memory_ref SET superseded_by = '' WHERE memref = ?",
                         (first["memref"],))


# Snapshot immutability and target validation

def test_a_supersede_target_must_exist(store):
    ref = _capture(1, {"verdict": "A"})
    with sqlite3.connect(store) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="target does not exist"):
            conn.execute("UPDATE memory_ref SET superseded_by = ? WHERE memref = ?",
                         ("mem:notarealsnapshotreference", ref["memref"]))


@pytest.mark.parametrize("column,value", [
    ("payload_id", "tampered"),
    ("memo_key", "other-key"),
    ("policy_fingerprint", "tampered"),
    ("created_gen", 99),
    ("evidence_manifest_hash", "tampered"),
    ("manifest_state", "unknown"),
    ("window_start", "2020-01-01T00:00:00Z"),
    ("window_end", "2020-01-01T00:00:00Z"),
    ("cursor_hash", "tampered"),
    ("records_total", 7),
    ("records_returned", 7),
    ("retention_class", "analysis"),
    ("expires_at", "2099-01-01T00:00:00Z"),
])
def test_snapshot_metadata_is_immutable(store, column, value):
    ref = _capture(1, {"verdict": "A"})
    with sqlite3.connect(store) as conn:
        with pytest.raises(sqlite3.IntegrityError,
                           match="immutable except superseded_by"):
            conn.execute(f"UPDATE memory_ref SET {column} = ? WHERE memref = ?",
                         (value, ref["memref"]))


def test_nullable_metadata_cannot_be_changed_either(store):
    first = _capture(1, {"verdict": "A"})
    _capture(2, {"verdict": "B"})
    with sqlite3.connect(store) as conn:
        with pytest.raises(sqlite3.IntegrityError,
                           match="immutable except superseded_by"):
            conn.execute("UPDATE memory_ref SET records_total = 5 WHERE memref = ?",
                         (first["memref"],))


# Migration and the write-once edge

def test_a_superseded_reference_cannot_be_rewritten(store):
    """Not just cleared: pointing a settled reference at a different valid target is
    equally forbidden."""
    first = _capture(1, {"verdict": "A"})
    _capture(2, {"verdict": "B"})
    third = _capture(3, {"verdict": "C"})

    with sqlite3.connect(store) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="write-once"):
            conn.execute("UPDATE memory_ref SET superseded_by = ? WHERE memref = ?",
                         (third["memref"], first["memref"]))


def test_a_stale_trigger_body_is_replaced_on_open(store):
    """A file written by an earlier Step 1 build kept its trigger bodies, because
    CREATE TRIGGER IF NOT EXISTS never replaces one. The version row now forces a
    rebuild, and the rebuilt body is what protects the row."""
    from mcp_server.core import memory_store as store_module

    ref = _capture(1, {"verdict": "A"})

    with sqlite3.connect(store) as conn:
        conn.execute("DROP TRIGGER memory_ref_is_immutable")
        conn.execute("CREATE TRIGGER memory_ref_is_immutable BEFORE UPDATE ON memory_ref "
                     "WHEN 0 BEGIN SELECT RAISE(ABORT, 'disabled'); END")
        conn.execute("UPDATE meta SET value = '1' WHERE key = 'schema_version'")

    store_module.reset_result_schema_cache(store)
    memory_store.result_memory_stats()  # re-open, which runs the migration

    with sqlite3.connect(store) as conn:
        version = conn.execute(
            "SELECT value FROM meta WHERE key = 'schema_version'").fetchone()[0]
        names = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger'")}
    assert version == "11"
    assert len(names) == 21

    with sqlite3.connect(store) as conn:
        with pytest.raises(sqlite3.IntegrityError,
                           match="immutable except superseded_by"):
            conn.execute("UPDATE memory_ref SET payload_id = 'tampered' WHERE memref = ?",
                         (ref["memref"],))


# Database-enforced memref and supersession membership

def test_null_and_empty_memref_are_rejected_by_the_database(store):
    _capture(1, {"verdict": "A"})
    columns = ("memref, snapshot_id, memo_key, payload_id, security_partition, "
               "policy_fingerprint, created_gen, evidence_manifest_hash, manifest_state, "
               "created_at, expires_at")

    with sqlite3.connect(store) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="NOT NULL"):
            conn.execute(
                f"INSERT INTO memory_ref({columns}) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (None, "s", "k", "p", "sp", "pf", 900, "m", "empty", "t", "t"))
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            conn.execute(
                f"INSERT INTO memory_ref({columns}) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                ("", "s", "k", "p", "sp", "pf", 901, "m", "empty", "t", "t"))


def test_the_memref_column_is_not_null_with_the_constraint(store):
    memory_store.result_memory_stats()  # create the schema before inspecting it
    with sqlite3.connect(store) as conn:
        info = {row[1]: row for row in conn.execute("PRAGMA table_info(memory_ref)")}
    assert info["memref"][3] == 1, "memref must be NOT NULL at the database level"


def _insert_raw(store: str, *, memref: str, created_gen: int, **overrides) -> str:
    """Insert a snapshot row directly, bypassing the writer.

    The immutability trigger correctly rejects an UPDATE of memo_key, partition or
    policy, so a foreign row has to be created foreign rather than mutated into it.
    """
    row = dict(memref=memref, snapshot_id="s" * 64, memo_key=KEY, payload_id="p",
               security_partition=PARTITION, policy_fingerprint=POLICY,
               created_gen=created_gen, evidence_manifest_hash="m" * 64,
               manifest_state="empty", window_start="", window_end="", cursor_hash="",
               records_total=None, records_returned=None, retention_class="memo",
               created_at="2026-01-01T00:00:00Z", expires_at="2099-01-01T00:00:00Z",
               superseded_by="")
    row.update(overrides)
    columns = ", ".join(row)
    marks = ",".join("?" * len(row))
    with sqlite3.connect(store) as conn:
        conn.execute(f"INSERT INTO memory_ref({columns}) VALUES({marks})",
                     tuple(row.values()))
    return row["memref"]


@pytest.mark.parametrize("overrides", [
    {"memo_key": "another-memo"},
    {"security_partition": "another-partition"},
    {"policy_fingerprint": "another-policy"},
])
def test_an_edge_cannot_cross_into_another_request(store, overrides):
    source = _capture(1, {"verdict": "A"})
    foreign = _insert_raw(store, memref="mem:foreignsnapshot00000000",
                          created_gen=900, **overrides)

    with sqlite3.connect(store) as conn:
        with pytest.raises(sqlite3.IntegrityError,
                           match="same memo, security partition and policy"):
            conn.execute("UPDATE memory_ref SET superseded_by = ? WHERE memref = ?",
                         (foreign, source["memref"]))


def test_an_edge_inside_one_request_is_allowed(store):
    first = _capture(1, {"verdict": "A"})
    assert first["superseded_by"] == ""
    second = _capture(2, {"verdict": "B"})

    with sqlite3.connect(store) as conn:
        rows = dict(conn.execute("SELECT memref, superseded_by FROM memory_ref").fetchall())
    assert rows[first["memref"]] == second["memref"]
    assert rows[second["memref"]] == ""


# A snapshot is born unsuperseded

def test_a_direct_insert_must_start_unsuperseded(store):
    """UPDATE_OF triggers do not see INSERT, so this needs its own BEFORE INSERT
    trigger. The target here exists and is newer, so only the insert rule can reject
    it."""
    source = _capture(1, {"verdict": "A"})
    newer = _capture(2, {"verdict": "B"})

    with sqlite3.connect(store) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="must start unsuperseded"):
            conn.execute(
                "INSERT INTO memory_ref(memref, snapshot_id, memo_key, payload_id, "
                "security_partition, policy_fingerprint, created_gen, "
                "evidence_manifest_hash, manifest_state, created_at, expires_at, "
                "superseded_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                ("mem:sneakyedge000000000000", "s" * 64, KEY, "p", PARTITION, POLICY,
                 901, "m" * 64, "empty", "2026-01-01T00:00:00Z",
                 "2099-01-01T00:00:00Z", newer["memref"]))
    assert source["superseded_by"] == ""


def test_a_direct_insert_with_an_empty_edge_is_accepted(store):
    _capture(1, {"verdict": "A"})
    inserted = _insert_raw(store, memref="mem:standalone000000000000", created_gen=902)

    with sqlite3.connect(store) as conn:
        row = conn.execute("SELECT superseded_by FROM memory_ref WHERE memref = ?",
                           (inserted,)).fetchone()
    assert row == ("",)
