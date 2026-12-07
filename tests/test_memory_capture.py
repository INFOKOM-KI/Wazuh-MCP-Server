#!/usr/bin/env python3
"""Snapshot capture, dedupe, idempotency and the A -> B -> A lifecycle.

These are the storage claims that decide whether the cache is trustworthy: the same
bytes cost one payload row, the same capture generation never produces two snapshots,
an identical refresh does not reactivate an old reference, and a failed write leaves
nothing behind.
"""
from __future__ import annotations
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import sqlite3
import pytest

from mcp_server.core import memory_engine as engine
from mcp_server.core import memory_store
from mcp_server.core.config import config

PARTITION = engine.security_partition("principal-hash", "default", "test-namespace", "read")
POLICY = engine.policy_fingerprint(policy="full", layer_flags=[True] * 6,
                                   reveal_identities=False, salt_hash="salt",
                                   owned_domains_hash="owned")
KEY = "key-" + "1" * 60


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
    config.memory.memo_db_busy_ms = 5000
    yield config.memory.db_path
    for field, value in saved.items():
        setattr(config.memory, field, value)


def _capture(gen: int, payload, *, key: str = KEY, ttl: int = 300,
             retention: str = "memo") -> dict:
    manifest_hash, manifest_state = engine.evidence_manifest([])
    return engine.record(capture_gen=gen, memo_key=key, security_partition=PARTITION,
                         policy_fingerprint=POLICY, tool_name="probe", payload=payload,
                         evidence_manifest_hash=manifest_hash,
                         manifest_state=manifest_state, ttl_seconds=ttl,
                         retention_class=retention)


def _refs(key: str = KEY) -> list[dict]:
    return memory_store.snapshot_history(key, limit=100)


# Payload dedupe and generation allocation

def test_identical_payloads_share_one_row(store):
    first = _capture(1, {"alerts": [1, 2, 3]})
    second = _capture(2, {"alerts": [1, 2, 3]})

    assert first["payload_id"] == second["payload_id"]
    assert first["memref"] != second["memref"]
    stats = memory_store.result_memory_stats()
    assert stats["payloads"] == 1
    assert stats["snapshots"] == 2


def test_generations_increase_and_never_repeat(store):
    generations = [memory_store.allocate_capture_gen() for _ in range(5)]

    assert generations == sorted(generations)
    assert len(set(generations)) == 5


def test_recording_the_same_capture_twice_is_idempotent(store):
    _capture(1, {"n": 1})
    again = _capture(1, {"n": 1})

    assert again["created"] is False
    stats = memory_store.result_memory_stats()
    assert stats["snapshots"] == 1
    assert stats["payloads"] == 1


# Conflicting reuse of one generation

def test_a_generation_cannot_own_two_snapshots(store):
    _capture(1, {"n": 1})

    with pytest.raises(memory_store.MemoryStoreError,
                       match="already owns a different snapshot"):
        _capture(1, {"n": 2})

    assert memory_store.result_memory_stats()["snapshots"] == 1


def test_a_generation_cannot_be_reused_under_another_request(store):
    _capture(1, {"n": 1})

    with pytest.raises(memory_store.MemoryStoreError,
                       match="already owns a different snapshot"):
        _capture(1, {"n": 1}, key="key-" + "2" * 60)

    assert memory_store.result_memory_stats()["snapshots"] == 1


def test_a_failed_capture_rolls_back_its_payload(store):
    _capture(1, {"n": 1})
    before = memory_store.result_memory_stats()

    with pytest.raises(memory_store.MemoryStoreError):
        _capture(1, {"n": 2})  # new payload row attempted, then the conflict aborts

    after = memory_store.result_memory_stats()
    assert after == before
    assert after["payloads"] == 1


def test_capture_metadata_must_match_on_a_retry(store):
    """Same generation, same identity, different capture metadata: the store compares
    the stored row field by field instead of trusting the identity alone.

    ``records_returned`` is deliberately not part of the snapshot id, so this is the
    one field a caller could get wrong while every identifier still matches.
    """
    manifest_hash, manifest_state = engine.evidence_manifest([])
    first = engine.record(capture_gen=1, memo_key=KEY, security_partition=PARTITION,
                          policy_fingerprint=POLICY, tool_name="probe",
                          payload={"n": 1}, evidence_manifest_hash=manifest_hash,
                          manifest_state=manifest_state, records_returned=2)

    with pytest.raises(memory_store.MemoryStoreError,
                       match="idempotency conflict on records_returned"):
        memory_store.record_capture(
            capture_gen=1, memo_key=KEY, security_partition=PARTITION,
            policy_fingerprint=POLICY, tool_name="probe", payload_id=first["payload_id"],
            payload_content=first["payload_text"], memref=first["memref"],
            snapshot_id=engine.derive_snapshot_id(
                capture_gen=1, memo_key=KEY, payload_id=first["payload_id"],
                evidence_manifest_hash=manifest_hash, policy_fingerprint=POLICY),
            evidence_manifest_hash=manifest_hash, manifest_state=manifest_state,
            records_returned=99)


# Immutability and supersession

def test_a_snapshot_keeps_its_bytes_after_a_newer_capture(store):
    first = _capture(1, {"verdict": "A"})
    second = _capture(2, {"verdict": "B"})

    old = engine.resolve(first["memref"])
    assert old["payload"] == {"verdict": "A"}
    assert old["snapshot"]["superseded_by"] == second["memref"]

    new = engine.resolve(second["memref"])
    assert new["payload"] == {"verdict": "B"}
    assert new["snapshot"]["superseded_by"] == ""


def test_content_returning_to_an_earlier_value_gets_a_new_snapshot(store):
    a1 = _capture(1, {"verdict": "A"})
    b = _capture(2, {"verdict": "B"})
    a2 = _capture(3, {"verdict": "A"})

    assert a1["memref"] != a2["memref"]
    assert a1["payload_id"] == a2["payload_id"]
    stats = memory_store.result_memory_stats()
    assert stats["snapshots"] == 3
    assert stats["payloads"] == 2

    refs = {ref["memref"]: ref for ref in _refs()}
    assert refs[a1["memref"]]["superseded_by"] == b["memref"]
    assert refs[b["memref"]]["superseded_by"] == a2["memref"]
    assert refs[a2["memref"]]["superseded_by"] == ""


def test_head_tracks_the_newest_capture(store):
    _capture(1, {"verdict": "A"})
    newest = _capture(2, {"verdict": "B"})

    head = memory_store.current_head(KEY)
    assert head["current_memref"] == newest["memref"]
    assert head["current_gen"] == 2
    assert engine.lookup(KEY)["snapshot"]["memref"] == newest["memref"]


def test_an_expired_snapshot_does_not_resolve(store):
    result = _capture(1, {"verdict": "A"}, ttl=0)
    assert engine.resolve(result["memref"]) is None
    assert engine.lookup(KEY) is None


# Retention

def test_prune_reclaims_superseded_expired_snapshots_and_their_payload(store):
    _capture(1, {"verdict": "A"}, ttl=0)
    _capture(2, {"verdict": "B"}, ttl=3600)

    report = memory_store.prune_result_memory()

    assert report["status"] == "ok"
    assert report["snapshots"] == 1
    assert report["payloads"] == 1
    stats = memory_store.result_memory_stats()
    assert stats["snapshots"] == 1
    assert stats["payloads"] == 1
    assert stats["memos"] == 1


def test_prune_keeps_a_payload_another_snapshot_still_references(store):
    _capture(1, {"verdict": "A"}, ttl=0)
    _capture(2, {"verdict": "A"}, ttl=3600)

    report = memory_store.prune_result_memory()

    assert report["snapshots"] == 1
    assert report["payloads"] == 0
    assert memory_store.result_memory_stats()["payloads"] == 1


def test_disabled_store_answers_without_touching_the_file(store):
    config.memory.memo_enabled = False
    path = config.memory.db_path

    assert _capture(1, {"n": 1}) == {"status": "disabled"}
    with sqlite3.connect(path) as conn:
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
    assert "memory_ref" not in tables
    with pytest.raises(memory_store.MemoryStoreError, match="disabled"):
        memory_store.allocate_capture_gen()


# Payload size and best-effort failure behaviour

def test_payload_over_the_cap_is_refused_and_nothing_is_written(store):
    config.memory.payload_max_bytes = 1024
    oversized = {"blob": "x" * 2048}

    with pytest.raises(memory_store.MemoryStoreError,
                       match="over the 1024-byte cap"):
        _capture(1, oversized)

    stats = memory_store.result_memory_stats()
    assert stats["payloads"] == stats["snapshots"] == stats["memos"] == 0


def test_payload_exactly_at_the_cap_is_accepted(store):
    config.memory.payload_max_bytes = 1024
    filler = 1024 - len(engine.canonical_json({"blob": ""}))
    payload = {"blob": "x" * filler}
    assert len(engine.canonical_json(payload)) == 1024

    result = _capture(1, payload)
    assert result["status"] == "ok"
    assert memory_store.result_memory_stats()["payloads"] == 1


def test_a_generation_collision_is_reported_as_such(store):
    """A different memref reusing a generation hits the UNIQUE constraint, not the
    idempotent-retry clause, and must say so instead of looking like a supersession
    failure."""
    manifest_hash, manifest_state = engine.evidence_manifest([])
    first = engine.record(capture_gen=1, memo_key=KEY, security_partition=PARTITION,
                          policy_fingerprint=POLICY, tool_name="probe",
                          payload={"n": 1}, evidence_manifest_hash=manifest_hash,
                          manifest_state=manifest_state)

    with pytest.raises(memory_store.MemoryStoreError,
                       match="already owns a different snapshot"):
        memory_store.record_capture(
            capture_gen=1, memo_key=KEY, security_partition=PARTITION,
            policy_fingerprint=POLICY, tool_name="probe", payload_id="another-payload",
            payload_content=first["payload_text"], memref="mem:differentreference00",
            snapshot_id="f" * 64, evidence_manifest_hash=manifest_hash,
            manifest_state=manifest_state)


def test_a_memory_write_failure_is_a_typed_error(store):
    """The decorator layer will catch BlueTeamMCPError. A write failure has to be one
    of those, not a bare sqlite3 error, or the tool call would fail with it."""
    from mcp_server.core.exceptions import BlueTeamMCPError

    config.memory.memo_db_busy_ms = 50
    holder = sqlite3.connect(config.memory.db_path, timeout=5)
    try:
        holder.execute("BEGIN IMMEDIATE")
        with pytest.raises(BlueTeamMCPError):
            _capture(1, {"n": 1})
    finally:
        holder.rollback()
        holder.close()


def test_read_failures_degrade_instead_of_raising(store):
    config.memory.db_path = str(tmp_path_that_is_a_directory(store))
    assert memory_store.current_head(KEY) is None
    assert memory_store.get_snapshot("mem:x") is None
    assert memory_store.get_payload("p") is None
    assert memory_store.snapshot_history(KEY) == []
    assert memory_store.result_memory_stats()["status"].startswith("unavailable")


def tmp_path_that_is_a_directory(db_path: str) -> str:
    """A path sqlite3 refuses to open, for the degraded-read test."""
    directory = db_path + ".dir"
    os.makedirs(directory, exist_ok=True)
    return directory


def memory_engine_json(payload) -> str:
    return engine.canonical_json(payload)


# Connection failure and cleanup in the generation allocator

def test_a_connect_failure_is_a_typed_error_not_an_attribute_error(store, monkeypatch):
    def _boom():
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(memory_store, "_capture_connect", _boom)

    with pytest.raises(memory_store.MemoryStoreError, match="database is locked") as caught:
        memory_store.allocate_capture_gen()

    assert isinstance(caught.value.__cause__, sqlite3.OperationalError)


def test_a_failure_inside_the_transaction_rolls_back_and_releases_the_lock(store, monkeypatch):
    real = memory_store._capture_connect

    class _Boom:
        def __init__(self, conn):
            self._conn = conn

        def execute(self, sql, *args):
            if sql.startswith("UPDATE meta"):
                raise sqlite3.OperationalError("write refused")
            return self._conn.execute(sql, *args)

        def rollback(self):
            return self._conn.rollback()

        def close(self):
            return self._conn.close()

    monkeypatch.setattr(memory_store, "_capture_connect", lambda: _Boom(real()))
    with pytest.raises(memory_store.MemoryStoreError, match="write refused"):
        memory_store.allocate_capture_gen()

    monkeypatch.setattr(memory_store, "_capture_connect", real)
    first = memory_store.allocate_capture_gen()
    assert memory_store.allocate_capture_gen() == first + 1


def test_a_successful_allocation_leaves_the_store_writable(store):
    gen = memory_store.allocate_capture_gen()

    assert memory_store.allocate_capture_gen() == gen + 1
    assert _capture(gen + 2, {"n": 1})["status"] == "ok"
