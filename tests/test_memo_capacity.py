#!/usr/bin/env python3
"""``BLUETEAM_MEMO_MAX_ROWS`` as a per-partition capture-admission limit.

The agreed semantics, each with a test:

- At the limit, a new capture is refused with ``status="capacity"``. Nothing is
  evicted and nothing is deleted: a cache that deletes evidence to make room is worse
  than a cache that stops growing.
- The refusal is per partition, so one busy analyst cannot close the cache for another.
- Expired-but-not-yet-purged rows do not count. They are already invisible to readers
  (expiry is a read-time predicate), and counting them would let a stale file block
  caching until an operator prunes.
- A retry of an already-stored capture stays idempotent; capacity never breaks replay
  bookkeeping.
- Two processes cannot jointly exceed the limit: the count and the insert happen inside
  the same ``BEGIN IMMEDIATE`` transaction.

Run: pytest tests/test_memo_capacity.py -q
"""
from __future__ import annotations
import os
import sqlite3

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import multiprocessing as mp

import pytest

from mcp_server.core import memory_engine, memory_store
from mcp_server.core.config import config

CAP = 2


@pytest.fixture
def memo_db(tmp_path):
    saved = {field: getattr(config.memory, field) for field in
             ("enabled", "db_path", "memo_enabled", "data_namespace", "tenant_id",
              "memo_ttl_seconds", "memo_db_busy_ms", "memo_max_rows")}
    db = tmp_path / "memory.db"
    config.memory.enabled = True
    config.memory.db_path = str(db)
    config.memory.memo_enabled = True
    config.memory.data_namespace = "test-namespace"
    config.memory.tenant_id = "default"
    config.memory.memo_ttl_seconds = 300
    config.memory.memo_db_busy_ms = 5000
    config.memory.memo_max_rows = CAP
    yield db
    for field, value in saved.items():
        setattr(config.memory, field, value)


def _partition(name: str = "analyst-a") -> str:
    return memory_engine.security_partition(memory_engine._sha256(name), "default",
                                            "test-namespace", "read")


def _record(name: str, key: str, *, ttl: int = 300, partition: str | None = None):
    manifest_hash, state = memory_engine.evidence_manifest([])
    return memory_engine.record(
        capture_gen=memory_store.allocate_capture_gen(),
        memo_key=f"{name}:{key}",
        security_partition=partition or _partition(name),
        policy_fingerprint=memory_engine.live_policy_fingerprint(),
        tool_name="probe", payload={"name": name, "key": key},
        evidence_manifest_hash=manifest_hash, manifest_state=state, ttl_seconds=ttl)


def _counts(path) -> dict[str, int]:
    with sqlite3.connect(path) as conn:
        return {table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                for table in ("payload", "memo", "memory_ref")}


def test_capacity_refuses_a_new_capture_and_keeps_every_existing_row(memo_db):
    assert _record("analyst-a", "1")["status"] == "ok"
    assert _record("analyst-a", "2")["status"] == "ok"
    before = _counts(memo_db)

    refused = _record("analyst-a", "3")

    assert refused["status"] == "capacity"
    assert "memref" not in refused, "a refused capture must not report a snapshot"
    assert _counts(memo_db) == before, "capacity deleted or added rows instead of refusing"


def test_capacity_is_per_partition(memo_db):
    _record("analyst-a", "1")
    _record("analyst-a", "2")
    assert _record("analyst-a", "3")["status"] == "capacity"

    assert _record("analyst-b", "1")["status"] == "ok", (
        "one partition's cap closed another partition's cache")


def test_expired_rows_do_not_count_toward_the_limit(memo_db):
    # ttl_seconds=0 writes a row that is already expired, which is what an expired
    # snapshot looks like before an operator prunes it.
    assert _record("analyst-a", "1", ttl=0)["status"] == "ok"
    assert _record("analyst-a", "2", ttl=0)["status"] == "ok"

    assert _record("analyst-a", "3")["status"] == "ok", (
        "expired rows blocked admission even though readers cannot see them")


def _record_fixed(capture_gen: int, name: str, key: str, *, ttl: int = 300):
    """Re-record one specific capture generation, as a retry after a failed attempt."""
    manifest_hash, state = memory_engine.evidence_manifest([])
    return memory_engine.record(
        capture_gen=capture_gen, memo_key=f"{name}:{key}",
        security_partition=_partition(name),
        policy_fingerprint=memory_engine.live_policy_fingerprint(),
        tool_name="probe", payload={"name": name, "key": key},
        evidence_manifest_hash=manifest_hash, manifest_state=state, ttl_seconds=ttl)


def test_a_retry_of_a_stored_capture_is_never_refused_by_capacity(memo_db):
    """The exemption that keeps retry bookkeeping correct: an already-stored capture
    generation is idempotent, so capacity must not turn a retry into a refusal.
    """
    generation = memory_store.allocate_capture_gen()
    assert _record_fixed(generation, "analyst-a", "first")["status"] == "ok"
    assert _record("analyst-a", "other")["status"] == "ok"  # now at the cap

    again = _record_fixed(generation, "analyst-a", "first")

    assert again["status"] == "ok", "a retry was refused as if it were a new capture"
    assert again["created"] is False, "the retry inserted a second snapshot"
    assert _counts(memo_db)["memory_ref"] == CAP


def test_capacity_refuses_a_fresh_capture_of_the_same_request(memo_db):
    _record("analyst-a", "1")
    _record("analyst-a", "2")
    assert _record("analyst-a", "3")["status"] == "capacity"

    # A new generation for the same request shape is a new snapshot, not a retry, so
    # capacity applies to it like any other admission.
    again = _record("analyst-a", "1")

    assert again["status"] == "capacity"
    assert _counts(memo_db)["memory_ref"] == CAP


def _worker(prefix: str, attempts: int, queue) -> None:
    """Record ``attempts`` captures in a child process; report every status."""
    from mcp_server.core import memory_engine as engine, memory_store as store
    statuses = []
    partition = engine.security_partition(engine._sha256("analyst-a"), "default",
                                          "test-namespace", "read")
    for index in range(attempts):
        manifest_hash, state = engine.evidence_manifest([])
        result = engine.record(
            capture_gen=store.allocate_capture_gen(),
            memo_key=f"analyst-a:{prefix}-{index}",
            security_partition=partition,
            policy_fingerprint=engine.live_policy_fingerprint(),
            tool_name="probe", payload={"w": prefix, "i": index},
            evidence_manifest_hash=manifest_hash, manifest_state=state, ttl_seconds=300)
        statuses.append(result.get("status"))
    queue.put(statuses)


def test_two_processes_cannot_jointly_exceed_the_limit(tmp_path):
    db = tmp_path / "memory.db"
    env = {
        "BLUETEAM_MEM_ENABLED": "true",
        "BLUETEAM_MEMO_ENABLED": "true",
        "BLUETEAM_MEM_DB": str(db),
        "BLUETEAM_DATA_NAMESPACE": "test-namespace",
        "BLUETEAM_TENANT_ID": "default",
        "BLUETEAM_MEMO_MAX_ROWS": str(CAP),
        "WAZUH_INDEXER_URL": "https://indexer:9200",
        "WAZUH_INDEXER_PASSWORD": "test-indexer-pass",
    }
    saved = {key: os.environ.get(key) for key in env}
    os.environ.update(env)
    try:
        ctx = mp.get_context("spawn")
        queue = ctx.Queue()
        workers = [ctx.Process(target=_worker, args=(prefix, 4, queue))
                   for prefix in ("p1", "p2")]
        for worker in workers:
            worker.start()
        results = [queue.get(timeout=120) for _ in workers]
        for worker in workers:
            worker.join(timeout=120)
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    stored = _counts(db)["memory_ref"]
    assert stored == CAP, f"concurrent writers stored {stored} rows against a cap of {CAP}"
    assert all(status in ("ok", "capacity") for statuses in results for status in statuses)
    assert sum(statuses.count("ok") for statuses in results) == CAP, (
        "the admission decision and the insert disagreed")
