#!/usr/bin/env python3
"""Atomic source replacement: what survives a failure.

``replace_source_documents`` embeds everything first, then deletes and inserts inside
one ``BEGIN IMMEDIATE`` transaction. These tests pin each half of that promise with a
deterministic stub embedder and injected failures, so none of it depends on a model or
a live Wazuh deployment.
"""
from __future__ import annotations
import contextlib
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import sqlite3

import pytest

from mcp_server.core import rag_store
from mcp_server.core.config import config

TARGET = "target-partition"


class _StubEmbedder:
    def embed(self, texts):
        for text in texts:
            yield [float(text.count("a")) + 1.0, float(text.count("b")) + 1.0,
                   float(len(text) % 5) + 1.0, 1.0]


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def _setup(tmp_path, **over):
    config.rag.enabled = True
    config.rag.db_path = str(tmp_path / "rag.db")
    config.rag.model = "stub-model"
    config.rag.allow_download = False
    config.rag.sha256 = ""
    config.rag.max_chunks = 50000
    config.rag.parent_child = False
    for key, value in over.items():
        setattr(config.rag, key, value)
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


def _docs(prefix: str, count: int, partition: str = TARGET, source: str = "cases"):
    return [{"source": source, "seq": i, "text": f"{prefix} document {i}",
             "meta": {"case_id": "case_1"}, "partition": partition}
            for i in range(count)]


def _rows_in_db(source: str = "cases"):
    with sqlite3.connect(config.rag.db_path) as conn:
        return conn.execute("SELECT id, text, partition FROM chunks WHERE source = ? "
                            "ORDER BY id", (source,)).fetchall()


async def _seed(prefix: str = "old", count: int = 3, partition: str = TARGET,
                source: str = "cases"):
    inserted, status = await rag_store.add_documents(_docs(prefix, count, partition, source))
    assert status is None and inserted == count, (inserted, status)


# Embedding happens before anything is deleted

def test_every_document_is_embedded_before_the_first_delete(tmp_path, monkeypatch):
    _setup(tmp_path)
    _run(_seed())
    before = _rows_in_db()
    assert len(before) == 3

    seen_row_counts = []
    real_embed = rag_store.embed_texts

    async def spy_embed(texts, **kwargs):
        seen_row_counts.append(len(_rows_in_db()))
        return await real_embed(texts, **kwargs)

    monkeypatch.setattr(rag_store, "embed_texts", spy_embed)
    _run(rag_store.replace_source_documents(
        "cases", _docs("new", 4), allowed_partitions={TARGET, "default"}))

    assert seen_row_counts == [3], (
        "the delete had already run when the embedder was called")
    assert len(_rows_in_db()) == 4


def test_an_unavailable_embedder_preserves_the_existing_source(tmp_path, monkeypatch):
    _setup(tmp_path)
    _run(_seed())
    before = _rows_in_db()

    async def dead_embedder(texts, **kwargs):
        return None, "unavailable: stub offline"

    monkeypatch.setattr(rag_store, "embed_texts", dead_embedder)

    with pytest.raises(rag_store.SourceReplacementError, match="nothing was deleted"):
        _run(rag_store.replace_source_documents(
            "cases", _docs("new", 2), allowed_partitions={TARGET, "default"}))

    assert _rows_in_db() == before


# Failures inside the transaction

def test_an_insert_failure_rolls_back_and_keeps_the_previous_rows(tmp_path, monkeypatch):
    """The delete is uncommitted when the insert fails, so the rollback restores it."""
    _setup(tmp_path)
    _run(_seed())
    before = _rows_in_db()

    monkeypatch.setattr(rag_store, "_INSERT_SQL",
                        "INSERT INTO no_such_table VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)")

    with pytest.raises(sqlite3.Error):
        _run(rag_store.replace_source_documents(
            "cases", _docs("new", 2), allowed_partitions={TARGET, "default"}))

    assert _rows_in_db() == before, "the rollback did not restore the deleted rows"


def test_a_cap_rejection_preserves_the_previous_rows(tmp_path):
    _setup(tmp_path, max_chunks=4)
    _run(_seed(prefix="old", count=3))
    before = _rows_in_db()

    # 3 existing - 3 replaced + 5 new = 5 > 4
    with pytest.raises(rag_store.SourceReplacementError, match="MAX_CHUNKS"):
        _run(rag_store.replace_source_documents(
            "cases", _docs("new", 5), allowed_partitions={TARGET, "default"}))

    assert _rows_in_db() == before


def test_a_cap_rejection_counts_the_room_the_delete_would_free(tmp_path):
    """Replacing 3 rows with 3 more must fit even at a cap of 3, because the delete
    frees the space in the same transaction."""
    _setup(tmp_path, max_chunks=3)
    _run(_seed(count=3))

    inserted, deleted = _run(rag_store.replace_source_documents(
        "cases", _docs("new", 3), allowed_partitions={TARGET, "default"}))

    assert (inserted, deleted) == (3, 3)
    assert len(_rows_in_db()) == 3


# The partition guard

def test_an_unexpected_partition_refuses_before_deleting(tmp_path):
    _setup(tmp_path)
    _run(_seed())
    _run(_seed(prefix="foreign", count=1, partition="another-tenant"))
    before = sorted(_rows_in_db())

    with pytest.raises(rag_store.SourceReplacementError, match="outside"):
        _run(rag_store.replace_source_documents(
            "cases", _docs("new", 2), allowed_partitions={TARGET, "default"}))

    assert sorted(_rows_in_db()) == before, "a foreign partition was deleted"


def test_the_legacy_bucket_is_accepted_when_named(tmp_path):
    _setup(tmp_path)
    _run(_seed(prefix="legacy", count=2, partition="default"))

    inserted, deleted = _run(rag_store.replace_source_documents(
        "cases", _docs("new", 2), allowed_partitions={TARGET, "default"}))

    assert (inserted, deleted) == (2, 2)
    assert {row[2] for row in _rows_in_db()} == {TARGET}, (
        "the legacy rows must be replaced, not left beside the new ones")


def test_a_single_but_wrong_partition_is_still_refused(tmp_path):
    """One partition is not proof it is the right one: the value is compared."""
    _setup(tmp_path)
    _run(_seed(count=2, partition="some-other-tenant"))
    before = sorted(_rows_in_db())

    with pytest.raises(rag_store.SourceReplacementError, match="outside"):
        _run(rag_store.replace_source_documents(
            "cases", _docs("new", 2), allowed_partitions={TARGET, "default"}))

    assert sorted(_rows_in_db()) == before


# Success, isolation from other sources, and repeatability

def test_a_successful_replacement_leaves_exactly_the_new_rows(tmp_path):
    _setup(tmp_path)
    _run(_seed(prefix="old", count=3))
    _run(_seed(prefix="keep", count=2, source="ir_playbooks"))

    inserted, deleted = _run(rag_store.replace_source_documents(
        "cases", _docs("new", 4), allowed_partitions={TARGET, "default"}))

    assert (inserted, deleted) == (4, 3)
    texts = [row[1] for row in _rows_in_db()]
    assert sorted(texts) == sorted(f"new document {i}" for i in range(4))
    assert not any("old document" in text for text in texts)


def test_other_sources_are_untouched(tmp_path):
    _setup(tmp_path)
    _run(_seed())
    _run(_seed(prefix="keep", count=2, source="ir_playbooks"))
    playbooks_before = _rows_in_db("ir_playbooks")

    _run(rag_store.replace_source_documents(
        "cases", _docs("new", 1), allowed_partitions={TARGET, "default"}))

    assert _rows_in_db("ir_playbooks") == playbooks_before


def _parent_child_docs(body: str) -> list[dict]:
    """One parent carrying the whole body, plus its fixed-width children."""
    chunks = [body[i:i + 60] for i in range(0, len(body), 60)]
    docs = [{"source": "cases", "seq": 0, "text": body, "meta": {"case_id": "case_1"},
             "doc_key": "case_1", "is_parent": True, "partition": TARGET}]
    docs += [{"source": "cases", "seq": i, "text": chunk,
              "meta": {"case_id": "case_1"}, "doc_key": "case_1",
              "partition": TARGET} for i, chunk in enumerate(chunks)]
    return docs


def test_parent_and_child_rows_are_replaced_together(tmp_path):
    """A replacement must not leave an orphaned parent pointing at children that the
    delete removed, which is the failure mode a per-row write would introduce."""
    _setup(tmp_path, parent_child=True)
    old_body = "alpha sentence. " * 8
    new_body = "beta sentence. " * 8

    inserted, status = _run(rag_store.add_documents(_parent_child_docs(old_body)))
    assert status is None and inserted == len(_parent_child_docs(old_body))

    _run(rag_store.replace_source_documents(
        "cases", _parent_child_docs(new_body), allowed_partitions={TARGET, "default"}))

    with sqlite3.connect(config.rag.db_path) as conn:
        parents = conn.execute(
            "SELECT COUNT(*) FROM chunks WHERE is_parent = 1").fetchone()[0]
        children = conn.execute(
            "SELECT COUNT(*) FROM chunks WHERE is_parent = 0").fetchone()[0]
        orphan_parents = conn.execute(
            "SELECT COUNT(*) FROM chunks WHERE is_parent = 0 AND parent_id <> '' "
            "AND parent_id NOT IN (SELECT id FROM chunks WHERE is_parent = 1)"
        ).fetchone()[0]
    assert parents == 1
    assert children == len(_parent_child_docs(new_body)) - 1
    assert orphan_parents == 0
    assert all("beta" in row[1] for row in _rows_in_db()), "old text survived"


def test_repeated_replacement_is_idempotent(tmp_path):
    _setup(tmp_path)
    _run(_seed())

    _run(rag_store.replace_source_documents(
        "cases", _docs("new", 3), allowed_partitions={TARGET, "default"}))
    first = _rows_in_db()
    _run(rag_store.replace_source_documents(
        "cases", _docs("new", 3), allowed_partitions={TARGET, "default"}))
    second = _rows_in_db()

    assert first == second


def test_a_concurrent_reader_sees_the_previous_rows_until_the_commit(tmp_path, monkeypatch):
    """Same sequence the replacement uses: the delete is invisible to another
    connection until the transaction commits."""
    _setup(tmp_path)
    _run(_seed())
    observed: dict = {}

    real_connect = sqlite3.connect

    class _SpyConnection(sqlite3.Connection):
        def executemany(self, sql, seq):
            # A separate connection, opened while this transaction is still open.
            with contextlib.closing(real_connect(config.rag.db_path)) as other:
                observed["during_insert"] = other.execute(
                    "SELECT COUNT(*) FROM chunks WHERE source = 'cases'").fetchone()[0]
            return super().executemany(sql, seq)

    def spy_connect(path, *args, **kwargs):
        kwargs.setdefault("factory", _SpyConnection)
        return real_connect(path, *args, **kwargs)

    monkeypatch.setattr(rag_store.sqlite3, "connect", spy_connect)

    _run(rag_store.replace_source_documents(
        "cases", _docs("new", 4), allowed_partitions={TARGET, "default"}))

    assert observed["during_insert"] == 3, (
        "a reader saw the uncommitted delete; the replacement is not isolated")
    assert len(_rows_in_db()) == 4


# Cache correctness: WAL, invalidation, and an in-flight load

def test_the_main_database_mtime_is_not_a_reliable_commit_signal(tmp_path):
    """A commit only reaches the database file when the last connection closes and
    checkpoints the WAL. Hold another connection open and the commit lands in the
    sidecar alone, which is the case a key built from the main file would miss."""
    _setup(tmp_path)
    _run(_seed(count=1))
    path = config.rag.db_path

    holder = sqlite3.connect(path)
    try:
        holder.execute("PRAGMA journal_mode=WAL")
        db_before = os.stat(path).st_mtime_ns
        wal_before = os.stat(path + "-wal").st_mtime_ns
        fingerprint_before = rag_store._db_fingerprint(path)

        _run(_seed(prefix="more", count=1))

        db_after = os.stat(path).st_mtime_ns
        wal_after = os.stat(path + "-wal").st_mtime_ns
        fingerprint_after = rag_store._db_fingerprint(path)
    finally:
        holder.close()

    assert db_before == db_after, (
        "the database file moved, so this test is not exercising the unreliable case")
    assert wal_after != wal_before, "the sidecar carries the commit"
    assert fingerprint_after != fingerprint_before, (
        "the fingerprint must notice a commit the database file does not")


def test_the_cache_fingerprint_moves_on_a_wal_commit(tmp_path):
    _setup(tmp_path)
    _run(_seed(count=1))
    path = config.rag.db_path
    before = rag_store._db_fingerprint(path)

    _run(_seed(prefix="more", count=1))

    assert rag_store._db_fingerprint(path) != before


def test_an_incremental_ingest_invalidates_the_cached_matrix(tmp_path):
    """add_documents never clears the cache explicitly, so the key has to notice."""
    _setup(tmp_path)
    _run(_seed("old", 1))

    first, _ = _run(rag_store.query("document", sources=["cases"],
                                    partitions=[TARGET]))
    assert len(first) == 1

    _run(_seed("extra", 1))

    second, _ = _run(rag_store.query("document", sources=["cases"],
                                     partitions=[TARGET]))
    assert len(second) == 2, "the second query served the pre-ingest matrix"


def test_a_commit_that_never_checkpoints_still_invalidates_the_cache(tmp_path):
    """The path with no explicit clear: add_documents writes and returns. Hold a
    connection open so the WAL is never checkpointed, and the database file's mtime
    stays put. Only a key that includes the sidecar notices the new rows."""
    _setup(tmp_path)
    _run(_seed("old", 1))
    first, _ = _run(rag_store.query("document", sources=["cases"], partitions=[TARGET]))
    assert len(first) == 1

    path = config.rag.db_path
    holder = sqlite3.connect(path)
    try:
        holder.execute("PRAGMA journal_mode=WAL")
        mtime_before = os.stat(path).st_mtime_ns
        _run(_seed(prefix="extra", count=1))
        assert os.stat(path).st_mtime_ns == mtime_before, (
            "the database file moved, so the cache would have been invalidated "
            "anyway and this test would prove nothing")
        second, _ = _run(rag_store.query("document", sources=["cases"],
                                        partitions=[TARGET]))
    finally:
        holder.close()

    assert len(second) == 2, "the cached matrix survived a commit it could not see"


def test_an_in_flight_load_cannot_republish_a_stale_matrix(tmp_path, monkeypatch):
    """The sequence that matters: a load starts on the old dataset, the replacement
    commits and invalidates, the load then publishes what it already read, and the
    next query must still see the committed dataset.

    The load holds the cache lock while it pauses, so the replacement's invalidation
    waits for it. That ordering is the guarantee under test.
    """
    import threading

    _setup(tmp_path)
    _run(_seed("old", 2))
    rag_store.clear_matrix_cache()

    loading = threading.Event()
    committed = threading.Event()
    real_connect = rag_store._connect
    real_clear = rag_store.clear_matrix_cache
    paused = {"done": False}

    class _Cursor:
        def __init__(self, rows):
            self._rows = rows

        def fetchall(self):
            return self._rows

        def __iter__(self):
            return iter(self._rows)

    class _PausedConnection:
        """Pauses the matrix SELECT in flight, after its rows are materialised."""

        def __init__(self, inner):
            self._inner = inner

        def execute(self, sql, args=()):
            rows = self._inner.execute(sql, args).fetchall()
            if sql.lstrip().startswith("SELECT id, source") and not paused["done"]:
                paused["done"] = True
                loading.set()
                assert committed.wait(timeout=15), "the replacement never committed"
            return _Cursor(rows)

        def __getattr__(self, name):
            return getattr(self._inner, name)

    monkeypatch.setattr(rag_store, "_connect",
                        lambda *a, **kw: _PausedConnection(real_connect(*a, **kw)))

    def signalling_clear():
        # Called after the replacement committed. Signal, then do the real clear,
        # which blocks until the in-flight load releases the lock.
        committed.set()
        real_clear()

    monkeypatch.setattr(rag_store, "clear_matrix_cache", signalling_clear)

    def replace():
        assert loading.wait(timeout=15)
        _run(rag_store.replace_source_documents(
            "cases", _docs("new", 3), allowed_partitions={TARGET, "default"}))

    worker = threading.Thread(target=replace, daemon=True)
    worker.start()
    stale, _ = _run(rag_store.query("alpha", sources=["cases"], partitions=[TARGET],
                                    case_ids=["case_1"]))
    worker.join(timeout=30)

    assert not worker.is_alive(), "the replacement thread did not finish"
    assert paused["done"], "the in-flight load never paused, so the race was not staged"
    assert [hit["text"] for hit in stale] == ["old document 0", "old document 1"]

    monkeypatch.setattr(rag_store, "_connect", real_connect)
    fresh, _ = _run(rag_store.query("alpha", sources=["cases"], partitions=[TARGET],
                                    case_ids=["case_1"]))

    assert len(fresh) == 3
    assert all("new document" in hit["text"] for hit in fresh)
