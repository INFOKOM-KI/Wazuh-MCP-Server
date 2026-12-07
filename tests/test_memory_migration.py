#!/usr/bin/env python3
"""Upgrading a result-memory file written by an earlier Step 1 build.

Two changes need a migration: the trigger bodies, and the ``memref`` constraint.
SQLite cannot add NOT NULL to an existing column, so that one is a table rebuild
with the rows copied across. The version decision is read *after* the write lock is
taken, so two processes starting against the same outdated file cannot both migrate.
"""
from __future__ import annotations
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import json
import pathlib
import sqlite3
import subprocess
import sys

import pytest

from mcp_server.core import memory_store
from mcp_server.core.config import config

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
EXPECTED_TRIGGERS = {"memory_ref_insert_starts_unsuperseded",
                     "memory_ref_no_self_supersede",
                     "memory_ref_supersede_target_exists",
                     "memory_ref_supersede_same_memo",
                     "memory_ref_supersede_strictly_newer",
                     "memory_ref_superseded_is_terminal",
                     "memory_ref_is_immutable",
                     "analysis_insert_starts_unsuperseded",
                     "analysis_superseded_is_terminal",
                     "analysis_superseded_target_exists",
                     "analysis_superseded_same_family",
                     "analysis_superseded_strictly_newer",
                     "analysis_single_root",
                     "analysis_revision_of_valid",
                     "analysis_revision_links_parent",
                     "analysis_revision_agrees",
                     "analysis_payload_partition",
                     "analysis_is_immutable",
                     "evidence_ref_is_append_only",
                     "evidence_ref_requires_owner",
                     "evidence_ref_delete_requires_purge"}

# The v2 shape: memref nullable, five triggers, no same-memo check.
_V2_DDL = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE memory_ref (
    memref                 TEXT PRIMARY KEY,
    snapshot_id            TEXT NOT NULL,
    memo_key               TEXT NOT NULL,
    payload_id             TEXT NOT NULL,
    security_partition     TEXT NOT NULL,
    policy_fingerprint     TEXT NOT NULL,
    created_gen            INTEGER NOT NULL UNIQUE,
    evidence_manifest_hash TEXT NOT NULL,
    manifest_state         TEXT NOT NULL,
    window_start           TEXT NOT NULL DEFAULT '',
    window_end             TEXT NOT NULL DEFAULT '',
    cursor_hash            TEXT NOT NULL DEFAULT '',
    records_total          INTEGER,
    records_returned       INTEGER,
    retention_class        TEXT NOT NULL DEFAULT 'memo',
    created_at             TEXT NOT NULL,
    expires_at             TEXT NOT NULL,
    superseded_by          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_memory_ref_key ON memory_ref (memo_key);
INSERT INTO meta(key, value) VALUES ('schema_version', '2');
"""


def build_v2_database(path: str) -> tuple[str, str]:
    """A file with the old table, two snapshots and one supersession edge."""
    first, second = "mem:oldsnapshot000000000000aa", "mem:oldsnapshot000000000000bb"
    rows = [(first, 1, second), (second, 2, "")]
    with sqlite3.connect(path) as conn:
        conn.executescript(_V2_DDL)
        for memref, gen, superseded in rows:
            conn.execute(
                "INSERT INTO memory_ref(memref, snapshot_id, memo_key, payload_id, "
                "security_partition, policy_fingerprint, created_gen, "
                "evidence_manifest_hash, manifest_state, created_at, expires_at, "
                "superseded_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (memref, "s" * 64, "k" * 64, "p", "sp", "pf", gen, "m" * 64, "empty",
                 "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z", superseded))
    return first, second


@pytest.fixture
def db_path(tmp_path):
    saved = {field: getattr(config.memory, field) for field in
             ("enabled", "db_path", "memo_enabled", "data_namespace", "tenant_id")}
    path = str(tmp_path / "old.db")
    config.memory.enabled = True
    config.memory.db_path = path
    config.memory.memo_enabled = True
    config.memory.data_namespace = "test-namespace"
    config.memory.tenant_id = "default"
    memory_store.reset_result_schema_cache(path)
    yield path
    memory_store.reset_result_schema_cache(path)
    for field, value in saved.items():
        setattr(config.memory, field, value)


def _inspect(path: str) -> dict:
    with sqlite3.connect(path) as conn:
        meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
        columns = {row[1]: row for row in conn.execute("PRAGMA table_info(memory_ref)")}
        triggers = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger'")}
        indexes = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'memory_ref'")}
        rows = conn.execute(
            "SELECT memref, created_gen, superseded_by FROM memory_ref ORDER BY created_gen"
        ).fetchall()
    return {"meta": meta, "columns": columns, "triggers": triggers,
            "indexes": indexes, "rows": rows}


def test_an_old_file_is_upgraded_without_losing_rows(db_path):
    first, second = build_v2_database(db_path)

    memory_store.result_memory_stats()  # opens the file, which runs the migration
    state = _inspect(db_path)

    assert state["meta"]["schema_version"] == "11"
    assert state["meta"]["migration_count"] == "1"
    assert state["columns"]["memref"][3] == 1, "memref must now be NOT NULL"
    assert state["triggers"] == EXPECTED_TRIGGERS
    assert "idx_memory_ref_key" in state["indexes"]
    assert state["rows"] == [(first, 1, second), (second, 2, "")], "data was not preserved"


def test_the_upgraded_file_rejects_a_null_memref(db_path):
    build_v2_database(db_path)
    memory_store.result_memory_stats()

    with sqlite3.connect(db_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="NOT NULL"):
            conn.execute(
                "INSERT INTO memory_ref(memref, snapshot_id, memo_key, payload_id, "
                "security_partition, policy_fingerprint, created_gen, "
                "evidence_manifest_hash, manifest_state, created_at, expires_at) "
                "VALUES(NULL,'s','k','p','sp','pf',99,'m','empty','t','t')")


def test_reopening_an_up_to_date_file_does_not_migrate_again(db_path):
    build_v2_database(db_path)
    memory_store.result_memory_stats()

    memory_store.reset_result_schema_cache(db_path)
    memory_store.result_memory_stats()

    assert _inspect(db_path)["meta"]["migration_count"] == "1"


_MIGRATE_WORKER = r'''
import json, os, sys
os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

from mcp_server.core.config import config
config.memory.enabled = True
config.memory.db_path = sys.argv[1]
config.memory.memo_enabled = True
config.memory.data_namespace = "test-namespace"
config.memory.memo_db_busy_ms = 20000

from mcp_server.core import memory_store
try:
    memory_store.result_memory_stats()
    print(json.dumps({"ok": True}))
except Exception as exc:
    print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}))
'''


def test_two_processes_racing_on_an_old_file_migrate_once(db_path):
    first, second = build_v2_database(db_path)

    processes = [
        subprocess.Popen([sys.executable, "-c", _MIGRATE_WORKER, db_path],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         cwd=str(REPO_ROOT))
        for _ in range(2)
    ]
    results = []
    for process in processes:
        stdout, stderr = process.communicate(timeout=180)
        line = [row for row in stdout.strip().splitlines() if row.startswith("{")]
        assert line, f"worker produced no result; stderr={stderr[-800:]}"
        results.append(json.loads(line[-1]))

    assert all(result["ok"] for result in results), results
    state = _inspect(db_path)
    assert state["meta"]["schema_version"] == "11"
    assert state["meta"]["migration_count"] == "1", "the loser repeated the migration"
    assert state["columns"]["memref"][3] == 1
    assert state["triggers"] == EXPECTED_TRIGGERS
    assert state["rows"] == [(first, 1, second), (second, 2, "")]


# The detector checks both constraints, not only NOT NULL

_COLUMNS = """memref TEXT NOT NULL PRIMARY KEY,
    snapshot_id TEXT NOT NULL, memo_key TEXT NOT NULL, payload_id TEXT NOT NULL,
    security_partition TEXT NOT NULL, policy_fingerprint TEXT NOT NULL,
    created_gen INTEGER NOT NULL UNIQUE, evidence_manifest_hash TEXT NOT NULL,
    manifest_state TEXT NOT NULL, window_start TEXT NOT NULL DEFAULT '',
    window_end TEXT NOT NULL DEFAULT '', cursor_hash TEXT NOT NULL DEFAULT '',
    records_total INTEGER, records_returned INTEGER,
    retention_class TEXT NOT NULL DEFAULT 'memo', created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL, superseded_by TEXT NOT NULL DEFAULT ''"""


def _build_not_null_without_check(path: str) -> str:
    """A file that has NOT NULL but no empty-string CHECK: one of the two
    requirements, which is the case PRAGMA alone cannot distinguish."""
    memref = "mem:onlynotnull000000000000"
    with sqlite3.connect(path) as conn:
        conn.executescript(f"""
            CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE memory_ref ({_COLUMNS});
            INSERT INTO meta(key, value) VALUES ('schema_version', '3');
            INSERT INTO memory_ref(memref, snapshot_id, memo_key, payload_id,
                security_partition, policy_fingerprint, created_gen,
                evidence_manifest_hash, manifest_state, created_at, expires_at)
            VALUES ('{memref}', 's', 'k', 'p', 'sp', 'pf', 1, 'm', 'empty', 't', 't');
        """)
    return memref


def test_a_table_without_the_check_constraint_is_rebuilt(db_path):
    memref = _build_not_null_without_check(db_path)

    memory_store.result_memory_stats()
    state = _inspect(db_path)

    assert state["meta"]["schema_version"] == "11"
    assert state["columns"]["memref"][3] == 1
    with sqlite3.connect(db_path) as conn:
        ddl = " ".join(conn.execute(
            "SELECT sql FROM sqlite_master WHERE name = 'memory_ref'").fetchone()[0].split())
    assert "CHECK (memref <> '')" in ddl
    assert any(row[0] == memref for row in state["rows"]), "the row was not preserved"

    with sqlite3.connect(db_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="NOT NULL"):
            conn.execute(
                "INSERT INTO memory_ref(memref, snapshot_id, memo_key, payload_id, "
                "security_partition, policy_fingerprint, created_gen, "
                "evidence_manifest_hash, manifest_state, created_at, expires_at) "
                "VALUES(NULL,'s','k','p','sp','pf',90,'m','empty','t','t')")
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            conn.execute(
                "INSERT INTO memory_ref(memref, snapshot_id, memo_key, payload_id, "
                "security_partition, policy_fingerprint, created_gen, "
                "evidence_manifest_hash, manifest_state, created_at, expires_at) "
                "VALUES('','s','k','p','sp','pf',91,'m','empty','t','t')")


def test_existing_edges_survive_the_rebuild(db_path):
    first, second = build_v2_database(db_path)

    memory_store.result_memory_stats()

    with sqlite3.connect(db_path) as conn:
        edge = conn.execute("SELECT superseded_by FROM memory_ref WHERE memref = ?",
                            (first,)).fetchone()[0]
    assert edge == second
