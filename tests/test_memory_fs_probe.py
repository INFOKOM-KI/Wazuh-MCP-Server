#!/usr/bin/env python3
"""Startup filesystem readiness for the memory store, and its non-destructiveness.

The contract this file pins:

- A missing parent is created ``0700`` and a new database ``0600``. That is the only
  case in which the server creates anything.
- An existing database is never chmodded, chowned, replaced, initialized, checkpointed
  or deleted. Every unsafe state is a startup ``ConfigurationError`` naming the fix.
- A ``-wal`` / ``-shm`` pair is left exactly as found; the check only reads.
- The writability probe uses a uniquely named temporary file that is always removed.

Every assertion runs on ``tmp_path`` fixtures: no test opens a database it did not
create, and no test relies on a database shipped with the repository.

Run: pytest tests/test_memory_fs_probe.py -q
"""
from __future__ import annotations
import hashlib
import os
import pathlib
import sqlite3
import stat

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import pytest

from mcp_server.core.config import MemoryConfig
from mcp_server.core.exceptions import ConfigurationError

SQLITE_MAGIC = b"SQLite format 3\x00"


def _store(path: pathlib.Path, *, mode: int | None = 0o600) -> pathlib.Path:
    """A small real database, created here and only here."""
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t (v TEXT)")
    conn.execute("INSERT INTO t VALUES ('kept')")
    conn.commit()
    conn.close()
    if mode is not None:
        os.chmod(path, mode)
    return path


def _fingerprint(path: pathlib.Path) -> tuple[int, int, int, str]:
    st = path.stat()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return stat.S_IMODE(st.st_mode), st.st_size, st.st_mtime_ns, digest


def _probe_files(directory: pathlib.Path) -> list[str]:
    return [p.name for p in directory.iterdir() if p.name.startswith(".blue-team-mem-probe")]


# The disabled store touches nothing

def test_a_disabled_unconfigured_store_is_a_noop(tmp_path):
    MemoryConfig().filesystem_check()
    assert list(tmp_path.iterdir()) == []


def test_a_configured_but_disabled_store_is_not_created(tmp_path):
    """Validation of a path must not provision a store nobody switched on."""
    target = tmp_path / "nested" / "memory.db"
    MemoryConfig(db_path=str(target)).filesystem_check()
    assert not target.exists()
    assert not target.parent.exists()


# New deployments: the server creates, with the documented modes

def test_new_parent_is_created_0700_and_database_0600(tmp_path):
    target = tmp_path / "a" / "b" / "memory.db"

    MemoryConfig(enabled=True, db_path=str(target)).filesystem_check()

    assert target.exists()
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(target.parent.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert target.read_bytes()[:16] == SQLITE_MAGIC


def test_existing_parent_mode_is_left_alone(tmp_path):
    parent = tmp_path / "shared"
    parent.mkdir(mode=0o755)
    os.chmod(parent, 0o755)
    target = parent / "memory.db"

    MemoryConfig(memo_enabled=True, db_path=str(target),
                 data_namespace="ns").filesystem_check()

    assert stat.S_IMODE(parent.stat().st_mode) == 0o755, "an existing directory was re-moded"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_the_writability_probe_leaves_nothing_behind(tmp_path):
    parent = tmp_path / "store"
    parent.mkdir(mode=0o700)
    _store(parent / "memory.db")

    MemoryConfig(enabled=True, db_path=str(parent / "memory.db")).filesystem_check()

    assert _probe_files(parent) == []


# Existing deployments: detect and report, never mutate

def test_a_valid_existing_database_is_read_without_touching_it(tmp_path):
    db = _store(tmp_path / "memory.db")
    before = _fingerprint(db)

    MemoryConfig(enabled=True, memo_enabled=True, db_path=str(db),
                 data_namespace="ns").filesystem_check()

    assert _fingerprint(db) == before, "the readiness check modified a healthy database"


def test_group_or_world_readable_database_is_refused_without_a_chmod(tmp_path):
    db = _store(tmp_path / "memory.db", mode=0o644)

    with pytest.raises(ConfigurationError, match="chmod 600"):
        MemoryConfig(enabled=True, db_path=str(db)).filesystem_check()

    assert stat.S_IMODE(db.stat().st_mode) == 0o644, "the check must not fix the mode itself"


def test_a_foreign_owned_database_is_refused(tmp_path):
    if os.geteuid() != 0:
        pytest.skip("needs root to create a file owned by another uid")
    db = _store(tmp_path / "memory.db")
    os.chown(db, 65534, 65534)
    try:
        with pytest.raises(ConfigurationError, match="owned by"):
            MemoryConfig(enabled=True, db_path=str(db)).filesystem_check()
    finally:
        os.chown(db, os.geteuid(), os.getegid())


def test_a_zero_byte_file_is_refused_rather_than_initialised(tmp_path):
    db = tmp_path / "memory.db"
    db.write_bytes(b"")

    with pytest.raises(ConfigurationError, match="0 bytes"):
        MemoryConfig(enabled=True, db_path=str(db)).filesystem_check()

    assert db.stat().st_size == 0, "a stray empty file was turned into a database"


def test_a_non_sqlite_file_is_refused(tmp_path):
    db = tmp_path / "memory.db"
    db.write_bytes(b"investigation notes, not a database")
    os.chmod(db, 0o600)  # isolate the header check from the mode check

    with pytest.raises(ConfigurationError, match="not a SQLite database"):
        MemoryConfig(enabled=True, db_path=str(db)).filesystem_check()

    assert db.read_bytes() == b"investigation notes, not a database"


def test_a_directory_at_the_database_path_is_refused(tmp_path):
    target = tmp_path / "memory.db"
    target.mkdir()

    with pytest.raises(ConfigurationError, match="directory"):
        MemoryConfig(enabled=True, db_path=str(target)).filesystem_check()


def test_a_symlinked_database_path_is_refused(tmp_path):
    real = _store(tmp_path / "real.db")
    link = tmp_path / "memory.db"
    link.symlink_to(real)

    with pytest.raises(ConfigurationError, match="symlink"):
        MemoryConfig(enabled=True, db_path=str(link)).filesystem_check()


# WAL: read around it, never checkpoint it

def test_a_live_wal_pair_is_preserved_and_the_check_still_passes(tmp_path):
    db = tmp_path / "memory.db"
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA journal_mode=wal")
    conn.execute("CREATE TABLE t (v TEXT)")
    conn.execute("INSERT INTO t VALUES ('live')")
    conn.commit()
    os.chmod(db, 0o600)
    wal = pathlib.Path(str(db) + "-wal")
    shm = pathlib.Path(str(db) + "-shm")
    assert wal.exists() and shm.exists(), "fixture did not establish a WAL pair"
    before = {p: _fingerprint(p) for p in (db, wal, shm)}
    listing = sorted(os.listdir(tmp_path))

    try:
        MemoryConfig(enabled=True, db_path=str(db)).filesystem_check()

        assert {p: _fingerprint(p) for p in (db, wal, shm)} == before, (
            "the readiness check modified the database or one of its WAL sidecars")
        assert sorted(os.listdir(tmp_path)) == listing, (
            "the readiness check created or removed a file beside the database")
    finally:
        conn.close()


def test_a_wal_database_without_sidecars_gains_none(tmp_path):
    """A WAL-mode database whose sidecars are gone must not get them back.

    SQLite creates ``-wal``/``-shm`` on the first connection to a WAL database, so a
    naive read-only check leaves two new files behind. The check opens immutably and
    creates nothing.
    """
    db = tmp_path / "memory.db"
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA journal_mode=wal")
    conn.execute("CREATE TABLE t (v TEXT)")
    conn.commit()
    conn.close()
    os.chmod(db, 0o600)
    wal = pathlib.Path(str(db) + "-wal")
    shm = pathlib.Path(str(db) + "-shm")
    assert not wal.exists() and not shm.exists(), "fixture still holds WAL sidecars"
    before = _fingerprint(db)
    listing = sorted(os.listdir(tmp_path))

    MemoryConfig(enabled=True, db_path=str(db)).filesystem_check()

    assert not wal.exists(), "the readiness check created a -wal file"
    assert not shm.exists(), "the readiness check created a -shm file"
    assert _fingerprint(db) == before
    assert sorted(os.listdir(tmp_path)) == listing


def test_an_unreadable_directory_is_refused_with_an_actionable_message(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root bypasses directory permissions")
    parent = tmp_path / "locked"
    parent.mkdir(mode=0o500)
    try:
        with pytest.raises(ConfigurationError, match="not writable"):
            MemoryConfig(enabled=True, db_path=str(parent / "memory.db")).filesystem_check()
    finally:
        os.chmod(parent, 0o700)
