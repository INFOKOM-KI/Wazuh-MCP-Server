#!/usr/bin/env python3
"""The WAL switch bypasses busy_timeout, so enable_wal retries it.

© NAuliajati - TangerangKota-CSIRT
A brief lock must not fail the switch; a lock that never clears must raise at the budget.
"""
from __future__ import annotations

import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import sqlite3
import subprocess
import sys
import tempfile
import time

import pytest

from mcp_server.core.sqlite_util import enable_wal

_HOLDER = """
import sqlite3, sys, time
conn = sqlite3.connect(sys.argv[1], timeout=30)
if sys.argv[3] == "rollback":
    conn.execute("PRAGMA journal_mode=DELETE")
conn.execute("CREATE TABLE IF NOT EXISTS t(x)")
conn.commit()
conn.execute("BEGIN IMMEDIATE")
conn.execute("INSERT INTO t VALUES (1)")
print("locked", flush=True)
time.sleep(float(sys.argv[2]))
conn.rollback()
conn.close()
"""


def _hold_lock(path: str, seconds: float, mode: str = "rollback") -> subprocess.Popen:
    """Hold a write transaction from another process until it releases on its own.

    ``mode="keep"`` leaves the journal mode alone, so a WAL file stays WAL.
    """
    holder = subprocess.Popen([sys.executable, "-c", _HOLDER, path, str(seconds), mode],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert holder.stdout.readline().strip() == "locked", holder.stderr.read()
    return holder


def _fresh_rollback_db() -> str:
    directory = tempfile.mkdtemp(prefix="wal-retry-")
    path = os.path.join(directory, "state.db")
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.execute("CREATE TABLE IF NOT EXISTS t(x)")
    conn.commit()
    conn.close()
    return path


def test_switch_waits_out_a_held_write_lock():
    path = _fresh_rollback_db()
    holder = _hold_lock(path, 0.5)
    conn = sqlite3.connect(path, timeout=1.0)
    try:
        started = time.monotonic()
        enable_wal(conn, budget_ms=5000)
        elapsed = time.monotonic() - started
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert elapsed >= 0.3, "the switch cannot have succeeded while the lock was held"
    finally:
        conn.close()
        holder.wait(10)


def test_switch_raises_when_the_budget_runs_out():
    path = _fresh_rollback_db()
    holder = _hold_lock(path, 2.0)
    conn = sqlite3.connect(path, timeout=1.0)
    try:
        started = time.monotonic()
        with pytest.raises(sqlite3.OperationalError) as caught:
            enable_wal(conn, budget_ms=200)
        elapsed = time.monotonic() - started
        assert getattr(caught.value, "sqlite_errorname", "") == "SQLITE_BUSY"
        assert elapsed < 1.5, "a bounded retry must give up near its budget"
    finally:
        conn.close()
        holder.wait(10)


def test_already_wal_takes_no_lock_even_while_a_writer_holds_one():
    """Steady state: every connection after the first must cost one read, not a switch."""
    path = _fresh_rollback_db()
    first = sqlite3.connect(path, timeout=5.0)
    try:
        enable_wal(first, budget_ms=5000)
    finally:
        first.close()
    holder = _hold_lock(path, 1.0, mode="keep")
    conn = sqlite3.connect(path, timeout=1.0)
    try:
        started = time.monotonic()
        enable_wal(conn, budget_ms=200)
        assert time.monotonic() - started < 0.2, "an already-WAL file must not retry"
    finally:
        conn.close()
        holder.wait(10)
