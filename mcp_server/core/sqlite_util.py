"""SQLite helpers shared by the per-file stores.

© NAuliajati - TangerangKota-CSIRT
"""
from __future__ import annotations

import sqlite3
import time

_LOCKED_CODES = (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)


def enable_wal(conn: sqlite3.Connection, budget_ms: int = 5000) -> None:
    """Switch the file to WAL, retrying while a concurrent opener holds it.

    ``PRAGMA journal_mode=WAL`` takes an EXCLUSIVE lock and answers SQLITE_BUSY at
    once: the busy handler is not consulted, so busy_timeout cannot cover it. Retries
    are bounded by ``budget_ms`` and limited to SQLITE_BUSY/SQLITE_LOCKED. Must run
    outside a transaction, where the switch raises a different error.
    """
    if _journal_mode(conn) == "wal":
        return
    deadline = time.monotonic() + max(0, budget_ms) / 1000.0
    delay = 0.01
    while True:
        mode = ""
        try:
            mode = str(conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]).lower()
        except sqlite3.OperationalError as exc:
            # Any other error, and the original object, must reach the caller.
            if not _is_lock_error(exc) or time.monotonic() >= deadline:
                raise
        if mode == "wal":
            return
        if time.monotonic() >= deadline:
            # The pragma returns the unchanged mode instead of raising, so this is a failure.
            raise sqlite3.OperationalError(
                f"journal_mode is {mode or 'unchanged'} after {budget_ms} ms")
        time.sleep(delay)
        delay = min(delay * 2, 0.1)


def _is_lock_error(exc: sqlite3.OperationalError) -> bool:
    """True for SQLITE_BUSY/SQLITE_LOCKED, with or without extended result codes."""
    name = getattr(exc, "sqlite_errorname", None)
    if name in ("SQLITE_BUSY", "SQLITE_LOCKED"):
        return True
    code = getattr(exc, "sqlite_errorcode", None)
    return code is not None and (code & 0xFF) in _LOCKED_CODES


def _journal_mode(conn: sqlite3.Connection) -> str:
    return str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
