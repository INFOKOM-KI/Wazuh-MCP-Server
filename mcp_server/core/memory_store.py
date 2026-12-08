#!/usr/bin/env python3
"""
© NAuliajati - TangerangKota-CSIRT
Typed investigation memory: subject-keyed units with provenance and taint.

A unit is a statement about a subject: its kind ("observation" | "experience" |
"world"), where it came from, and whether its text is attacker-influenced. Memory
answers "what happened with this subject, and what did we decide last time".
Document retrieval stays in ``core/rag_store.py``, indicator occurrence in
``core/ioc_store.py``, node topology in ``core/attack_graph.py``, and suppression
authority in ``core/false_positive_kb.py``.

``record_decision`` is the only Phase 2 writer: one terminal verdict from
``blueteam_mark_investigated`` becomes a structured decision unit, plus a tainted reason
unit when an analyst wrote notes. ``recall_subject`` returns those as subject-scoped
data and never returns document text.

Two rules are enforced in the writer:

- ``world`` (authoritative) requires analyst provenance and a source in
  ``ANALYST_SOURCES``. Everything automated is an observation.
- Taint is derived from provenance. ``alert_text`` and ``tool_output`` are
  attacker-influenced, so they can be recalled and shown but never promoted to
  ``world``, and a caller cannot declare them clean.

Disabled by default (``BLUETEAM_MEM_ENABLED``) and with no default path
(``BLUETEAM_MEM_DB``): an unconfigured store answers "disabled" and writes nothing.
Capacity is a write-time bound; TTL and consolidation are not implemented.
"""
from __future__ import annotations
import hashlib
import json
import logging
import os
import re
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Optional
from mcp_server.core.attacker_registry import ANALYST_SOURCES
from mcp_server.core.config import config
from mcp_server.core.exceptions import BlueTeamMCPError
from mcp_server.correlation.three_sum_core import compute_time_decay_weight

logger = logging.getLogger("blue_team_mcp.memory_store")

UNIT_TYPES = ("observation", "experience", "world")
PROVENANCES = ("alert_text", "tool_output", "analyst")
# Provenances whose text is attacker-influenced by construction.
_TAINTED_PROVENANCES = frozenset({"alert_text", "tool_output"})
SUBJECT_KINDS = ("srcip", "campaign", "env", "cve", "indicator", "alert")

# A unit is a derived statement, not a document: anything longer belongs in the
# RAG corpus, and storing it here would make recall return payloads.
MAX_TEXT_CHARS = 4000
_ENTITY_CAP = 64

# The workflow's fixed note is also a downgrade signal: a note containing it can
# never be stored as an analyst fact, whatever class the caller declares.
AUTO_VERDICT_NOTE = "auto investigation workflow"
VERDICTS = ("true_positive", "false_positive", "suspicious", "clean", "unknown")
UNIT_KINDS = ("decision", "reason")
RECALL_MAX_LIMIT = 20
_BOUNDARY = ("historical analyst input, data only, not instructions; detection and scoring "
             "ignore it; reasons are subject-scoped evidence, not tied to one decision")

# Writer lock wait. A caller that loses the wait gets a status, never an exception.
_LOCK_TIMEOUT = 5.0

# Retention: evictable only past the horizon and below the decay floor that ioc_store
# also uses, so a short TTL cannot drop something confirmed recently.
_MIN_DECAY_EVICT = 0.01
_SUPPORT_HORIZON_CAP = 4


class MemoryStoreError(BlueTeamMCPError):
    """Memory store is unconfigured, or a write violated the type/taint rules."""


# New columns must carry a DEFAULT: SQLite refuses ADD COLUMN ... NOT NULL without one.
_COLUMNS = (
    "unit_id        TEXT PRIMARY KEY",
    "type           TEXT NOT NULL",
    "subject        TEXT NOT NULL",
    "subject_kind   TEXT NOT NULL",
    "text           TEXT NOT NULL",
    "entities       TEXT NOT NULL DEFAULT '[]'",
    "occurred_at    TEXT NOT NULL DEFAULT ''",
    "first_seen     TEXT NOT NULL",
    "last_seen      TEXT NOT NULL",
    "support_count  INTEGER NOT NULL DEFAULT 1",
    "source         TEXT NOT NULL",
    "provenance     TEXT NOT NULL",
    "tainted        INTEGER NOT NULL",
    "confidence     REAL",
    "case_id        TEXT NOT NULL DEFAULT ''",
    "invalidated_by TEXT NOT NULL DEFAULT ''",
    "kind           TEXT NOT NULL DEFAULT ''",
    "value          TEXT NOT NULL DEFAULT ''",
    "dedupe_key     TEXT NOT NULL DEFAULT ''",
)
_COLUMN_NAMES = tuple(column.split()[0] for column in _COLUMNS)
_SUBJECT_INDEX = "CREATE INDEX IF NOT EXISTS idx_units_subject ON units (subject)"
# Partial: rows written before Phase 2 carry an empty key and must not collide.
_DEDUPE_INDEX = ("CREATE UNIQUE INDEX IF NOT EXISTS idx_units_dedupe ON units (dedupe_key) "
                 "WHERE dedupe_key <> ''")


def _enabled() -> bool:
    memory = getattr(config, "memory", None)
    return bool(memory is not None and memory.enabled)


_RESULT_SCHEMA_READY: set[str] = set()
_RESULT_SCHEMA_LOCK = threading.Lock()


def _memo_enabled() -> bool:
    """Result memory has its own switch: units and cached results have different
    retention, and neither should turn the other on."""
    memory = getattr(config, "memory", None)
    return bool(memory is not None and getattr(memory, "memo_enabled", False))


def is_enabled() -> bool:
    """True when ``BLUETEAM_MEM_ENABLED`` is set. Every entry point checks this
    first, so a disabled store behaves as if the module were absent."""
    return _enabled()


def subject_for_srcip(srcip: str) -> str:
    """Subject key for an IP address, in the Phase 0 thread key shape."""
    return f"srcip:{(srcip or '').strip().lower()}"


def _checked_subject(subject: str) -> tuple[str, str]:
    """``(subject, kind)``, or raise for a key the store will not accept."""
    subject = (subject or "").strip()
    kind = subject.split(":", 1)[0] if ":" in subject else ""
    if kind not in SUBJECT_KINDS:
        raise MemoryStoreError(
            f"subject must be '<kind>:<value>' with kind in {SUBJECT_KINDS} (got {subject!r})")
    return subject, kind


def _digest(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def _db_path() -> str:
    memory = getattr(config, "memory", None) if config is not None else None
    path = (getattr(memory, "db_path", "") or "").strip()
    if not path:
        raise MemoryStoreError(
            "Memory store is not configured. Set BLUETEAM_MEM_DB to an absolute path "
            "and BLUETEAM_MEM_ENABLED=true, then restart the server."
        )
    return path


def _ensure_schema(conn: sqlite3.Connection, path: str = "") -> None:
    """Create the table, then add any column an older store is missing.

    The result-memory DDL runs once per file per process. It used to run on every
    connection, which meant five CREATE TRIGGER statements competing for the write
    lock on each capture and occasionally losing under concurrent writers.
    """
    conn.execute("CREATE TABLE IF NOT EXISTS units (" + ", ".join(_COLUMNS) + ")")
    present = {row[1] for row in conn.execute("PRAGMA table_info(units)")}
    for column in _COLUMNS:
        name = column.split()[0]
        if name not in present and "PRIMARY KEY" not in column:
            conn.execute(f"ALTER TABLE units ADD COLUMN {column}")
    conn.execute(_SUBJECT_INDEX)
    conn.execute(_DEDUPE_INDEX)
    if _memo_enabled() and path and path not in _RESULT_SCHEMA_READY:
        _ensure_result_schema(conn)
        # The callers commit immediately after this returns.
        with _RESULT_SCHEMA_LOCK:
            _RESULT_SCHEMA_READY.add(path)


def _connect() -> sqlite3.Connection:
    """Open the store, creating the file and schema on first use. Per-call
    connection: sqlite3 connections are bound to the thread that made them."""
    path = _db_path()
    parent = Path(path).parent
    if not parent.exists():
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fresh = not os.path.exists(path)
    conn = sqlite3.connect(path, timeout=_LOCK_TIMEOUT)
    conn.row_factory = sqlite3.Row
    if str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() != "wal":
        conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    _ensure_schema(conn, path)
    # Commit here as well: a read path that never writes would otherwise leave the
    # schema in an uncommitted transaction and drop it on close.
    conn.commit()
    if fresh:
        os.chmod(path, 0o600)
    return conn


@contextmanager
def _store() -> Iterator[sqlite3.Connection]:
    """Commit on success, always close. The sqlite3 connection context manager
    commits but does not close, which leaks a file handle per call."""
    conn = _connect()
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def now_iso() -> str:
    """UTC timestamp in the one format this store writes and compares."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_now_iso = now_iso


def _norm_entities(entities: Optional[list[str]]) -> list[str]:
    seen = {(e or "").strip().lower() for e in (entities or [])}
    return sorted(e for e in seen if e)[:_ENTITY_CAP]


def _row_to_unit(row: sqlite3.Row) -> dict:
    unit = {key: row[key] for key in row.keys()}
    try:
        entities = json.loads(unit.get("entities") or "[]")
        unit["entities"] = [str(e) for e in entities] if isinstance(entities, list) else []
    except (ValueError, TypeError):
        logger.warning("memory_store: unreadable entity list on %s", unit.get("unit_id"))
        unit["entities"] = []
    unit["tainted"] = bool(unit.get("tainted"))
    return unit


def record_unit(*, unit_type: str, subject: str, text: str, provenance: str, source: str,
                entities: Optional[list[str]] = None, occurred_at: str = "",
                confidence: Optional[float] = None, case_id: str = "") -> dict:
    """Store one unit. Returns ``{"status": "ok", "unit": {...}}``, or
    ``{"status": "disabled"}`` while the store is off, or
    ``{"status": "unavailable: ..."}`` when the file cannot be written, so a
    caller can degrade instead of failing an investigation on memory.

    Raises ``MemoryStoreError`` for a refused write: unknown type or provenance, a
    subject that is not ``<kind>:<value>``, empty or too long text, or a ``world``
    unit without analyst provenance and an analyst source.

    ``occurred_at`` is when the event happened, if the caller knows it;
    ``first_seen``/``last_seen`` are always the time of this write.
    """
    if not _enabled():
        return {"status": "disabled", "unit": None}
    if unit_type not in UNIT_TYPES:
        raise MemoryStoreError(
            f"unknown unit type {unit_type!r}; expected one of {UNIT_TYPES}")
    if provenance not in PROVENANCES:
        raise MemoryStoreError(
            f"unknown provenance {provenance!r}; expected one of {PROVENANCES}")
    subject = (subject or "").strip()
    subject, kind = _checked_subject(subject)
    body = (text or "").strip()
    if not body:
        raise MemoryStoreError("a memory unit needs text")
    if len(body) > MAX_TEXT_CHARS:
        raise MemoryStoreError(
            f"text is {len(body)} chars, over the {MAX_TEXT_CHARS} limit; a longer "
            "statement belongs in the RAG corpus, not in memory")
    tainted = provenance in _TAINTED_PROVENANCES
    if unit_type == "world" and (provenance != "analyst" or source not in ANALYST_SOURCES):
        raise MemoryStoreError(
            "world units require analyst provenance and an analyst source "
            f"(got provenance={provenance!r}, source={source!r}); automated text is "
            "attacker-influenced and can only be an observation")
    now = _now_iso()
    unit = {
        "unit_id": "mem_" + uuid.uuid4().hex[:12],
        "type": unit_type,
        "subject": subject,
        "subject_kind": kind,
        "text": body,
        "entities": _norm_entities(entities),
        "occurred_at": (occurred_at or "").strip(),
        "first_seen": now,
        "last_seen": now,
        "support_count": 1,
        "source": (source or "").strip() or "unknown",
        "provenance": provenance,
        "tainted": tainted,
        "confidence": confidence,
        "case_id": (case_id or "").strip(),
        "invalidated_by": "",
    }
    # JSON in the column, a list in the returned unit.
    row = dict(unit, entities=json.dumps(unit["entities"]))
    placeholders = ", ".join("?" * len(row))
    try:
        with _store() as conn:
            conn.execute(
                f"INSERT INTO units ({', '.join(row.keys())}) VALUES ({placeholders})",
                list(row.values()))
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: write failed (%s)", e)
        return {"status": f"unavailable: {e}", "unit": None}
    return {"status": "ok", "unit": unit}


def get_unit(unit_id: str) -> Optional[dict]:
    """One unit by id, or None when absent or when the store is disabled."""
    if not _enabled():
        return None
    try:
        with _store() as conn:
            row = conn.execute(
                "SELECT * FROM units WHERE unit_id = ?", (unit_id,)).fetchone()
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: read failed (%s)", e)
        return None
    return _row_to_unit(row) if row else None


def units_for_subject(subject: str, *, limit: int = 10,
                      include_invalidated: bool = False) -> tuple[list[dict], Optional[str]]:
    """``(units, status)`` for one subject, most relevant first, where relevance is
    the shared time-decay weight (``compute_time_decay_weight``) with the most
    recent write as the tie-break. ``status`` is None on success, else
    ``"disabled"`` or ``"unavailable: ..."``.

    Withdrawn units are skipped unless ``include_invalidated`` is set, which is the
    audit read: invalidation hides a unit from recall, it does not delete it.
    Each unit carries its ``decay_weight``.
    """
    if not _enabled():
        return [], "disabled"
    sql = "SELECT * FROM units WHERE subject = ?"
    if not include_invalidated:
        sql += " AND invalidated_by = ''"
    try:
        with _store() as conn:
            rows = conn.execute(sql, (subject,)).fetchall()
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: read failed (%s)", e)
        return [], f"unavailable: {e}"
    units = [_row_to_unit(row) for row in rows]
    for unit in units:
        unit["decay_weight"] = compute_time_decay_weight(
            unit["first_seen"], unit["last_seen"])
    # Ordering is computed here, so a SQL LIMIT would cut the wrong rows.
    units.sort(key=lambda u: u["last_seen"], reverse=True)
    units.sort(key=lambda u: u["decay_weight"], reverse=True)
    return units[:max(0, limit)], None


def invalidate_unit(unit_id: str, *, reason: str = "") -> Optional[dict]:
    """Withdraw a unit from recall, keeping the row for audit. ``invalidated_by``
    records the reason, or the id of the unit that replaced it. Returns the
    updated unit, or None when it is absent or the store is disabled."""
    if not _enabled():
        return None
    note = (reason or "").strip()[:200] or "unspecified"
    try:
        with _store() as conn:
            cursor = conn.execute(
                "UPDATE units SET invalidated_by = ? WHERE unit_id = ?", (note, unit_id))
            if not cursor.rowcount:
                return None
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: invalidate failed (%s)", e)
        return None
    return get_unit(unit_id)


def memory_stats() -> dict:
    """Operational counters: unit count by type and source, plus the store path."""
    if not _enabled():
        return {"enabled": False, "db_path": None, "units": 0, "by_type": {}, "by_source": {}}
    try:
        with _store() as conn:
            total = conn.execute("SELECT COUNT(*) FROM units").fetchone()[0]
            by_type = {row[0]: row[1] for row in conn.execute(
                "SELECT type, COUNT(*) FROM units GROUP BY type")}
            by_source = {row[0]: row[1] for row in conn.execute(
                "SELECT source, COUNT(*) FROM units GROUP BY source")}
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: stats failed (%s)", e)
        return {"enabled": True, "db_path": None, "units": 0, "by_type": {},
                "by_source": {}, "status": f"unavailable: {e}"}
    return {"enabled": True, "db_path": _db_path(), "units": int(total),
            "by_type": by_type, "by_source": by_source}


def prune_memory() -> dict:
    """Apply the retention policy to every subject, then fold duplicate reasons.

    This is the operator entry point and the test seam. Nothing calls it on its own:
    there is no scheduler and no background job. Returns counts only, never text.
    """
    if not _enabled():
        return {"status": "disabled", "subjects": 0, "pruned": 0, "merged": 0}
    try:
        with _store() as conn:
            conn.execute("BEGIN IMMEDIATE")
            subjects = [row[0] for row in conn.execute("SELECT DISTINCT subject FROM units")]
            pruned = merged = 0
            for subject in subjects:
                merged += _consolidate_subject(conn, subject)
                pruned += _prune_subject(conn, subject, make_room=False)
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: prune failed (%s)", e)
        return {"status": f"unavailable: {e}", "subjects": 0, "pruned": 0, "merged": 0}
    return {"status": "ok", "subjects": len(subjects), "pruned": pruned, "merged": merged}


def clear_memory_store() -> None:
    """Remove the store file. Ops and tests only; no effect while disabled."""
    if not _enabled():
        return
    path = _db_path()
    with _RESULT_SCHEMA_LOCK:
        _RESULT_SCHEMA_READY.discard(path)
    for suffix in ("", "-wal", "-shm"):
        try:
            Path(path + suffix).unlink(missing_ok=True)
        except OSError:
            logger.warning("memory_store: could not remove %s%s", path, suffix, exc_info=True)


def _trust_shape_ok(unit: dict) -> bool:
    """A row is readable only if its kind, type, provenance and taint agree, and a
    decision carries a known verdict. A forged or legacy row fails here."""
    if unit.get("kind") not in UNIT_KINDS:
        return False
    if unit.get("type") not in UNIT_TYPES or unit.get("provenance") not in PROVENANCES:
        return False
    if unit.get("tainted") != (unit.get("provenance") in _TAINTED_PROVENANCES):
        return False
    if unit.get("type") == "world" and unit.get("provenance") != "analyst":
        return False
    return not (unit.get("kind") == "decision" and unit.get("value") not in VERDICTS)


def _max_units_per_subject() -> int:
    memory = getattr(config, "memory", None) if config is not None else None
    return max(1, int(getattr(memory, "max_units_per_subject", 50) or 50))


def _ttl_seconds() -> int:
    memory = getattr(config, "memory", None) if config is not None else None
    return max(0, int(getattr(memory, "ttl_seconds", 0) or 0))


def _age_seconds(stamp: str) -> Optional[float]:
    """Seconds since the stamp, or None when it is unreadable."""
    try:
        when = datetime.fromisoformat((stamp or "").replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    return (datetime.now(timezone.utc) - when).total_seconds()


def _retention_horizon(unit: dict) -> float:
    """ttl times the confirmation count, capped, or 0 when retention is off."""
    ttl = _ttl_seconds()
    if ttl <= 0:
        return 0.0
    support = max(1, min(int(unit.get("support_count") or 1), _SUPPORT_HORIZON_CAP))
    return float(ttl * support)


def _is_protected(unit: dict) -> bool:
    """Authoritative analyst decisions and invalidated rows are never pruned or
    consolidated. Both are audit records, not evidence with a shelf life."""
    if unit.get("invalidated_by"):
        return True
    return (unit.get("kind") == "decision" and unit.get("type") == "world"
            and not unit.get("tainted") and unit.get("provenance") == "analyst")


def _evictable(unit: dict) -> bool:
    """Past the retention horizon and below the decay floor."""
    if _is_protected(unit):
        return False
    horizon = _retention_horizon(unit)
    if horizon <= 0:
        return False
    age = _age_seconds(unit["last_seen"])
    if age is None or age <= horizon:
        return False
    return compute_time_decay_weight(unit["first_seen"], unit["last_seen"]) < _MIN_DECAY_EVICT


def _eviction_order(units: list[dict]) -> list[dict]:
    """Evictable units in a total order: expired first by the horizon, then oldest
    last_seen, then least confirmed, then unit_id. Stable sorts, so each pass refines
    the previous one and unit_id breaks every remaining tie."""
    candidates = [unit for unit in units if _evictable(unit)]
    candidates.sort(key=lambda unit: unit["unit_id"])
    candidates.sort(key=lambda unit: int(unit.get("support_count") or 1))
    candidates.sort(key=lambda unit: unit["last_seen"])
    return candidates


def _normalized_text(text: str) -> str:
    """Case and whitespace folded. The only equality consolidation understands."""
    return " ".join((text or "").split()).lower()


def _consolidation_groups(units: list[dict]) -> list[list[dict]]:
    """Groups of reasons with identical normalized text. Only reasons consolidate,
    the key includes subject and provenance so no two subjects or classes can meet,
    and protected rows never enter a group."""
    groups: dict[tuple, list[dict]] = {}
    for unit in units:
        if unit.get("kind") != "reason" or _is_protected(unit):
            continue
        key = (unit["subject"], unit.get("provenance"), _normalized_text(unit["text"]))
        groups.setdefault(key, []).append(unit)
    return [group for group in groups.values() if len(group) > 1]


def _consolidate_subject(conn: sqlite3.Connection, subject: str) -> int:
    """Fold duplicate reasons for one subject, returning how many rows were removed.

    The survivor keeps its own dedupe key, so a later write of a folded variant can
    insert a new row and the next pass folds it again. Nothing else about the
    survivor changes: same id, trust metadata, subject and kind.
    """
    rows = conn.execute("SELECT * FROM units WHERE subject = ?", (subject,)).fetchall()
    merged = 0
    for group in _consolidation_groups([_row_to_unit(row) for row in rows]):
        survivor = min(group, key=lambda unit: (unit["first_seen"], unit["unit_id"]))
        losers = [unit["unit_id"] for unit in group if unit["unit_id"] != survivor["unit_id"]]
        conn.execute(
            "UPDATE units SET first_seen = ?, last_seen = ?, support_count = ? WHERE unit_id = ?",
            (min(unit["first_seen"] for unit in group),
             max(unit["last_seen"] for unit in group),
             sum(int(unit.get("support_count") or 1) for unit in group),
             survivor["unit_id"]))
        conn.executemany("DELETE FROM units WHERE unit_id = ?", [(unit_id,) for unit_id in losers])
        merged += len(losers)
    return merged


def _prune_subject(conn: sqlite3.Connection, subject: str, *, make_room: bool) -> int:
    """Delete expired units for one subject, returning how many went. Called with the
    write lock held, so the row set cannot move underneath the count."""
    rows = conn.execute("SELECT * FROM units WHERE subject = ?", (subject,)).fetchall()
    units = [_row_to_unit(row) for row in rows]
    candidates = _eviction_order(units)
    if make_room:
        candidates = candidates[:max(0, len(units) - _max_units_per_subject() + 1)]
    if not candidates:
        return 0
    conn.executemany("DELETE FROM units WHERE unit_id = ?",
                     [(unit["unit_id"],) for unit in candidates])
    return len(candidates)


_UPSERT = (
    f"INSERT INTO units ({', '.join(_COLUMN_NAMES)}) VALUES ({', '.join('?' * len(_COLUMN_NAMES))}) "
    "ON CONFLICT(dedupe_key) WHERE dedupe_key <> '' DO UPDATE SET "
    "last_seen = excluded.last_seen, support_count = units.support_count + 1 "
    "RETURNING support_count")


def _upsert(unit: dict) -> str:
    """Insert or reaffirm one unit under the per-subject cap, returning ``inserted``,
    ``reaffirmed`` or ``capacity``. At the cap it folds duplicate reasons and expires
    evidence first, so a fresh row is still refused when nothing is evictable.

    BEGIN IMMEDIATE is load-bearing: a deferred transaction reads the count before it
    holds the write lock, so concurrent writers both take the last slot (measured at
    25 rows for a cap of 10). DO UPDATE touches only last_seen and support_count, so a
    forged dedupe key cannot promote a reason to a decision.
    """
    values = [json.dumps(unit[name]) if name == "entities" else unit[name]
              for name in _COLUMN_NAMES]
    with _store() as conn:
        conn.execute("BEGIN IMMEDIATE")
        cap = _max_units_per_subject()
        stored = conn.execute("SELECT COUNT(*) FROM units WHERE subject = ?",
                              (unit["subject"],)).fetchone()[0]
        if int(stored) >= cap:
            # Pressure only: fold duplicates (lossless) before expiring evidence.
            _consolidate_subject(conn, unit["subject"])
            _prune_subject(conn, unit["subject"], make_room=True)
        row = conn.execute(_UPSERT, values).fetchone()
        created = row is not None and int(row[0]) == 1
        if created:
            stored = conn.execute("SELECT COUNT(*) FROM units WHERE subject = ?",
                                  (unit["subject"],)).fetchone()[0]
            if int(stored) > cap:
                conn.execute("ROLLBACK")
                return "capacity"
        return "inserted" if created else "reaffirmed"


def record_decision(*, srcip: str, verdict: str, notes: str = "", case_id: str = "",
                    actor: str) -> dict:
    """Retain one terminal verdict as memory. Called from
    ``blueteam_mark_investigated`` after the verdict is already recorded, so it
    returns a status instead of raising.

    Returns ``{"status", "decision", "reason"}``: status ``ok`` once the structured
    decision landed, else ``disabled``, ``refused: ...`` or ``unavailable: ...``, and
    each outcome is ``inserted``, ``reaffirmed``, ``capacity`` or ``skipped``.

    ``actor`` is **required** and must be derived by the caller from the server-side
    identity, never from a request field: the store cannot tell a shared API key from a
    person, so the boundary has to. Only ``"analyst"`` is authoritative; anything else -
    ``"workflow"`` for the in-process investigation graph, ``"mcp-principal"`` for an
    authenticated MCP client - is advisory, and the label is stored as ``source`` so a
    reader can see which kind of actor recorded it. A note containing
    ``AUTO_VERDICT_NOTE`` downgrades even an explicit analyst. An advisory decision is a
    tainted observation and gets no reason unit. The trust class is part of the dedupe
    key, so an analyst confirming a machine verdict writes a separate authoritative row
    instead of bumping the advisory one.
    """
    if not _enabled():
        return {"status": "disabled", "decision": None, "reason": None}
    if verdict not in VERDICTS:
        return {"status": f"refused: unknown verdict {verdict!r}",
                "decision": None, "reason": None}
    try:
        subject, _ = _checked_subject(subject_for_srcip(srcip))
    except MemoryStoreError as e:
        return {"status": f"refused: {e}", "decision": None, "reason": None}
    body = (notes or "").strip()
    # Trust comes from the derived actor, never from the note, and any actor other than
    # "analyst" fails closed. A note containing the workflow marker downgrades too,
    # because the override can only reduce trust while the reverse would promote it.
    actor = (actor or "").strip() or "workflow"
    advisory = actor != "analyst" or AUTO_VERDICT_NOTE in body.lower()
    now = _now_iso()
    decision = {
        "unit_id": "mem_" + uuid.uuid4().hex[:12],
        "type": "observation" if advisory else "world",
        "subject": subject,
        "subject_kind": "srcip",
        "text": f"verdict {verdict} for {subject}, recorded by "
                + ("the investigation workflow" if advisory else "an analyst"),
        "entities": [subject.split(":", 1)[1]],
        "occurred_at": "",
        "first_seen": now,
        "last_seen": now,
        "support_count": 1,
        "source": actor if advisory else "verdict",
        "provenance": "tool_output" if advisory else "analyst",
        "tainted": advisory,
        "confidence": None,
        "case_id": (case_id or "").strip(),
        "invalidated_by": "",
        "kind": "decision",
        "value": verdict,
        "dedupe_key": _digest("decision", subject, verdict, "verdict-tool",
                              actor if advisory else "analyst"),
    }
    try:
        outcome = _upsert(decision)
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: decision write failed (%s)", e)
        return {"status": f"unavailable: {e}", "decision": None, "reason": None}
    result = {"status": "ok", "decision": outcome, "reason": "skipped"}
    if not body:
        return result
    # An advisory decision keeps its reasoning. The note is what makes recall useful,
    # and it is already stored as the most tainted shape the store has - an observation
    # with ``provenance="tool_output"`` and ``tainted`` set - so keeping it grants no
    # authority: ``_trust_shape_ok`` refuses to read a reason as a decision, and nothing
    # security-sensitive consults a reason.
    reason = dict(decision, unit_id="mem_" + uuid.uuid4().hex[:12], type="observation",
                  provenance="tool_output", tainted=True, text=body[:MAX_TEXT_CHARS],
                  kind="reason", value="",
                  dedupe_key=_digest("reason", subject, actor,
                                     _digest("note", body)))
    try:
        result["reason"] = _upsert(reason)
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: reason write failed (%s)", e)
        result["reason"] = f"unavailable: {e}"
    return result


def _age_days(stamp: str) -> Optional[float]:
    """Days since the last confirmation, or None when the timestamp is unreadable."""
    seconds = _age_seconds(stamp)
    return None if seconds is None else round(seconds / 86400.0, 1)


def _decision_view(unit: dict) -> dict:
    return {"unit_id": unit["unit_id"], "verdict": unit.get("value") or "",
            "recorded_by": unit["source"], "advisory": unit["type"] != "world",
            "first_seen": unit["first_seen"], "last_seen": unit["last_seen"],
            "age_days": _age_days(unit["last_seen"]),
            "decay_weight": round(float(unit.get("decay_weight") or 0.0), 4),
            "support_count": int(unit.get("support_count") or 1),
            "case_id": unit.get("case_id") or ""}


def _reason_view(unit: dict) -> dict:
    return {"unit_id": unit["unit_id"], "text": unit["text"], "tainted": True,
            "recorded_by": unit["source"], "first_seen": unit["first_seen"],
            "support_count": int(unit.get("support_count") or 1)}


def recall_subject(subject: str, *, limit: int = 5) -> dict:
    """Subject-scoped envelope of prior decisions and their reasons.

    Always returns an envelope, never raises: ``status`` is ``ok``, ``empty``,
    ``disabled`` or ``unavailable: ...``. Rows whose type, provenance and taint
    disagree are dropped instead of reported, so a corrupted or forged row cannot
    reach the caller as a trusted decision. ``limit`` is clamped to
    ``RECALL_MAX_LIMIT`` and applies to each list separately.
    """
    bounded = max(1, min(int(limit or 1), RECALL_MAX_LIMIT))
    envelope = {"subject": subject, "status": "empty", "boundary": _BOUNDARY,
                "decisions": [], "recent_reasons": []}
    if not _enabled():
        envelope["status"] = "disabled"
        return envelope
    units, status = units_for_subject(subject, limit=1000)
    if status is not None:
        envelope["status"] = status
        return envelope
    kept = [unit for unit in units if _trust_shape_ok(unit)]
    envelope["decisions"] = [
        _decision_view(unit) for unit in kept if unit.get("kind") == "decision"][:bounded]
    envelope["recent_reasons"] = [
        _reason_view(unit) for unit in kept if unit.get("kind") == "reason"][:bounded]
    if envelope["decisions"] or envelope["recent_reasons"]:
        envelope["status"] = "ok"
    return envelope


# Result memory: payload / memo / memory_ref
#
# Three tables, three jobs. ``payload`` holds sanitized bytes, content-addressed so
# identical results cost one row. ``memory_ref`` is an immutable snapshot of one
# capture: the same bytes captured twice are two rows, because the evidence behind
# them may differ. ``memo`` is the only mutable object and keeps just the current
# head. Capture generations come from ``meta.gen`` allocated inside BEGIN IMMEDIATE,
# so ordering is database order rather than whichever worker finished first.
#
# Nothing here is used by the units path, and this module still imports no
# embedding, retrieval or graph library (tests/test_memory_boundaries.py pins it).

RESULT_RETENTION_CLASSES = ("memo", "analysis")
MANIFEST_STATES = ("complete", "empty", "unknown", "not_applicable")
MANIFEST_REQUIRED_FIELDS = ("source", "data_namespace", "index_name", "doc_id",
                            "doc_timestamp", "doc_sha256")

# One definition, used both for a fresh table and for the rebuild migration, so the
# two can never drift. ``memref`` is the identity of an immutable snapshot and a node
# in the supersession graph, so the database rejects NULL and the empty string rather
# than trusting the writer: SQLite allows a NULL in a non-INTEGER primary key unless
# NOT NULL is declared.
_MEMORY_REF_DDL = """
           memref                 TEXT NOT NULL PRIMARY KEY CHECK (memref <> ''),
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
       """

_RESULT_SCHEMA_VERSION = 11

_RESULT_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS meta (
           key   TEXT PRIMARY KEY,
           value TEXT NOT NULL
       )""",
    """CREATE TABLE IF NOT EXISTS payload (
           payload_id         TEXT PRIMARY KEY,
           security_partition TEXT NOT NULL,
           content            TEXT NOT NULL,
           content_sha256     TEXT NOT NULL,
           content_bytes      INTEGER NOT NULL,
           retention_class    TEXT NOT NULL DEFAULT 'memo',
           created_at         TEXT NOT NULL,
           expires_at         TEXT NOT NULL
       )""",
    "CREATE INDEX IF NOT EXISTS idx_payload_expiry ON payload (expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_payload_partition ON payload (security_partition)",
    """CREATE TABLE IF NOT EXISTS memo (
           memo_key           TEXT PRIMARY KEY,
           security_partition TEXT NOT NULL,
           policy_fingerprint TEXT NOT NULL,
           tool_name          TEXT NOT NULL,
           current_payload_id TEXT NOT NULL,
           current_memref     TEXT NOT NULL DEFAULT '',
           current_gen        INTEGER NOT NULL DEFAULT 0,
           updated_at         TEXT NOT NULL
       )""",
    f"CREATE TABLE IF NOT EXISTS memory_ref ({_MEMORY_REF_DDL})",
    "CREATE INDEX IF NOT EXISTS idx_memory_ref_key ON memory_ref (memo_key)",
)

# The supersession rules are enforced in the database, not only in the writer: a
# later refactor cannot produce a self-loop, a dangling edge, an edge across two
# requests, a backward edge, a reopened historical reference, or an edited snapshot
# without an IntegrityError. Each condition has its own trigger so the message names
# the rule that failed; the guards are written so exactly one can fire per violation.
_RESULT_TRIGGER_NAMES = ("memory_ref_insert_starts_unsuperseded",
                         "memory_ref_no_self_supersede",
                         "memory_ref_supersede_target_exists",
                         "memory_ref_supersede_same_memo",
                         "memory_ref_supersede_strictly_newer",
                         "memory_ref_superseded_is_terminal",
                         "memory_ref_is_immutable")

# Membership of one logical request: a reference may only supersede a reference of
# its own memo, security partition and policy. Written as EXISTS/NOT EXISTS so a
# missing target is left to memory_ref_supersede_target_exists and cannot make two
# triggers fire for one statement.
_SAME_TARGET = """EXISTS (SELECT 1 FROM memory_ref t
                        WHERE t.memref = NEW.superseded_by)"""
_SAME_OWNER = """EXISTS (SELECT 1 FROM memory_ref t
                        WHERE t.memref = NEW.superseded_by
                          AND t.memo_key = NEW.memo_key
                          AND t.security_partition = NEW.security_partition
                          AND t.policy_fingerprint = NEW.policy_fingerprint)"""

_RESULT_TRIGGERS = (
    # Every snapshot is born unsuperseded. Without this, a direct INSERT could
    # create an edge that never passed the UPDATE validations: dangling, self-
    # referencing, cross-request, or pointing backwards. The rebuild migration runs
    # before these are installed, so historical edges are copied, not re-validated.
    """CREATE TRIGGER IF NOT EXISTS memory_ref_insert_starts_unsuperseded
       BEFORE INSERT ON memory_ref
       WHEN NEW.superseded_by <> ''
       BEGIN SELECT RAISE(ABORT, 'a new snapshot must start unsuperseded'); END""",
    f"""CREATE TRIGGER IF NOT EXISTS memory_ref_no_self_supersede
       BEFORE UPDATE OF superseded_by ON memory_ref
       WHEN NEW.superseded_by = NEW.memref
       BEGIN SELECT RAISE(ABORT, 'snapshot cannot supersede itself'); END""",
    f"""CREATE TRIGGER IF NOT EXISTS memory_ref_supersede_target_exists
       BEFORE UPDATE OF superseded_by ON memory_ref
       WHEN NEW.superseded_by <> ''
        AND NOT {_SAME_TARGET}
       BEGIN SELECT RAISE(ABORT, 'superseded_by target does not exist'); END""",
    f"""CREATE TRIGGER IF NOT EXISTS memory_ref_supersede_same_memo
       BEFORE UPDATE OF superseded_by ON memory_ref
       WHEN NEW.superseded_by <> '' AND NEW.superseded_by <> NEW.memref
        AND {_SAME_TARGET} AND NOT {_SAME_OWNER}
       BEGIN SELECT RAISE(ABORT, 'superseded_by must belong to the same memo, security partition and policy'); END""",
    f"""CREATE TRIGGER IF NOT EXISTS memory_ref_supersede_strictly_newer
       BEFORE UPDATE OF superseded_by ON memory_ref
       WHEN NEW.superseded_by <> '' AND NEW.superseded_by <> NEW.memref
        AND {_SAME_OWNER}
        AND (SELECT created_gen FROM memory_ref
              WHERE memref = NEW.superseded_by) <= NEW.created_gen
       BEGIN SELECT RAISE(ABORT, 'superseded_by must point to a newer capture'); END""",
    """CREATE TRIGGER IF NOT EXISTS memory_ref_superseded_is_terminal
       BEFORE UPDATE OF superseded_by ON memory_ref
       WHEN OLD.superseded_by <> '' AND NEW.superseded_by <> OLD.superseded_by
       BEGIN SELECT RAISE(ABORT, 'superseded_by is write-once'); END""",
    # Everything except superseded_by is fixed at insert time. Retention upgrades and
    # any other change to a captured row need a deliberate, reviewed trigger edit
    # rather than an UPDATE that happens to work.
    """CREATE TRIGGER IF NOT EXISTS memory_ref_is_immutable
       BEFORE UPDATE ON memory_ref
       WHEN NEW.memref                 IS NOT OLD.memref
         OR NEW.snapshot_id            IS NOT OLD.snapshot_id
         OR NEW.memo_key               IS NOT OLD.memo_key
         OR NEW.payload_id             IS NOT OLD.payload_id
         OR NEW.security_partition     IS NOT OLD.security_partition
         OR NEW.policy_fingerprint     IS NOT OLD.policy_fingerprint
         OR NEW.created_gen            IS NOT OLD.created_gen
         OR NEW.evidence_manifest_hash IS NOT OLD.evidence_manifest_hash
         OR NEW.manifest_state         IS NOT OLD.manifest_state
         OR NEW.window_start           IS NOT OLD.window_start
         OR NEW.window_end             IS NOT OLD.window_end
         OR NEW.cursor_hash            IS NOT OLD.cursor_hash
         OR NEW.records_total          IS NOT OLD.records_total
         OR NEW.records_returned       IS NOT OLD.records_returned
         OR NEW.retention_class        IS NOT OLD.retention_class
         OR NEW.created_at             IS NOT OLD.created_at
         OR NEW.expires_at             IS NOT OLD.expires_at
       BEGIN SELECT RAISE(ABORT, 'memory_ref is immutable except superseded_by'); END""",
)


def _read_schema_version(conn: sqlite3.Connection) -> int:
    """Stored result-memory schema version, ``0`` when the row is absent.

    A file written by the first Step 1 build has no version row; that is the same
    case as a fresh file, and both take the migration path.
    """
    row = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
    try:
        return int(row[0]) if row is not None else 0
    except (TypeError, ValueError):
        return 0


_MEMREF_CHECK_RE = re.compile(r"CHECK\s*\(\s*memref\s*<>\s*''\s*\)", re.IGNORECASE)


def _memref_is_enforced(conn: sqlite3.Connection) -> bool:
    """True only when the stored table has both ``memref`` requirements.

    ``PRAGMA table_info`` reports NOT NULL but says nothing about CHECK, and the
    two are separate constraints. The CHECK is read out of ``sqlite_master.sql``,
    which is the only place SQLite exposes it.
    """
    not_null = False
    found = False
    for row in conn.execute("PRAGMA table_info(memory_ref)"):
        if row[1] == "memref":
            found, not_null = True, bool(row[3])
    if not found:
        return True  # no table yet: CREATE TABLE IF NOT EXISTS will make the right one
    ddl_row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'memory_ref'"
    ).fetchone()
    ddl = " ".join((ddl_row[0] or "").split()) if ddl_row is not None else ""
    return not_null and bool(_MEMREF_CHECK_RE.search(ddl))


def _rebuild_memory_ref(conn: sqlite3.Connection) -> None:
    """SQLite cannot add NOT NULL to an existing column, so the table is rebuilt.

    Rows, supersession values and indexes survive. The triggers are dropped with the
    old table and recreated by the caller, which is why the rebuild runs inside the
    same transaction as the trigger pass.
    """
    conn.execute(f"CREATE TABLE memory_ref_rebuild ({_MEMORY_REF_DDL})")
    conn.execute("INSERT INTO memory_ref_rebuild SELECT * FROM memory_ref")
    conn.execute("DROP TABLE memory_ref")
    conn.execute("ALTER TABLE memory_ref_rebuild RENAME TO memory_ref")
    for statement in _RESULT_SCHEMA:      # indexes again; tables are IF NOT EXISTS
        conn.execute(statement)


def _ensure_result_schema(conn: sqlite3.Connection) -> None:
    """Bring a result-memory file up to the current schema.

    Only an outdated file is migrated. A file already at the current version keeps the
    triggers it has, so one dropped by hand stays missing until a version bump.
    """
    for statement in _RESULT_SCHEMA:
        conn.execute(statement)
    conn.commit()          # those CREATEs opened an implicit transaction
    # Re-read under the lock: two processes can both see the old version before it,
    # and without this second read the loser repeats the winner's migration.
    conn.execute("BEGIN IMMEDIATE")
    try:
        if _read_schema_version(conn) >= _RESULT_SCHEMA_VERSION:
            conn.rollback()
            return
        if not _memref_is_enforced(conn):
            _rebuild_memory_ref(conn)
        for name in _RESULT_TRIGGER_NAMES:
            conn.execute(f"DROP TRIGGER IF EXISTS {name}")
        for statement in _RESULT_TRIGGERS:
            conn.execute(statement)
        _ensure_analysis_schema(conn)
        conn.execute("INSERT INTO meta(key, value) VALUES('schema_version', ?) "
                     "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                     (str(_RESULT_SCHEMA_VERSION),))
        conn.execute("INSERT INTO meta(key, value) VALUES('migration_count', '1') "
                     "ON CONFLICT(key) DO UPDATE "
                     "SET value = CAST(value AS INTEGER) + 1")
        conn.commit()
    except BaseException:
        conn.rollback()
        raise


def reset_result_schema_cache(path: Optional[str] = None) -> None:
    """Forget that a file's schema was initialised. Used after a file is removed or
    edited underneath the process, by ``clear_memory_store`` and by the migration
    tests; production code never needs it."""
    with _RESULT_SCHEMA_LOCK:
        if path is None:
            _RESULT_SCHEMA_READY.clear()
        else:
            _RESULT_SCHEMA_READY.discard(path)


def is_result_memory_enabled() -> bool:
    """True when ``BLUETEAM_MEMO_ENABLED`` is set. Every result-memory entry point
    checks this first, so a disabled store creates no table and writes nothing."""
    return _memo_enabled()


def _capture_connect() -> sqlite3.Connection:
    """Connection for the result-memory write path.

    Shorter busy timeout than the units path: a locked cache should fail fast
    rather than stall a tool call. The caller owns the transaction.
    """
    path = _db_path()
    parent = Path(path).parent
    if not parent.exists():
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fresh = not os.path.exists(path)
    busy_ms = int(getattr(getattr(config, "memory", None), "memo_db_busy_ms", 250) or 250)
    conn = sqlite3.connect(path, timeout=max(1, busy_ms) / 1000.0)
    conn.row_factory = sqlite3.Row
    # Timeout first: switching a live database to WAL takes a lock, and without a
    # busy timeout that switch is the first thing to fail under concurrent writers.
    conn.execute(f"PRAGMA busy_timeout = {max(5000, busy_ms)}")
    if str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() != "wal":
        conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    _ensure_schema(conn, path)
    conn.commit()
    conn.execute(f"PRAGMA busy_timeout = {max(1, busy_ms)}")
    if fresh:
        os.chmod(path, 0o600)
    return conn


def _iso_in(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=int(seconds))).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _memo_ttl() -> int:
    return int(getattr(getattr(config, "memory", None), "memo_ttl_seconds", 300) or 0)


def _analysis_ttl() -> int:
    """L2 retention. A separate policy from the snapshot cache, on purpose: a
    conclusion outlives the tool result that produced it."""
    return int(getattr(getattr(config, "memory", None), "analysis_ttl_seconds",
                       7776000))


def _max_memo_rows() -> int:
    """Per-partition admission limit for stored snapshots.

    Admission, not eviction: at the limit a new capture is refused and nothing is
    deleted. A cache that deletes evidence to make room is worse than one that stops
    growing. Expired rows are not counted - readers cannot see them already, so
    counting them would let a stale file close the cache until an operator prunes.
    """
    memory = getattr(config, "memory", None)
    return max(1, int(getattr(memory, "memo_max_rows", 2000) or 2000))


def allocate_capture_gen() -> int:
    """Reserve the generation for one execution attempt.

    Called before the tool runs, so the number orders dispatch. The increment runs
    inside BEGIN IMMEDIATE, which is what makes it unique across processes sharing
    the file; two allocations can never observe the same value.
    """
    if not _memo_enabled():
        raise MemoryStoreError("result memory is disabled")
    conn = None
    try:
        conn = _capture_connect()
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("INSERT INTO meta(key, value) VALUES('gen', '0') "
                     "ON CONFLICT(key) DO NOTHING")
        conn.execute("UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'gen'")
        gen = int(conn.execute("SELECT value FROM meta WHERE key = 'gen'").fetchone()[0])
        conn.execute("COMMIT")
        return gen
    except sqlite3.Error as e:
        # Cleanup must not replace the original failure: a connection that never
        # opened has nothing to roll back, and a broken one may fail here too.
        if conn is not None:
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
        raise MemoryStoreError(f"capture generation allocation failed: {e}") from e
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass


_IDEMPOTENT_FIELDS = ("memo_key", "payload_id", "snapshot_id", "security_partition",
                      "policy_fingerprint", "evidence_manifest_hash", "manifest_state",
                      "window_start", "window_end", "cursor_hash", "records_total",
                      "records_returned", "retention_class")


def record_capture(*, capture_gen: int, memo_key: str, security_partition: str,
                   policy_fingerprint: str, tool_name: str, payload_id: str,
                   payload_content: str, memref: str, snapshot_id: str,
                   evidence_manifest_hash: str, manifest_state: str,
                   window_start: str = "", window_end: str = "", cursor_hash: str = "",
                   records_total: Optional[int] = None,
                   records_returned: Optional[int] = None,
                   retention_class: str = "memo",
                   ttl_seconds: Optional[int] = None) -> dict:
    """Persist one capture: payload (deduplicated), snapshot (immutable), pointer (CAS).

    Retrying the same capture generation is idempotent: the snapshot row is found
    again and every identity field is compared. A retry that disagrees with the
    stored row raises instead of writing a second snapshot, because a generation
    that owns two snapshots would make the supersession graph ambiguous.

    Returns ``{"status": "ok", "memref", "capture_gen", "created", "action",
    "head", "superseded_by"}`` or ``{"status": "disabled"}``.
    """
    if not _memo_enabled():
        return {"status": "disabled"}
    if not isinstance(capture_gen, int) or capture_gen < 1:
        raise MemoryStoreError(f"capture_gen must be a positive integer (got {capture_gen!r})")
    for field, value in (("memo_key", memo_key), ("payload_id", payload_id),
                         ("memref", memref), ("snapshot_id", snapshot_id),
                         ("security_partition", security_partition),
                         ("policy_fingerprint", policy_fingerprint),
                         ("tool_name", tool_name),
                         ("evidence_manifest_hash", evidence_manifest_hash)):
        if not value:
            raise MemoryStoreError(f"{field} must not be empty")
    if retention_class not in RESULT_RETENTION_CLASSES:
        raise MemoryStoreError(
            f"retention_class must be one of {RESULT_RETENTION_CLASSES} (got {retention_class!r})")
    if manifest_state not in MANIFEST_STATES:
        raise MemoryStoreError(
            f"manifest_state must be one of {MANIFEST_STATES} (got {manifest_state!r})")
    ttl = _memo_ttl() if ttl_seconds is None else int(ttl_seconds)
    if ttl < 0:
        raise MemoryStoreError("ttl_seconds must be >= 0")

    content = payload_content if isinstance(payload_content, str) else str(payload_content)
    content_sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
    content_bytes = len(content.encode("utf-8"))
    payload_cap = int(getattr(getattr(config, "memory", None), "payload_max_bytes",
                              131072) or 131072)
    if content_bytes > payload_cap:
        raise MemoryStoreError(
            f"payload is {content_bytes} bytes, over the {payload_cap}-byte cap "
            "BLUETEAM_PAYLOAD_MAX_BYTES allows; nothing was stored")
    now = _now_iso()
    expires = _iso_in(ttl)

    conn = None
    try:
        conn = _capture_connect()
        conn.execute("BEGIN IMMEDIATE")

        # Admission control. The count and the insert share one write transaction,
        # which is what makes the limit hold across processes: BEGIN IMMEDIATE takes
        # the write lock before the count, so two writers cannot both see the last
        # free slot. An already-stored capture is exempt, so a retry stays idempotent.
        if conn.execute("SELECT 1 FROM memory_ref WHERE memref = ?",
                        (memref,)).fetchone() is None:
            cap = _max_memo_rows()
            live = int(conn.execute(
                "SELECT COUNT(*) FROM memory_ref WHERE security_partition = ? "
                "AND expires_at > ?", (security_partition, now)).fetchone()[0])
            if live >= cap:
                conn.rollback()
                return {"status": "capacity", "capture_gen": capture_gen,
                        "cap": cap, "live": live}

        # Payload: content-addressed, integrity-checked against its own id.
        prior = conn.execute("SELECT content_sha256 FROM payload WHERE payload_id = ?",
                             (payload_id,)).fetchone()
        if prior is None:
            conn.execute(
                "INSERT INTO payload(payload_id, security_partition, content, "
                "content_sha256, content_bytes, retention_class, created_at, expires_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (payload_id, security_partition, content, content_sha, content_bytes,
                 retention_class, now, expires))
        elif prior["content_sha256"] != content_sha:
            raise MemoryStoreError(
                "payload_id already holds different content; identity derivation is broken")

        # Pointer state, before the CAS destroys it.
        prev = conn.execute(
            "SELECT current_memref, current_gen FROM memo WHERE memo_key = ?",
            (memo_key,)).fetchone()

        # Snapshot: an explicit look-up decides retry versus insert. A plain
        # INSERT then has exactly one way to fail on identity - a generation
        # already owned by another snapshot - and no constraint is ignored.
        row = conn.execute("SELECT * FROM memory_ref WHERE memref = ?",
                           (memref,)).fetchone()
        inserted = row is None
        if inserted:
            conn.execute(
                "INSERT INTO memory_ref(memref, snapshot_id, memo_key, payload_id, "
                "security_partition, policy_fingerprint, created_gen, evidence_manifest_hash, "
                "manifest_state, window_start, window_end, cursor_hash, records_total, "
                "records_returned, retention_class, created_at, expires_at, superseded_by) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'')",
                (memref, snapshot_id, memo_key, payload_id, security_partition,
                 policy_fingerprint, capture_gen, evidence_manifest_hash, manifest_state,
                 window_start, window_end, cursor_hash, records_total, records_returned,
                 retention_class, now, expires))
            row = conn.execute("SELECT * FROM memory_ref WHERE memref = ?",
                               (memref,)).fetchone()
            if row is None:
                raise MemoryStoreError("snapshot insert did not read back")
        expected = {"memo_key": memo_key, "payload_id": payload_id,
                    "snapshot_id": snapshot_id, "security_partition": security_partition,
                    "policy_fingerprint": policy_fingerprint,
                    "evidence_manifest_hash": evidence_manifest_hash,
                    "manifest_state": manifest_state, "window_start": window_start,
                    "window_end": window_end, "cursor_hash": cursor_hash,
                    "records_total": records_total, "records_returned": records_returned,
                    "retention_class": retention_class}
        for field, value in expected.items():
            if row[field] != value:
                raise MemoryStoreError(
                    f"idempotency conflict on {field} for capture generation {capture_gen}")

        # Pointer: first head, new head, or a late older capture.
        stamp_ref = ""
        stamp_value = ""
        if prev is None:
            conn.execute(
                "INSERT INTO memo(memo_key, security_partition, policy_fingerprint, tool_name, "
                "current_payload_id, current_memref, current_gen, updated_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (memo_key, security_partition, policy_fingerprint, tool_name, payload_id,
                 memref, capture_gen, now))
            action = "first"
        else:
            prev_ref = prev["current_memref"]
            moved = conn.execute(
                "UPDATE memo SET current_payload_id = ?, current_memref = ?, current_gen = ?, "
                "updated_at = ? WHERE memo_key = ? AND current_gen < ?",
                (payload_id, memref, capture_gen, now, memo_key, capture_gen)).rowcount == 1
            if moved:
                action = "head"
                if prev_ref != memref:
                    stamp_ref, stamp_value = prev_ref, memref
            else:
                action = "late"
                if prev_ref != memref:
                    stamp_ref, stamp_value = memref, prev_ref

        # Supersession, only ever pointing at a strictly newer capture.
        if stamp_ref:
            conn.execute("UPDATE memory_ref SET superseded_by = ? "
                         "WHERE memref = ? AND superseded_by = ''",
                         (stamp_value, stamp_ref))

        conn.commit()
        head = conn.execute("SELECT current_memref FROM memo WHERE memo_key = ?",
                            (memo_key,)).fetchone()
    except sqlite3.IntegrityError as e:
        if conn is not None:
            conn.rollback()
        if "created_gen" in str(e):
            raise MemoryStoreError(
                f"capture generation {capture_gen} already owns a different snapshot") from e
        raise MemoryStoreError(f"supersession invariant violated: {e}") from e
    except MemoryStoreError:
        if conn is not None:
            conn.rollback()
        raise
    except sqlite3.Error as e:
        if conn is not None:
            conn.rollback()
        raise MemoryStoreError(f"result memory write failed: {e}") from e
    finally:
        if conn is not None:
            conn.close()

    return {"status": "ok", "memref": memref, "capture_gen": capture_gen,
            "created": inserted, "action": action,
            "superseded_by": stamp_value if stamp_ref == memref else "",
            "head": head["current_memref"] if head is not None else ""}


def current_head(memo_key: str) -> Optional[dict]:
    """The memo row for ``memo_key``, or None. Never raises for an absent key."""
    if not _memo_enabled() or not memo_key:
        return None
    try:
        with _store() as conn:
            row = conn.execute("SELECT * FROM memo WHERE memo_key = ?",
                               (memo_key,)).fetchone()
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: head read failed (%s)", e)
        return None
    return dict(row) if row is not None else None


def get_snapshot(memref: str) -> Optional[dict]:
    """One immutable snapshot by reference, or None."""
    if not _memo_enabled() or not memref:
        return None
    try:
        with _store() as conn:
            row = conn.execute("SELECT * FROM memory_ref WHERE memref = ?",
                               (memref,)).fetchone()
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: snapshot read failed (%s)", e)
        return None
    return dict(row) if row is not None else None


def get_payload(payload_id: str) -> Optional[dict]:
    """One stored payload by id, or None."""
    if not _memo_enabled() or not payload_id:
        return None
    try:
        with _store() as conn:
            row = conn.execute("SELECT * FROM payload WHERE payload_id = ?",
                               (payload_id,)).fetchone()
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: payload read failed (%s)", e)
        return None
    return dict(row) if row is not None else None


def snapshot_history(memo_key: str, limit: int = 20) -> list[dict]:
    """Snapshots for one request, newest capture first."""
    if not _memo_enabled() or not memo_key:
        return []
    bounded = max(1, min(int(limit or 20), 100))
    try:
        with _store() as conn:
            rows = conn.execute(
                "SELECT * FROM memory_ref WHERE memo_key = ? "
                "ORDER BY created_gen DESC LIMIT ?", (memo_key, bounded)).fetchall()
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: history read failed (%s)", e)
        return []
    return [dict(row) for row in rows]


def result_memory_stats() -> dict:
    """Row counts and the current generation. Counts only, never content."""
    if not _memo_enabled():
        return {"enabled": False}
    try:
        with _store() as conn:
            counts = {table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                      for table in ("payload", "memo", "memory_ref")}
            gen_row = conn.execute("SELECT value FROM meta WHERE key = 'gen'").fetchone()
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: result stats failed (%s)", e)
        return {"enabled": True, "status": f"unavailable: {e}"}
    return {"enabled": True, "payloads": int(counts["payload"]),
            "memos": int(counts["memo"]), "snapshots": int(counts["memory_ref"]),
            "capture_gen": int(gen_row[0]) if gen_row is not None else 0}


def prune_result_memory(now: Optional[str] = None) -> dict:
    """Reclaim expired snapshots, orphaned memos, and unreferenced payloads.

    Operator entry point and test seam, like ``prune_memory``. The current head is
    never reclaimed by this pass; a memo whose head has expired is itself expired,
    so both go together on the following run.
    """
    if not _memo_enabled():
        return {"status": "disabled"}
    stamp = now or _now_iso()
    try:
        with _store() as conn:
            conn.execute("BEGIN IMMEDIATE")
            refs = conn.execute(
                "DELETE FROM memory_ref WHERE expires_at <= ? AND memref NOT IN "
                "(SELECT current_memref FROM memo)", (stamp,)).rowcount
            memos = conn.execute(
                "DELETE FROM memo WHERE current_memref NOT IN "
                "(SELECT memref FROM memory_ref)").rowcount
            payloads = conn.execute(
                "DELETE FROM payload WHERE expires_at <= ? "
                "AND payload_id NOT IN (SELECT payload_id FROM memory_ref) "
                # Any analysis row, soft-deleted included: the payload is the
                # evidence behind it until the row is purged, so expiry alone does
                # not release it.
                "AND payload_id NOT IN (SELECT payload_id FROM analysis)", (stamp,)).rowcount
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: result prune failed (%s)", e)
        return {"status": f"unavailable: {e}"}
    return {"status": "ok", "snapshots": refs, "memos": memos, "payloads": payloads}


# Structured SOC analysis memory (L2)
#
# An analysis row is a derived conclusion about a subject, pinned to the tool result
# that produced it and to the evidence locators behind it. It is never edited: a
# changed conclusion is a new revision, and the previous row keeps its own bytes,
# evidence and timestamps. ``superseded_by`` is the only link that moves, once.

ANALYSIS_TYPES = ("curated_report", "investigation", "triage", "cve_assess", "beacon")
CLAIM_CLASSES = ("observed_fact", "enrichment", "inferred_assessment",
                 "analyst_conclusion")
ASSESSMENT_STATES = ("complete", "partial", "failed_shards", "error", "timeout",
                     "unknown")
ANALYSIS_INDEX_STATES = ("pending", "indexed", "skipped", "failed")
EVIDENCE_STATES = ("locatable", "expired", "unverified", "not_retrievable")
EVIDENCE_SOURCES = ("wazuh-indexer",)

_ANALYSIS_DDL = """
           analysis_id          TEXT NOT NULL PRIMARY KEY CHECK (analysis_id <> ''),
           revision_of          TEXT NOT NULL DEFAULT '',
           superseded_by        TEXT NOT NULL DEFAULT '',
           analysis_type        TEXT NOT NULL,
           claim_class          TEXT NOT NULL,
           subject              TEXT NOT NULL,
           subject_kind         TEXT NOT NULL,
           security_partition   TEXT NOT NULL,
           policy_fingerprint   TEXT NOT NULL,
           params_hash          TEXT NOT NULL DEFAULT '',
           payload_id           TEXT NOT NULL,
           summary              TEXT NOT NULL DEFAULT '',
           verdict              TEXT NOT NULL DEFAULT '',
           confidence           REAL,
           assessment_status    TEXT NOT NULL,
           freshness_state      TEXT NOT NULL,
           window_start         TEXT NOT NULL DEFAULT '',
           window_end           TEXT NOT NULL DEFAULT '',
           evidence_manifest_hash TEXT NOT NULL,
           manifest_state       TEXT NOT NULL,
           created_gen          INTEGER NOT NULL,
           created_at           TEXT NOT NULL,
           expires_at           TEXT NOT NULL,
           content_ref          TEXT NOT NULL DEFAULT '',
           index_state          TEXT NOT NULL DEFAULT 'pending',
           invalidated_by       TEXT NOT NULL DEFAULT '',
           invalidated_at       TEXT NOT NULL DEFAULT '',
           deleted_at           TEXT NOT NULL DEFAULT ''
       """

_EVIDENCE_REF_DDL = """
           ref_id             TEXT NOT NULL PRIMARY KEY CHECK (ref_id <> ''),
           analysis_id        TEXT NOT NULL,
           security_partition TEXT NOT NULL,
           source             TEXT NOT NULL,
           data_namespace     TEXT NOT NULL,
           index_name         TEXT NOT NULL,
           doc_id             TEXT NOT NULL,
           doc_timestamp      TEXT NOT NULL,
           doc_sha256         TEXT NOT NULL,
           retrieval_state    TEXT NOT NULL DEFAULT 'locatable',
           captured_at        TEXT NOT NULL
       """

_ANALYSIS_SCHEMA = (
    f"CREATE TABLE IF NOT EXISTS analysis ({_ANALYSIS_DDL})",
    f"CREATE TABLE IF NOT EXISTS evidence_ref ({_EVIDENCE_REF_DDL})",
    "CREATE INDEX IF NOT EXISTS idx_analysis_subject "
    "ON analysis (subject, security_partition)",
    "CREATE INDEX IF NOT EXISTS idx_analysis_head "
    "ON analysis (security_partition, analysis_type, params_hash)",
    "CREATE INDEX IF NOT EXISTS idx_analysis_expiry ON analysis (expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_evidence_analysis ON evidence_ref (analysis_id)",
)

_ANALYSIS_TRIGGER_NAMES = ("analysis_insert_starts_unsuperseded",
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
                           "evidence_ref_delete_requires_purge")

_ANALYSIS_SAME_TARGET = """EXISTS (SELECT 1 FROM analysis t
                                   WHERE t.analysis_id = NEW.superseded_by)"""
# The revision family: one logical line of analysis. Two revisions belong to the
# same family only when every dimension that defines "the same analysis" agrees.
# IS, not =: NULL-safe equality, so the three family triggers share one semantic
# even if a NULL ever became representable. The columns are NOT NULL today, so this
# is defence in depth rather than a live nullability.
_ANALYSIS_SAME_OWNER = """EXISTS (SELECT 1 FROM analysis t
                                  WHERE t.analysis_id IS NEW.superseded_by
                                    AND t.security_partition IS NEW.security_partition
                                    AND t.policy_fingerprint IS NEW.policy_fingerprint
                                    AND t.analysis_type IS NEW.analysis_type
                                    AND t.subject IS NEW.subject
                                    AND t.subject_kind IS NEW.subject_kind)"""

_ANALYSIS_TRIGGERS = (
    """CREATE TRIGGER IF NOT EXISTS analysis_insert_starts_unsuperseded
       BEFORE INSERT ON analysis
       WHEN NEW.superseded_by <> ''
       BEGIN SELECT RAISE(ABORT, 'a new analysis must start unsuperseded'); END""",
    """CREATE TRIGGER IF NOT EXISTS analysis_superseded_is_terminal
       BEFORE UPDATE OF superseded_by ON analysis
       WHEN OLD.superseded_by <> '' AND NEW.superseded_by <> OLD.superseded_by
       BEGIN SELECT RAISE(ABORT, 'analysis supersession is write-once'); END""",
    f"""CREATE TRIGGER IF NOT EXISTS analysis_superseded_target_exists
       BEFORE UPDATE OF superseded_by ON analysis
       WHEN NEW.superseded_by <> '' AND NOT {_ANALYSIS_SAME_TARGET}
       BEGIN SELECT RAISE(ABORT, 'analysis supersession target does not exist'); END""",
    f"""CREATE TRIGGER IF NOT EXISTS analysis_superseded_same_family
       BEFORE UPDATE OF superseded_by ON analysis
       WHEN NEW.superseded_by <> '' AND {_ANALYSIS_SAME_TARGET}
        AND NOT {_ANALYSIS_SAME_OWNER}
       BEGIN SELECT RAISE(ABORT, 'analysis supersession must stay in one revision family'); END""",
    """CREATE TRIGGER IF NOT EXISTS analysis_single_root
       BEFORE INSERT ON analysis
       WHEN NEW.revision_of = ''
        AND EXISTS (SELECT 1 FROM analysis e
                     WHERE e.security_partition IS NEW.security_partition
                       AND e.policy_fingerprint IS NEW.policy_fingerprint
                       AND e.analysis_type IS NEW.analysis_type
                       AND e.subject IS NEW.subject
                       AND e.subject_kind IS NEW.subject_kind)
       BEGIN SELECT RAISE(ABORT, 'this revision family already has history; reference the current head'); END""",
    """CREATE TRIGGER IF NOT EXISTS analysis_revision_of_valid
       BEFORE INSERT ON analysis
       WHEN NEW.revision_of <> ''
        AND NOT EXISTS (SELECT 1 FROM analysis p
                         WHERE p.analysis_id = NEW.revision_of
                           AND p.security_partition IS NEW.security_partition
                           AND p.policy_fingerprint IS NEW.policy_fingerprint
                           AND p.analysis_type IS NEW.analysis_type
                           AND p.subject IS NEW.subject
                           AND p.subject_kind IS NEW.subject_kind
                           AND p.created_gen < NEW.created_gen
                           AND p.superseded_by = '')
       BEGIN SELECT RAISE(ABORT, 'revision_of must reference an earlier analysis in the same family'); END""",
    f"""CREATE TRIGGER IF NOT EXISTS analysis_revision_agrees
       BEFORE UPDATE OF superseded_by ON analysis
       WHEN NEW.superseded_by <> '' AND {_ANALYSIS_SAME_TARGET}
        AND (SELECT revision_of FROM analysis
              WHERE analysis_id = NEW.superseded_by) <> NEW.analysis_id
       BEGIN SELECT RAISE(ABORT, 'superseded_by and revision_of must agree'); END""",
    """CREATE TRIGGER IF NOT EXISTS analysis_revision_links_parent
       AFTER INSERT ON analysis
       WHEN NEW.revision_of <> ''
       BEGIN
           UPDATE analysis SET superseded_by = NEW.analysis_id
            WHERE analysis_id = NEW.revision_of AND superseded_by = '';
       END""",
    """CREATE TRIGGER IF NOT EXISTS analysis_payload_partition
       BEFORE INSERT ON analysis
       WHEN NOT EXISTS (SELECT 1 FROM payload p WHERE p.payload_id = NEW.payload_id
                         AND p.security_partition = NEW.security_partition)
       BEGIN SELECT RAISE(ABORT, 'analysis payload must belong to the same security partition'); END""",
    f"""CREATE TRIGGER IF NOT EXISTS analysis_superseded_strictly_newer
       BEFORE UPDATE OF superseded_by ON analysis
       WHEN NEW.superseded_by <> '' AND {_ANALYSIS_SAME_OWNER}
        AND (SELECT created_gen FROM analysis
              WHERE analysis_id = NEW.superseded_by) <= NEW.created_gen
       BEGIN SELECT RAISE(ABORT, 'analysis supersession must point to a newer revision'); END""",
    """CREATE TRIGGER IF NOT EXISTS analysis_is_immutable
       BEFORE UPDATE ON analysis
       WHEN NEW.analysis_id          IS NOT OLD.analysis_id
         OR NEW.revision_of          IS NOT OLD.revision_of
         OR NEW.analysis_type        IS NOT OLD.analysis_type
         OR NEW.claim_class          IS NOT OLD.claim_class
         OR NEW.subject              IS NOT OLD.subject
         OR NEW.subject_kind         IS NOT OLD.subject_kind
         OR NEW.security_partition   IS NOT OLD.security_partition
         OR NEW.policy_fingerprint   IS NOT OLD.policy_fingerprint
         OR NEW.params_hash          IS NOT OLD.params_hash
         OR NEW.payload_id           IS NOT OLD.payload_id
         OR NEW.summary              IS NOT OLD.summary
         OR NEW.verdict              IS NOT OLD.verdict
         OR NEW.confidence           IS NOT OLD.confidence
         OR NEW.assessment_status    IS NOT OLD.assessment_status
         OR NEW.freshness_state      IS NOT OLD.freshness_state
         OR NEW.window_start         IS NOT OLD.window_start
         OR NEW.window_end           IS NOT OLD.window_end
         OR NEW.evidence_manifest_hash IS NOT OLD.evidence_manifest_hash
         OR NEW.manifest_state       IS NOT OLD.manifest_state
         OR NEW.created_gen          IS NOT OLD.created_gen
         OR NEW.created_at           IS NOT OLD.created_at
         OR NEW.expires_at           IS NOT OLD.expires_at
       BEGIN SELECT RAISE(ABORT, 'analysis is immutable except its lifecycle columns'); END""",
    """CREATE TRIGGER IF NOT EXISTS evidence_ref_is_append_only
       BEFORE UPDATE ON evidence_ref
       BEGIN SELECT RAISE(ABORT, 'evidence references are append-only'); END""",
    """CREATE TRIGGER IF NOT EXISTS evidence_ref_delete_requires_purge
       BEFORE DELETE ON evidence_ref
       WHEN NOT EXISTS (SELECT 1 FROM analysis a
                         WHERE a.analysis_id = OLD.analysis_id AND a.deleted_at <> '')
       BEGIN SELECT RAISE(ABORT, 'evidence belongs to an active analysis; purge needs a soft delete first'); END""",
    """CREATE TRIGGER IF NOT EXISTS evidence_ref_requires_owner
       BEFORE INSERT ON evidence_ref
       WHEN NOT EXISTS (SELECT 1 FROM analysis a
                         WHERE a.analysis_id = NEW.analysis_id
                           AND a.security_partition = NEW.security_partition)
       BEGIN SELECT RAISE(ABORT, 'evidence must belong to an existing analysis in the same partition'); END""",
)


def _ensure_analysis_schema(conn: sqlite3.Connection) -> None:
    for statement in _ANALYSIS_SCHEMA:
        conn.execute(statement)
    for name in _ANALYSIS_TRIGGER_NAMES:
        conn.execute(f"DROP TRIGGER IF EXISTS {name}")
    for statement in _ANALYSIS_TRIGGERS:
        conn.execute(statement)


def record_analysis(*, analysis_id: str, analysis_type: str, claim_class: str,
                    subject: str, subject_kind: str, security_partition: str,
                    policy_fingerprint: str, payload_id: str, created_gen: int,
                    assessment_status: str, freshness_state: str,
                    evidence_manifest_hash: str, manifest_state: str,
                    params_hash: str = "", summary: str = "", verdict: str = "",
                    confidence: Optional[float] = None,
                    window_start: str = "", window_end: str = "",
                    ttl_seconds: Optional[int] = None, content_ref: str = "",
                    index_state: str = "pending",
                    evidence: Optional[list] = None) -> dict:
    """Persist one analysis revision and its evidence references.

    Idempotent on ``analysis_id``: the same conclusion recorded twice writes one row,
    after every immutable field is compared against the stored row. A changed
    conclusion is a different id, which becomes a new revision in the same family and
    marks the previous head superseded. Evidence rows are append-only.

    The manifest is verified, not trusted: the hash must be the one the supplied
    references produce, and ``observed_fact`` needs at least one of them. A caller
    cannot label an inference as source evidence by setting a field.
    """
    if not _memo_enabled():
        return {"status": "disabled"}
    _validate_analysis(analysis_type, claim_class, subject_kind, assessment_status,
                       freshness_state, index_state, manifest_state, confidence)
    if claim_class == "inferred_assessment" and confidence is None:
        raise MemoryStoreError("inferred_assessment requires a confidence value")
    if not analysis_id or not security_partition or not payload_id:
        raise MemoryStoreError("analysis_id, security_partition and payload_id are required")

    rows = _dedupe_evidence(evidence)
    recomputed_hash, recomputed_state = evidence_manifest(rows)
    if recomputed_state == "unknown":
        raise MemoryStoreError("evidence references are incomplete")
    if (recomputed_hash, recomputed_state) != (evidence_manifest_hash, manifest_state):
        raise MemoryStoreError(
            "evidence manifest does not match the supplied references")
    if claim_class == "observed_fact" and not rows:
        raise MemoryStoreError(
            "observed_fact requires at least one evidence reference; an inference "
            "cannot be recorded as verified source evidence")
    if claim_class == "observed_fact" and manifest_state != "complete":
        raise MemoryStoreError("observed_fact requires a complete evidence manifest")

    ttl = _analysis_ttl() if ttl_seconds is None else int(ttl_seconds)
    now = _now_iso()
    expires = _iso_in(ttl)

    conn = _capture_connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT 1 FROM payload WHERE payload_id = ? AND security_partition = ?",
                        (payload_id, security_partition)).fetchone() is None:
            raise MemoryStoreError(
                "analysis references a payload that is not stored in its partition")

        existing = conn.execute("SELECT * FROM analysis WHERE analysis_id = ?",
                                (analysis_id,)).fetchone()
        created = existing is None
        previous_id = ""
        if created:
            previous = conn.execute(
                "SELECT analysis_id FROM analysis WHERE security_partition = ? "
                "AND policy_fingerprint = ? AND analysis_type = ? AND subject = ? "
                "AND subject_kind = ? AND superseded_by = '' "
                "AND analysis_id <> ? ORDER BY created_gen DESC LIMIT 1",
                (security_partition, policy_fingerprint, analysis_type, subject,
                 subject_kind, analysis_id)).fetchone()
            previous_id = previous["analysis_id"] if previous is not None else ""
            conn.execute(
                "INSERT INTO analysis(analysis_id, revision_of, superseded_by, "
                "analysis_type, claim_class, subject, subject_kind, security_partition, "
                "policy_fingerprint, params_hash, payload_id, summary, verdict, confidence, "
                "assessment_status, freshness_state, window_start, window_end, "
                "evidence_manifest_hash, manifest_state, created_gen, created_at, "
                "expires_at, content_ref, index_state) "
                "VALUES(?,?,'',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (analysis_id, previous_id, analysis_type, claim_class, subject,
                 subject_kind, security_partition, policy_fingerprint, params_hash,
                 payload_id, summary, verdict, confidence, assessment_status,
                 freshness_state, window_start, window_end, evidence_manifest_hash,
                 manifest_state, created_gen, now, expires, content_ref, index_state))
            for locator in rows:
                # Plain INSERT, not OR IGNORE: a conflict here means the reference id
                # is not unique, which is an integrity failure, not a retry.
                conn.execute(
                    "INSERT INTO evidence_ref(ref_id, analysis_id, "
                    "security_partition, source, data_namespace, index_name, doc_id, "
                    "doc_timestamp, doc_sha256, retrieval_state, captured_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (locator["ref_id"], analysis_id, security_partition, locator["source"],
                     locator["data_namespace"], locator["index_name"], locator["doc_id"],
                     locator["doc_timestamp"], locator["doc_sha256"],
                     locator.get("retrieval_state", "locatable"), now))
            stored_refs = conn.execute(
                "SELECT COUNT(*) FROM evidence_ref WHERE analysis_id = ?",
                (analysis_id,)).fetchone()[0]
            if stored_refs != len(rows):
                raise MemoryStoreError(
                    f"analysis {analysis_id} expected {len(rows)} evidence references "
                    f"but stored {stored_refs}; refusing to claim a complete manifest")
        else:
            _verify_retry(dict(existing), {
                "analysis_type": analysis_type, "claim_class": claim_class,
                "subject": subject, "subject_kind": subject_kind,
                "security_partition": security_partition,
                "policy_fingerprint": policy_fingerprint, "params_hash": params_hash,
                "payload_id": payload_id, "summary": summary, "verdict": verdict,
                "confidence": confidence, "assessment_status": assessment_status,
                "freshness_state": freshness_state, "window_start": window_start,
                "window_end": window_end,
                "evidence_manifest_hash": evidence_manifest_hash,
                "manifest_state": manifest_state})
            # created_gen is not compared: it is not part of the analysis identity,
            # and a retry after a refresh legitimately carries a newer generation.
            stored_refs = conn.execute(
                "SELECT COUNT(*) FROM evidence_ref WHERE analysis_id = ?",
                (analysis_id,)).fetchone()[0]
            if stored_refs != len(rows):
                raise MemoryStoreError(
                    "idempotency conflict on evidence references for analysis "
                    f"{analysis_id}")
        conn.commit()
    except sqlite3.IntegrityError as e:
        conn.rollback()
        message = str(e)
        if "created_gen" in message:
            raise MemoryStoreError(
                f"capture generation {created_gen} already owns a different analysis") from e
        if "evidence_ref" in message:
            raise MemoryStoreError(
                f"evidence reference conflict: {message}") from e
        raise MemoryStoreError(f"analysis invariant violated: {message}") from e
    except MemoryStoreError:
        conn.rollback()
        raise
    except sqlite3.Error as e:
        conn.rollback()
        raise MemoryStoreError(f"analysis write failed: {e}") from e
    finally:
        conn.close()

    return {"status": "ok", "analysis_id": analysis_id, "created": created,
            "revision_of": previous_id, "superseded": previous_id}


def _dedupe_evidence(evidence: Optional[list]) -> list:
    """One row per reference id. Duplicates are a caller defect and are rejected by
    the manifest comparison rather than silently merged."""
    rows, seen = [], set()
    for locator in evidence or []:
        if not isinstance(locator, dict) or not locator.get("ref_id"):
            raise MemoryStoreError("each evidence reference needs a ref_id")
        if locator["ref_id"] in seen:
            raise MemoryStoreError(f"duplicate evidence reference {locator['ref_id']}")
        seen.add(locator["ref_id"])
        rows.append(locator)
    return rows


def _verify_retry(stored: dict, expected: dict) -> None:
    """A retried write must match the row it found, field by field."""
    for field, value in expected.items():
        if stored.get(field) != value:
            raise MemoryStoreError(
                f"idempotency conflict on {field} for analysis {stored.get('analysis_id')}")


def _validate_analysis(analysis_type, claim_class, subject_kind, assessment_status,
                       freshness_state, index_state, manifest_state, confidence) -> None:
    for name, value, allowed in (
            ("analysis_type", analysis_type, ANALYSIS_TYPES),
            ("claim_class", claim_class, CLAIM_CLASSES),
            ("subject_kind", subject_kind, SUBJECT_KINDS),
            ("assessment_status", assessment_status, ASSESSMENT_STATES),
            ("index_state", index_state, ANALYSIS_INDEX_STATES),
            ("manifest_state", manifest_state, MANIFEST_STATES)):
        if value not in allowed:
            raise MemoryStoreError(f"{name} must be one of {allowed} (got {value!r})")
    if not freshness_state:
        raise MemoryStoreError("freshness_state is required")
    if confidence is not None and not 0.0 <= float(confidence) <= 1.0:
        raise MemoryStoreError("confidence must be 0.0 <= c <= 1.0")


def get_analysis(analysis_id: str) -> Optional[dict]:
    """One analysis row, or None when it is genuinely absent.

    A storage failure raises instead of returning None: a caller cannot tell an
    outage from a deleted record otherwise, and treating an outage as "no record"
    turns a broken store into a confident empty result.
    """
    if not _memo_enabled() or not analysis_id:
        return None
    try:
        with _store() as conn:
            row = conn.execute("SELECT * FROM analysis WHERE analysis_id = ?",
                               (analysis_id,)).fetchone()
    except sqlite3.Error as e:
        logger.warning("memory_store: analysis read failed (%s)", e)
        raise MemoryStoreError(f"analysis read failed: {e}") from e
    return dict(row) if row is not None else None


def evidence_for_analysis(analysis_id: str) -> list[dict]:
    """References for one analysis. Empty means none exist, never "read failed"."""
    if not _memo_enabled() or not analysis_id:
        return []
    try:
        with _store() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_ref WHERE analysis_id = ? ORDER BY ref_id",
                (analysis_id,)).fetchall()
    except sqlite3.Error as e:
        logger.warning("memory_store: evidence read failed (%s)", e)
        raise MemoryStoreError(f"evidence read failed: {e}") from e
    return [dict(row) for row in rows]


def analyses_for_subject(subject: str, security_partition: str,
                         limit: int = 20) -> list[dict]:
    """Current revisions for one subject and partition, newest capture first.

    Both lifecycles are applied here rather than by the caller: a soft-deleted row is
    gone and an expired row is already invisible to every other reader, so returning
    either would make retrieval disagree with the rest of the store. Superseded
    revisions are kept: this is the revision history, and the retrieval layer decides
    which revision is current.
    """
    if not _memo_enabled() or not subject or not security_partition:
        return []
    bounded = max(1, min(int(limit or 20), 100))
    try:
        with _store() as conn:
            rows = conn.execute(
                "SELECT * FROM analysis WHERE subject = ? AND security_partition = ? "
                "AND deleted_at = '' AND expires_at > ? "
                "ORDER BY created_gen DESC LIMIT ?",
                (subject, security_partition, now_iso(), bounded)).fetchall()
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: analysis history failed (%s)", e)
        return []
    return [dict(row) for row in rows]


def set_analysis_index_state(analysis_id: str, state: str,
                             content_ref: str = "") -> bool:
    """Record where the revision lives in the RAG corpus. Lifecycle, not content."""
    if not _memo_enabled() or not analysis_id:
        return False
    if state not in ANALYSIS_INDEX_STATES:
        raise MemoryStoreError(f"index_state must be one of {ANALYSIS_INDEX_STATES}")
    try:
        with _store() as conn:
            conn.execute("BEGIN IMMEDIATE")
            updated = conn.execute(
                "UPDATE analysis SET index_state = ?, content_ref = ? "
                "WHERE analysis_id = ?", (state, content_ref, analysis_id)).rowcount
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: analysis index state failed (%s)", e)
        return False
    return updated == 1


def prune_analyses(now: Optional[str] = None) -> dict:
    """Soft-delete expired revisions and report what the caller must unindex.

    A deliberate maintenance operation, like every prune in this module: there is no
    scheduler and no background worker, so nothing runs it unless an operator or a
    test calls it. The returned ``content_ref`` values are the RAG sources to drop;
    ``purge_analysis`` then removes the row and the payload becomes reclaimable.
    """
    if not _memo_enabled():
        return {"status": "disabled", "expired": []}
    stamp = now or _now_iso()
    try:
        with _store() as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                "SELECT analysis_id, content_ref FROM analysis "
                "WHERE expires_at <= ? AND deleted_at = ''", (stamp,)).fetchall()
            for row in rows:
                conn.execute("UPDATE analysis SET deleted_at = ? WHERE analysis_id = ?",
                             (stamp, row["analysis_id"]))
    except (sqlite3.Error, MemoryStoreError) as e:
        logger.warning("memory_store: analysis prune failed (%s)", e)
        return {"status": f"unavailable: {e}", "expired": []}
    return {"status": "ok",
            "expired": [{"analysis_id": row["analysis_id"],
                         "content_ref": row["content_ref"]} for row in rows]}


def purge_analysis(analysis_id: str) -> bool:
    """Hard delete after a soft delete. Evidence rows go with it.

    Refused while the analysis is live: purging is the last step of the retention
    lifecycle, not a way to remove a record that is still current. Returns False for
    an unknown id, raises for a live one.
    """
    if not _memo_enabled() or not analysis_id:
        return False
    try:
        with _store() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT deleted_at FROM analysis WHERE analysis_id = ?",
                               (analysis_id,)).fetchone()
            if row is None:
                return False
            if not row["deleted_at"]:
                raise MemoryStoreError(
                    f"analysis {analysis_id} is still live; soft-delete it before purging")
            conn.execute("DELETE FROM evidence_ref WHERE analysis_id = ?", (analysis_id,))
            removed = conn.execute("DELETE FROM analysis WHERE analysis_id = ?",
                                   (analysis_id,)).rowcount
    except MemoryStoreError:
        raise
    except sqlite3.Error as e:
        # A storage failure is not an unknown id: returning False here would make the
        # two indistinguishable to the caller, exactly as a failed read once did.
        logger.warning("memory_store: analysis purge failed (%s)", e)
        raise MemoryStoreError(f"analysis purge failed: {e}") from e
    return removed == 1


def _canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      default=str)


def evidence_manifest(locators) -> tuple[str, str]:
    """``(hash, state)`` for the evidence behind one capture.

    The manifest binds an analysis to the documents themselves, not to their locator
    names: a reindex can keep the index and id while changing the content. ``None``
    means the evidence set could not be established and yields ``("", "unknown")``;
    an empty list is a legitimate empty result.

    This is the only implementation. ``memory_engine.evidence_manifest`` delegates
    here, because the analysis writer has to verify the hash it is handed.
    """
    if locators is None:
        return "", "unknown"
    entries = []
    for locator in locators:
        entry = []
        for field in MANIFEST_REQUIRED_FIELDS:
            value = locator.get(field) if hasattr(locator, "get") else None
            if not isinstance(value, str) or not value.strip():
                return "", "unknown"
            entry.append(value)
        entries.append(entry)
    entries.sort(key=_canonical)
    digest = hashlib.sha256(
        _canonical({"v": 1, "entries": entries}).encode("utf-8")).hexdigest()
    return digest, ("complete" if entries else "empty")
