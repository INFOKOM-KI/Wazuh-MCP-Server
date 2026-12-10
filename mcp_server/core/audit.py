#!/usr/bin/env python3
"""
© NAuliajati - TangerangKota-CSIRT
Audit logging, response truncation, markdown escaping, rate limiting, response pipeline.
"""
from __future__ import annotations
import functools, json, os, time, hashlib, logging, queue, threading, atexit, signal
from datetime import datetime
from collections.abc import Mapping
from typing import Any
from mcp_server import (CHARACTER_LIMIT, BLUETEAM_AUDIT_LOG, BLUETEAM_ALLOW_UNTRUNCATED,
                        BLUETEAM_RATE_LIMIT, BLUETEAM_FORENSIC_TOKEN)
from mcp_server.core.redact import _redact_alert_data
from mcp_server.core import metrics

logger = logging.getLogger("blue_team_mcp.audit")

# Parameter names whose values must never reach the audit trail. One definition,
# imported by tool_decorator.py: a credential filtered on one path and not the
# other is a credential in a log file. ``forensic_token`` is an operator secret
# that unlocks raw output and identity reveal, so it belongs here.
SECRET_PARAM_KEYS = frozenset({"api_key", "key", "forensic_token"})


def _scrub_secret_params(value: Any) -> Any:
    """Drop SECRET_PARAM_KEYS at every depth, preserving everything else.

    ``_audit_log`` is the serialization boundary for every caller, so the filter
    belongs here rather than at each call site: a nested mapping is stringified
    just like a top-level value, and a token inside one is the same token.
    Returns a copy; the caller's parameters are not mutated.
    """
    if isinstance(value, Mapping):
        return {k: _scrub_secret_params(v) for k, v in value.items()
                if k not in SECRET_PARAM_KEYS}
    if isinstance(value, list):
        return [_scrub_secret_params(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_scrub_secret_params(item) for item in value)
    return value

# _audit_log is called synchronously from every tool handler (a hot path, the
# 1 god node). Synchronous open().write() per call blocks the event loop on disk
# I/O. Instead we enqueue onto a thread-safe queue and a single daemon writer
# thread drains it in batches, so the hot path is a non-blocking queue.put().
_AUDIT_QUEUE: "queue.Queue[dict]" = queue.Queue()
_AUDIT_WORKER_STARTED = False
_AUDIT_WORKER_LOCK = threading.Lock()


def _audit_worker_loop() -> None:
    """Drain the audit queue and write entries in batches (runs on a daemon thread)."""
    while True:
        batch = [_AUDIT_QUEUE.get()]  # block until the first entry
        # Opportunistically drain anything else queued to amortize the file open.
        while True:
            try:
                batch.append(_AUDIT_QUEUE.get_nowait())
            except queue.Empty:
                break
        try:
            with open(BLUETEAM_AUDIT_LOG, "a") as f:
                for e in batch:
                    f.write(json.dumps(e) + "\n")
        except Exception:
            logger.warning("audit log write failed (dropping %d entries)", len(batch), exc_info=True)


def _ensure_audit_worker() -> None:
    global _AUDIT_WORKER_STARTED
    if _AUDIT_WORKER_STARTED or not BLUETEAM_AUDIT_LOG:
        return
    with _AUDIT_WORKER_LOCK:
        if _AUDIT_WORKER_STARTED:
            return
        threading.Thread(target=_audit_worker_loop, daemon=True, name="blue-team-audit-writer").start()
        _AUDIT_WORKER_STARTED = True


def flush_audit_log() -> None:
    """Synchronously drain any queued audit entries (graceful shutdown / tests).
    Best-effort: races with the daemon writer are possible, so it is only
    guaranteed to flush entries the writer has not yet consumed.
    """
    batch = []
    while True:
        try:
            batch.append(_AUDIT_QUEUE.get_nowait())
        except queue.Empty:
            break
    if not batch:
        return
    try:
        with open(BLUETEAM_AUDIT_LOG, "a") as f:
            for e in batch:
                f.write(json.dumps(e) + "\n")
    except Exception:
        logger.warning("audit log flush failed", exc_info=True)


# Drain queued audit entries on normal exit and on SIGTERM/SIGINT,
# then re-raise the signal so the process still terminates normally. Without
# this, the daemon writer thread is killed abruptly and queued entries are lost.
def _flush_audit_on_shutdown(*_args) -> None:
    try:
        flush_audit_log()
    except Exception:
        pass


def _flush_audit_on_signal(signum, _frame) -> None:
    _flush_audit_on_shutdown()
    signal.signal(signum, signal.SIG_DFL)
    os.kill(os.getpid(), signum)


atexit.register(_flush_audit_on_shutdown)
for _sig in (signal.SIGTERM, signal.SIGINT):
    try:
        signal.signal(_sig, _flush_audit_on_signal)
    except (ValueError, OSError):
        pass  # not the main thread (e.g. under a test runner)


# Per-event detail is bounded so one call cannot flood the JSONL trail. Strings
# are redacted before they are measured, so a redacted value is never split
# mid-token by the cap.
_AUDIT_DETAIL_MAX_ITEMS = 20      # list entries or dict keys per container
_AUDIT_DETAIL_MAX_DEPTH = 3
_AUDIT_DETAIL_MAX_STR = 120
_AUDIT_DETAIL_MAX_NODES = 200     # total values across the whole detail tree


def _bound_audit_value(value: Any, *, depth: int = 0,
                       budget: list[int] | None = None) -> tuple[Any, bool]:
    """Redact and bound one nested audit value. Returns ``(value, truncated)``.

    Scalars survive as scalars so the JSONL stays queryable; strings are redacted
    then capped; containers are cut at ``_AUDIT_DETAIL_MAX_ITEMS``. A dict key past
    the depth or node budget is omitted rather than written as ``None``, so a
    dropped value is never confused with a real null. A list keeps its positions
    and writes ``None`` for a dropped element, because shifting the remaining
    items would silently reassign indices. ``detail_truncated`` marks either case.
    """
    if budget is None:
        budget = [_AUDIT_DETAIL_MAX_NODES]
    budget[0] -= 1
    if budget[0] < 0 or depth > _AUDIT_DETAIL_MAX_DEPTH:
        return None, True
    if value is None or isinstance(value, (bool, int, float)):
        return value, False
    if isinstance(value, str):
        safe = _redact_alert_data(value)
        if len(safe) > _AUDIT_DETAIL_MAX_STR:
            return safe[:_AUDIT_DETAIL_MAX_STR - 3] + "...", True
        return safe, False
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        truncated = False
        for index, (key, item) in enumerate(value.items()):
            if index >= _AUDIT_DETAIL_MAX_ITEMS:
                truncated = True
                break
            child, child_cut = _bound_audit_value(item, depth=depth + 1, budget=budget)
            if child is None and child_cut:
                # Dropped, not null: a real null survives below, and a reader
                # must be able to tell the two apart in a forensic trail.
                truncated = True
                continue
            out[str(key)[:40]] = child
            truncated = truncated or child_cut
        return out, truncated
    if isinstance(value, (list, tuple, set, frozenset)):
        # A set iterates in hash order, which would make the same event log
        # differently on every run. Sort it so the trail is reproducible.
        items = sorted(value, key=str) if isinstance(value, (set, frozenset)) else value
        out_list: list[Any] = []
        truncated = False
        for index, item in enumerate(items):
            if index >= _AUDIT_DETAIL_MAX_ITEMS:
                truncated = True
                break
            child, child_cut = _bound_audit_value(item, depth=depth + 1, budget=budget)
            out_list.append(child)
            truncated = truncated or child_cut
        return out_list, truncated
    return None, True


def _audit_log(tool_name: str, params: dict, result_preview: str = "", *,
               detail: dict | None = None, phase: str | None = None,
               op_id: str | None = None, record_metric: bool = True) -> None:
    """Enqueue an audit entry for async, batched write to BLUETEAM_AUDIT_LOG.

    ``detail`` is an optional bounded structured payload for tools whose outcome
    does not fit the 200-char preview. Existing callers are unaffected; the five
    original keys are unchanged and the new keys appear only when passed.
    """
    if record_metric:
        # Two events can describe one call (prepared, completed); the counter
        # tracks calls, not entries.
        metrics.record_call(tool_name)
    if not BLUETEAM_AUDIT_LOG:
        return
    try:
        entry = {
            "ts": datetime.utcnow().isoformat() + "Z",
            "tool": tool_name,
            "params": {k: _redact_alert_data(str(v)[:100])
                        for k, v in _scrub_secret_params(params).items()},
            "result_preview": _redact_alert_data((result_preview or "")[:200]),
            "redaction_bypassed": params.get("bypass_redaction", False),
        }
        if phase is not None:
            entry["phase"] = str(phase)[:24]
        if op_id is not None:
            entry["op_id"] = str(op_id)[:64]
        if detail is not None:
            bounded, truncated = _bound_audit_value(detail)
            entry["detail"] = bounded
            entry["detail_truncated"] = bool(truncated)
        _ensure_audit_worker()
        _AUDIT_QUEUE.put(entry)
    except Exception:
        pass


# Response truncation
def _resolve_forensic_full_output(params: Any) -> bool:
    """Validate a forensic full-output request; raise when the gate is closed."""
    if params is None or not getattr(params, "forensic_full_output", False):
        return False
    if not BLUETEAM_ALLOW_UNTRUNCATED:
        raise ValueError(
            "forensic_full_output requested but BLUETEAM_ALLOW_UNTRUNCATED is not enabled."
        )
    token = getattr(params, "forensic_token", None)
    if not BLUETEAM_FORENSIC_TOKEN or token != BLUETEAM_FORENSIC_TOKEN:
        raise ValueError(
            "forensic_full_output requires the operator forensic token "
            "(BLUETEAM_FORENSIC_TOKEN). Pass forensic_token=<token>."
        )
    return True


def _fit_document_prefix(render, count: int, limit: int | None = None) -> int:
    """Largest k in [0, count] whose rendered response fits the character limit.

    render(k) returns the complete serialized response for the first k documents,
    including paging metadata for that boundary. A document is never split.
    """
    cap = CHARACTER_LIMIT if limit is None else limit
    if count <= 0:
        return 0
    if len(render(count)) <= cap:
        return count
    lo, hi = 0, count
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(render(mid)) <= cap:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _document_stub(doc: dict) -> dict:
    """Minimal locator for a document too large to page whole."""
    rule = doc.get("rule") if isinstance(doc.get("rule"), dict) else {}
    return {"_id": doc.get("_id", ""), "@timestamp": doc.get("@timestamp", ""),
            "rule_id": rule.get("id", "")}


def _truncate_if_needed(text: str, *, bypass: bool = False, params: Any = None,
                        recovery_hint: str = "") -> str:
    """Cap response at CHARACTER_LIMIT. When bypass=True, prepends forensic warning.
    params.forensic_full_output returns the full response when the gate is open.
    An over-limit non-JSON body is replaced by a complete size notice, never sliced."""
    metrics.note_response_chars(len(text))
    forensic_full = _resolve_forensic_full_output(params)
    if bypass:
        banner = "⚠️ UNREDACTED - FORENSIC USE ONLY. Contains PII/internal IP.\n"
        text = banner + text
        if BLUETEAM_AUDIT_LOG:
            try:
                with open(BLUETEAM_AUDIT_LOG, "a") as f:
                    f.write(json.dumps({
                        "ts": datetime.utcnow().isoformat() + "Z",
                        "event": "forensic_bypass_response",
                        "response_sha256": hashlib.sha256(text.encode()).hexdigest(),
                        "response_bytes": len(text.encode()),
                    }) + "\n")
            except Exception:
                pass
        if BLUETEAM_ALLOW_UNTRUNCATED:
            return text
    if len(text) <= CHARACTER_LIMIT:
        return text
    if forensic_full:
        if BLUETEAM_AUDIT_LOG:
            try:
                with open(BLUETEAM_AUDIT_LOG, "a") as f:
                    f.write(json.dumps({
                        "ts": datetime.utcnow().isoformat() + "Z",
                        "event": "forensic_full_output",
                        "response_sha256": hashlib.sha256(text.encode()).hexdigest(),
                        "response_bytes": len(text.encode()),
                        "limit": CHARACTER_LIMIT,
                    }) + "\n")
            except Exception:
                pass
        return text
    metrics.note_response_truncation()
    if text.lstrip()[:1] in ("{", "["):
        try:
            json.loads(text)
        except ValueError:
            pass
        else:
            # A sliced JSON document is not JSON: the caller's json.loads fails on
            # the banner instead of reading a status. Hand back a valid document.
            return json.dumps({
                "error": f"response exceeds {CHARACTER_LIMIT} characters",
                "truncated": True,
                "response_chars": len(text),
                "hint": "narrow the query (smaller window or limit) and retry",
            })
    lines = [
        "# Response exceeds the character limit",
        "",
        f"This response is {len(text):,} characters, above the {CHARACTER_LIMIT:,} character "
        "limit, so the body was not returned. Nothing was cut from the underlying data.",
        "",
        "To retrieve it:",
        "- Narrow the query and retry.",
    ]
    if recovery_hint:
        lines.append(f"- {recovery_hint}")
    if params is not None and hasattr(params, "forensic_full_output"):
        lines.append(
            "- When the server sets BLUETEAM_ALLOW_UNTRUNCATED=true, request "
            "forensic_full_output=true with forensic_token=<token>."
        )
    return "\n".join(lines)


# Markdown escaping
def _escape_md_table(value: str) -> str:
    """Escape pipe and newline characters for safe markdown table rendering."""
    return value.replace("|", "\\|").replace("\n", " ").replace("\r", "")


# Rate limiting
_rate_limit_count = 0
_rate_limit_reset_time = 0.0


def _check_rate_limit() -> bool:
    """Return True if allowed, False if rate limited."""
    if BLUETEAM_RATE_LIMIT <= 0:
        return True
    global _rate_limit_count, _rate_limit_reset_time
    now = time.time()
    if now > _rate_limit_reset_time:
        _rate_limit_count = 0
        _rate_limit_reset_time = now + 60
    _rate_limit_count += 1
    allowed = _rate_limit_count <= BLUETEAM_RATE_LIMIT
    if not allowed:
        metrics.record_rate_limit_hit()
    return allowed


# Response pipeline decorator
# For tools returning structured data (dict/list). Automates: redact -> json.dumps -> truncate -> audit
# String-returning tools should use _audit_log() + _truncate_if_needed() directly.
def response_pipeline(tool_name: str):
    """Decorator: auto-applies redact -> json.dumps -> truncate -> audit.
    For async tool handlers that return structured data (dict/list).
    String-returning tools should call _audit_log()/_truncate_if_needed() directly.
    """
    def decorator(func):
        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            _t0 = time.monotonic()
            result = await func(*args, **kwargs)
            metrics.record_timing(tool_name, (time.monotonic() - _t0) * 1000)
            params = args[0] if args else None

            bypass_redact = getattr(params, "bypass_redaction", False) if params is not None else False
            bypass_char = getattr(params, "bypass_character_limit", False) if params is not None else False

            if isinstance(result, (dict, list)):
                result = _redact_alert_data(result, params=params)
                result = json.dumps(result, indent=2, ensure_ascii=False)

            result_str = result if isinstance(result, str) else str(result)
            result = _truncate_if_needed(result_str, bypass=bypass_char)

            params_dict: dict = {}
            if params is not None:
                try:
                    params_dict = params.model_dump() if hasattr(params, "model_dump") else {}
                except Exception:
                    pass
            _audit_log(tool_name, params_dict, result[:200] if isinstance(result, str) else "")

            return result
        return wrapper
    return decorator
