#!/usr/bin/env python3
"""
© NAuliajati - TangerangKota-CSIRT
Decorator that wraps @mcp.tool with cross-cutting SOC concerns.
Usage:
    @blueteam_tool(
        name="blueteam_my_tool",
        annotations={"readOnlyHint": True, "destructiveHint": False,
                      "idempotentHint": True, "openWorldHint": False},
        audit=True,      # log every invocation to BLUETEAM_AUDIT_LOG
        truncate=True,   # cap response at CHARACTER_LIMIT
        redact=True,     # apply 6-layer PII masking by default (opt out with redact=False)
    )
    async def blueteam_my_tool(params: MyInput) -> str:
The decorator applies: audit -> call -> catch BlueTeamMCPError -> redact -> serialize
(TOON when response_format="toon", else JSON for non-strings) -> truncate.
The original signature is preserved so the tool keeps taking its input model;
``BlueTeamFastMCP`` (``tool_schema.py``) flattens it into one argument per field at registration.
"""
from __future__ import annotations
import functools
from collections.abc import Mapping
import inspect
import json
import time
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Callable, Iterator
from mcp_server import mcp, CHARACTER_LIMIT
from mcp_server.core import memory_engine
from mcp_server.core.audit import SECRET_PARAM_KEYS, _audit_log, _truncate_if_needed
from mcp_server.core.redact import _redact_alert_data
from mcp_server.core.exceptions import BlueTeamMCPError
from mcp_server.core.toon import encode_toon
from mcp_server.core import metrics

# Sensible defaults every blue-team tool is read-only unless overridden
_READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

# The graph orchestrators call tools in-process and json.loads the result.
# CHARACTER_LIMIT is a transport cap, and a sliced JSON document fails that parse
# on the truncation banner, so in-process calls opt out of truncation.
_FULL_PAYLOAD: ContextVar[bool] = ContextVar("blueteam_full_payload", default=False)


@contextmanager
def full_payload() -> Iterator[None]:
    """Disable response truncation for every tool call inside the block."""
    token = _FULL_PAYLOAD.set(True)
    try:
        yield
    finally:
        _FULL_PAYLOAD.reset(token)


def _make_params_dict(params: Any) -> dict:
    """Extract a safe dict from a Pydantic model or raw dict for audit logging.

    Returns ``{}`` rather than propagating: an audit entry must never turn a working
    tool call into an exception, and a dump that yields a non-dict (or raises while
    being converted) has no parameter names to log anyway.
    """
    if params is None:
        return {}
    if isinstance(params, dict):
        return dict(params)
    if hasattr(params, "model_dump"):
        try:
            dumped = params.model_dump()
            return dict(dumped) if isinstance(dumped, Mapping) else {}
        except Exception:
            pass
    return {}


def blueteam_tool(
    name: str,
    annotations: dict | None = None,
    *,
    audit: bool = True,
    truncate: bool = True,
    redact: bool = True,
    memo: bool = False,
    required_permission: str = "read",
    precheck: Callable | None = None,
) -> Callable:
    """Register a FastMCP tool with automatic audit, truncation, and error handling.
    Args:
        name: MCP tool name (e.g. ``"blueteam_wazuh_agents"``).
        annotations: MCP tool hints dict.  Defaults to read-only blue-team safe values.
        audit: If True, log every invocation to ``BLUETEAM_AUDIT_LOG``.
        truncate: If True, cap the response at ``CHARACTER_LIMIT``. An over-cap
            non-JSON body becomes a complete size notice instead of a sliced body.
        redact: If True (default), apply 6-layer PII/credential masking to the result
            (str/dict/list). This is the uniform security boundary - opt out with
            redact=False only for tools returning attacker-only data that
            _redact_alert_data already keeps visible under protect_victim.
        memo: If True, serve and store result snapshots through the shared memory
            engine. Off by default and only meaningful for read-only, deterministic
            tools that publish a ``ToolOutcome`` with ``cacheable=True``.
        required_permission: Permission a caller must hold to read a snapshot of this
            tool. Part of the security partition, never taken from the request.
        precheck: Optional ``params -> PreOutcome`` deciding eligibility and supplying
            the window and environment dimensions that enter the fingerprint.
    Returns:
        A decorator that wraps the async function and registers it with FastMCP.
    """
    ann = dict(_READ_ONLY_ANNOTATIONS)
    if annotations:
        ann.update(annotations)

    def decorator(func):
        # Keep the declared signature so the wrapper still accepts the input model.
        try:
            _sig = inspect.signature(func)
        except (ValueError, TypeError):
            _sig = None

        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            _t0 = time.monotonic()
            params = args[0] if args else None

            if audit:
                pd = _make_params_dict(params)
                _audit_log(name, {k: v for k, v in pd.items()
                                  if k not in SECRET_PARAM_KEYS})

            # Lookup happens before the tool runs, and a hit returns without it. Any
            # memory failure leaves `begin.replay` None and the call proceeds.
            begin = None
            if memo:
                begin = await memory_engine.begin(
                    memory_engine.MemoPolicy(name, required_permission,
                                             memory_engine.render_class_for(params),
                                             precheck), params)
                if begin.replay is not None:
                    # A replay is output too: it goes through the same ceiling as a
                    # fresh response. Redaction is not re-applied (the stored body is
                    # already sanitized and the layers are not idempotent).
                    replay = begin.replay
                    if truncate and not _FULL_PAYLOAD.get():
                        replay_bypass = (
                            getattr(params, "bypass_character_limit", False)
                            if params is not None
                            and hasattr(params, "bypass_character_limit") else False)
                        replay = _truncate_if_needed(replay, bypass=replay_bypass)
                    return replay

            try:
                # call. BlueTeamMCPError propagates on purpose: returning it as text
                # made the MCP client report isError=false, so an upstream failure
                # looked like a successful call to the LLM. FastMCP converts any
                # exception that escapes a tool into an isError=true result.
                try:
                    result = await func(*args, **kwargs)
                except BlueTeamMCPError:
                    metrics.record_timing(name, (time.monotonic() - _t0) * 1000)
                    raise

                metrics.record_timing(name, (time.monotonic() - _t0) * 1000)

                # post-call: redact (default ON uniform security boundary)
                if redact:
                    result = _redact_alert_data(result, params=params)

                # Store only what the tool declared complete and cacheable, and only
                # after redaction, so a raw body can never reach the store.
                if begin is not None and begin.capture is not None:
                    await memory_engine.commit(begin.capture, result)

                # Opt-in PY TOON: encode only after redaction. A TOON string returned
                # by the tool is already size-capped; truncating it corrupts the format.
                if getattr(params, "response_format", None) == "toon":
                    if not isinstance(result, str):
                        limit = (CHARACTER_LIMIT
                                 if (truncate and not _FULL_PAYLOAD.get()) else None)
                        result = encode_toon(result, limit=limit)
                    return result

                if not isinstance(result, str):
                    result = json.dumps(result, indent=2, ensure_ascii=False)

                # post-call: truncate (nearly always; in-process callers need it all)
                if truncate and not _FULL_PAYLOAD.get():
                    bypass_char = (
                        getattr(params, "bypass_character_limit", False)
                        if params is not None and hasattr(params, "bypass_character_limit")
                        else False
                    )
                    result = _truncate_if_needed(result, bypass=bypass_char)

                return result
            finally:
                # The adapter owns the outcome lifetime: reset here so a tool error, a
                # cancellation, a failed commit, or an early return all leave the
                # ContextVar as they found it.
                if begin is not None and begin.capture is not None:
                    memory_engine.reset_outcome(begin.capture.outcome_token)

        # Restore the declared signature; the wrapper's own is (*args, **kwargs).
        if _sig is not None:
            wrapper.__signature__ = _sig

        # Carry the original function's annotations and module so FastMCP's
        # func_metadata() can resolve Pydantic input-model types via the tool
        # module's import namespace (rather than this decorator module's).
        # functools.wraps already copies __annotations__, __module__, __name__,
        # __doc__, and __wrapped__, but under `from __future__ import annotations`
        # those are deferred strings, and FastMCP resolves via __globals__ (which is
        # read-only on Python 3.12+). Resolve the strings into real types here.
        def _resolve_annotations(anns, globalns):
            out = {}
            for k, v in (anns or {}).items():
                if isinstance(v, str):
                    try:
                        out[k] = eval(v, globalns)
                    except Exception:
                        out[k] = v  # unresolvable,leave as-is.
                else:
                    out[k] = v
            return out

        wrapper.__annotations__ = _resolve_annotations(func.__annotations__, func.__globals__)
        wrapper.__module__ = func.__module__

        return mcp.tool(name=name, annotations=ann)(wrapper)

    return decorator
