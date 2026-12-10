#!/usr/bin/env python3
"""
© NAuliajati - TangerangKota-CSIRT
Shared result-memory engine: identity derivation and orchestration.

This module owns every decision that turns a request into a stored snapshot. The
store below it (``core/memory_store.py``) owns persistence and the database
invariants; this layer owns what the identifiers mean:

- request identity ``memo_key``: one head per request shape and security context
- payload identity ``payload_id``: the sanitized bytes, content-addressed
- capture identity ``capture_gen``: one execution attempt, allocated before the tool
  runs so the number orders dispatch rather than completion
- snapshot identity ``snapshot_id`` / ``memref``: one capture, immutable

Content dedupe and snapshot versioning are deliberately separate: two captures of
the same bytes share a payload row and keep distinct references, because the
evidence behind them can differ while the sanitized body does not.

No tool is registered here and nothing imports the MCP tools. Wiring lives in the
decorator layer.
"""
from __future__ import annotations
import asyncio
import base64
import hashlib
import json
import logging
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Iterable, Mapping, Optional, Sequence

from mcp_server.core import memory_store
from mcp_server.core.audit import SECRET_PARAM_KEYS, _audit_log, _truncate_if_needed
from mcp_server.core.config import config
from mcp_server.core.server_auth import memory_identity

SCOPE_TO_PERMISSION = {
    "wazuh:read": "read",
    "wazuh:write": "write",
    "threatintel:report": "report",
}

RENDER_CLASSES = ("structured", "markdown")

# Presentation and control parameters: they change how a cached body is rendered or
# whether the cache is consulted, never which body was produced.
CONTROL_KEYS = frozenset({"refresh", "bypass_character_limit"})

# Privileged reveal modes. A request carrying any of these is never cached and never
# serves a cached body: the stored copy is sanitized under the policy of its capture
# and cannot be un-masked. ``forensic_token`` is dropped even though it is not a
# boolean, but it must not reach a key, a row, or an audit line.
PRIVILEGED_KEYS = frozenset({"bypass_redaction", "forensic_full_output", "forensic_token",
                             "redaction_policy", "reveal_owned", "reveal_identities",
                             "reveal_owned_domains", "reveal_ident"})
_PRIVILEGED_TRUE_KEYS = ("bypass_redaction", "forensic_full_output", "reveal_owned",
                         "reveal_identities", "reveal_owned_domains", "reveal_ident",
                         "bypass_character_limit")

# Case-insensitive by protocol; everything else stays byte-exact, because a Sigma
# body, a KQL query and a file path all change meaning under case folding.
IP_FIELDS = frozenset({"ip", "srcip", "dstip", "src_ip", "dst_ip", "source_ip",
                       "destination_ip"})
HOST_FIELDS = frozenset({"host", "hostname", "domain", "fqdn"})

MANIFEST_REQUIRED_FIELDS = ("source", "data_namespace", "index_name", "doc_id",
                            "doc_timestamp", "doc_sha256")


logger = logging.getLogger("blue_team_mcp.memory_engine")


class MemoryEngineError(Exception):
    """An input the engine refuses to turn into an identity."""


def canonical_json(value) -> str:
    """The one serialization used for every hash in this module.

    Sorted keys, no insignificant whitespace, UTF-8 preserved rather than escaped.
    Deterministic for JSON-native values, which is all an identity input may be.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      default=str)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _strict_canonical(value: Any) -> Optional[str]:
    """Deterministic JSON text for identity comparison, or None when not JSON-native.

    ``canonical_json`` carries ``default=str`` for stable hashing; that would coerce
    a datetime into a string and let a payload compare equal to something it is not.
    Here coercion is refused, so an unserializable value fails the comparison rather
    than being flattened into a passing one.
    """
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError):
        return None


def _privileged_in(value: Any) -> Optional[str]:
    """Privileged marker at any depth. Returns the key name, never the value."""
    if isinstance(value, Mapping):
        for key in _PRIVILEGED_TRUE_KEYS:
            if value.get(key):
                return key
        token = value.get("forensic_token")
        if isinstance(token, str) and token.strip():
            return "forensic_token"
        policy = value.get("redaction_policy")
        if isinstance(policy, str) and policy.strip():
            return f"redaction_policy={policy.strip()}"
        children = value.values()
    elif isinstance(value, (list, tuple)):
        children = value
    else:
        return None
    for child in children:
        found = _privileged_in(child)
        if found:
            return found
    return None


def privileged_reason(params: Optional[Mapping]) -> Optional[str]:
    """The first privileged reveal mode in ``params``, at any depth, or None.

    Nested parameters are scanned because a tool may group options under a sub-model;
    a forensic token there is the same authority as one at the top level. A
    non-default ``redaction_policy`` counts too: ``raw`` is the obvious one, but
    ``protect_victim`` produces a body that a ``full`` replay would not, so it is a
    different capture rather than a cache hit. Only the key name is returned.
    """
    if not params:
        return None
    if not isinstance(params, Mapping):
        return None
    return _privileged_in(params)


def _normalize_ip(value):
    if not isinstance(value, str):
        return value
    import ipaddress
    try:
        return ipaddress.ip_address(value.strip()).compressed
    except ValueError:
        return value


def _normalize_host(value):
    if not isinstance(value, str):
        return value
    return value.strip().casefold().rstrip(".")


def canonical_params(params: Optional[Mapping]) -> dict:
    """Request parameters as they enter a fingerprint.

    Control and privileged keys are removed; IP fields are compressed; host and
    domain fields are case-folded. Everything else is kept exactly as supplied,
    including an absent key versus ``None`` versus ``""``, which stay three
    different requests.
    """
    if params is None:
        return {}
    if not isinstance(params, Mapping):
        raise MemoryEngineError(f"params must be a mapping (got {type(params).__name__})")
    out = {}
    for key, value in params.items():
        if key in CONTROL_KEYS or key in PRIVILEGED_KEYS:
            continue
        if key in IP_FIELDS:
            out[key] = _normalize_ip(value)
        elif key in HOST_FIELDS:
            out[key] = _normalize_host(value)
        else:
            out[key] = value
    return out


def security_partition(principal_hash: str, tenant_id: str, data_namespace: str,
                       required_permission: str) -> str:
    """Who may read a row. Identity only: no policy state, so tightening a
    redaction policy cannot orphan history that is already sanitized."""
    for name, value in (("principal_hash", principal_hash), ("tenant_id", tenant_id),
                        ("data_namespace", data_namespace),
                        ("required_permission", required_permission)):
        if not value:
            raise MemoryEngineError(f"{name} must not be empty")
    return _sha256(canonical_json([principal_hash, tenant_id, data_namespace,
                                   required_permission]))


def policy_fingerprint(*, policy: str, layer_flags: Sequence[bool], reveal_identities: bool,
                       salt_hash: str, owned_domains_hash: str) -> str:
    """How a body was sanitized. Keys the cache, never gates access."""
    if not policy:
        raise MemoryEngineError("policy must not be empty")
    flags = [bool(flag) for flag in layer_flags]
    return _sha256(canonical_json([policy, flags, bool(reveal_identities),
                                   salt_hash or "", owned_domains_hash or ""]))


def request_key(*, security_partition: str, policy_fingerprint: str, tool_name: str,
                required_permission: str, render_class: str, params: Mapping,
                window: Optional[Sequence[str]] = None,
                env_dims: Optional[Mapping] = None) -> str:
    """``memo_key``: the fingerprint of one request shape in one security context.

    Computable before execution: every input is request data. ``render_class`` is a
    coarse class (``structured`` or ``markdown``), not the literal format, because a
    structured body can be re-rendered as JSON or TOON while a markdown body cannot.
    """
    if render_class not in RENDER_CLASSES:
        raise MemoryEngineError(
            f"render_class must be one of {RENDER_CLASSES} (got {render_class!r})")
    if not tool_name or not security_partition or not policy_fingerprint:
        raise MemoryEngineError("tool_name, security_partition and policy_fingerprint "
                                "must not be empty")
    resolved_window = list(window) if window else None
    if resolved_window is not None and len(resolved_window) != 2:
        raise MemoryEngineError("window must be (start, end) or None")
    return _sha256(canonical_json({
        "security_partition": security_partition,
        "policy_fingerprint": policy_fingerprint,
        "tool_name": tool_name,
        "required_permission": required_permission,
        "render_class": render_class,
        "params": canonical_params(params),
        "window": resolved_window,
        "env_dims": dict(env_dims or {}),
    }))


def evidence_manifest(locators: Optional[Iterable[Mapping]]) -> tuple[str, str]:
    """The manifest formula lives in the store, which must verify it on write."""
    return memory_store.evidence_manifest(locators)


def derive_payload_id(security_partition: str, tool_name: str, payload_text: str) -> str:
    """Content identity. Two captures of identical bytes share this id."""
    return _sha256(canonical_json([security_partition, tool_name, payload_text]))


def derive_snapshot_id(*, capture_gen: int, memo_key: str, payload_id: str,
                       evidence_manifest_hash: str, policy_fingerprint: str,
                       window_start: str = "", window_end: str = "",
                       cursor_hash: str = "", records_total: Optional[int] = None) -> str:
    """Snapshot identity. Includes the capture generation, so re-capturing an
    earlier result produces a new reference instead of reactivating the old one."""
    if not isinstance(capture_gen, int) or capture_gen < 1:
        raise MemoryEngineError(f"capture_gen must be a positive integer "
                                f"(got {capture_gen!r})")
    return _sha256(canonical_json([capture_gen, memo_key, payload_id,
                                   evidence_manifest_hash, policy_fingerprint,
                                   window_start, window_end, cursor_hash,
                                   records_total]))


def derive_memref(snapshot_id: str) -> str:
    """Opaque handle for one snapshot. Not a credential: every read re-checks the
    caller's security partition."""
    if not snapshot_id:
        raise MemoryEngineError("snapshot_id must not be empty")
    raw = bytes.fromhex(snapshot_id)
    return "mem:" + base64.b32encode(raw).decode("ascii").lower().rstrip("=")[:26]


def record(*, capture_gen: int, memo_key: str, security_partition: str,
           policy_fingerprint: str, tool_name: str, payload, stored_text: Optional[str] = None,
           evidence_manifest_hash: str, manifest_state: str,
           window_start: str = "", window_end: str = "", cursor: str = "",
           records_total: Optional[int] = None, records_returned: Optional[int] = None,
           retention_class: str = "memo", ttl_seconds: Optional[int] = None) -> dict:
    """Derive the identities and hand the capture to the store."""
    # Identity comes from the canonical form, so two renderings of the same object
    # dedupe to one payload. The stored text is what the tool actually emitted, so a
    # replay can reproduce the caller's own rendering rather than a reformatted one.
    canonical_text = payload if isinstance(payload, str) else canonical_json(payload)
    payload_text = stored_text if stored_text is not None else canonical_text
    payload_id = derive_payload_id(security_partition, tool_name, canonical_text)
    cursor_hash = _sha256(cursor) if cursor else ""
    snapshot_id = derive_snapshot_id(
        capture_gen=capture_gen, memo_key=memo_key, payload_id=payload_id,
        evidence_manifest_hash=evidence_manifest_hash,
        policy_fingerprint=policy_fingerprint, window_start=window_start,
        window_end=window_end, cursor_hash=cursor_hash, records_total=records_total)
    memref = derive_memref(snapshot_id)
    result = memory_store.record_capture(
        capture_gen=capture_gen, memo_key=memo_key,
        security_partition=security_partition, policy_fingerprint=policy_fingerprint,
        tool_name=tool_name, payload_id=payload_id, payload_content=payload_text,
        memref=memref, snapshot_id=snapshot_id,
        evidence_manifest_hash=evidence_manifest_hash,
        manifest_state=manifest_state, window_start=window_start,
        window_end=window_end, cursor_hash=cursor_hash,
        records_total=records_total, records_returned=records_returned,
        retention_class=retention_class, ttl_seconds=ttl_seconds)
    if result.get("status") == "ok":
        result["payload_id"] = payload_id
        result["payload_text"] = payload_text
    return result


def lookup(memo_key: str) -> Optional[dict]:
    """The current snapshot for a request, or None when absent or expired."""
    head = memory_store.current_head(memo_key)
    if not head:
        return None
    return resolve(head.get("current_memref", ""))


def resolve(memref: str) -> Optional[dict]:
    """One snapshot plus its payload, or None when missing or expired."""
    snapshot = memory_store.get_snapshot(memref)
    if snapshot is None:
        return None
    if snapshot.get("expires_at") and snapshot["expires_at"] <= memory_store.now_iso():
        return None
    payload = memory_store.get_payload(snapshot["payload_id"])
    if payload is None:
        return None
    return {"memref": snapshot["memref"], "snapshot": snapshot,
            "payload_text": payload["content"],
            "payload": json.loads(payload["content"]),
            "payload_bytes": payload["content_bytes"]}


# Tool integration
#
# Two registration paths, one implementation. ``@blueteam_tool(memo=True)`` and
# ``@memoized(...)`` both call ``begin()`` before the tool runs and ``commit()``
# after it returns; everything between those two calls lives here.
#
# Fail-closed defaults: a tool that publishes no outcome is treated as
# ``completeness="unknown"`` and is never cached, and a request in any privileged
# reveal mode never looks up a snapshot and never writes one.

COMPLETENESS_STATES = ("complete", "partial", "failed_shards", "error", "timeout",
                       "unknown")

# One capture attempt. ``capture_gen`` is allocated before the tool runs, so the
# ordering of writes reflects dispatch rather than whichever tool finished first.
@dataclass(frozen=True)
class CaptureContext:
    capture_gen: int
    memo_key: str
    security_partition: str
    policy_fingerprint: str
    policy: "MemoPolicy"
    response_format: str
    window_start: str = ""
    window_end: str = ""
    # Set by begin(), cleared by commit(): the adapter never has to know that the
    # outcome lives on a ContextVar, and a tool that forgets to clean up cannot leak
    # one call's outcome into the next.
    outcome_token: Any = field(default=None, repr=False, compare=False)


@dataclass
class BeginResult:
    status: str                      # hit | ok | disabled | unauthenticated | ineligible | forbidden | error
    replay: Optional[str] = None
    capture: Optional[CaptureContext] = None
    detail: dict = field(default_factory=dict)


@dataclass(frozen=True)
class MemoPolicy:
    """Per-tool memoization declaration, built by the adapter on every call.

    ``precheck`` is optional and runs before execution: it decides eligibility and
    supplies the environment dimensions and the absolute window. Whether that window
    also keys the request is ``window_in_key``: a tool whose caller passes a *relative*
    window (``since="24h"``) records the resolved bounds on the capture but must not
    key on them, or every call would resolve to a slightly different window and no
    replay would ever happen. Defaults to True, so nothing changes unless a tool asks.
    """
    tool_name: str
    required_permission: str = "read"
    render_class: str = "structured"
    precheck: Optional[Any] = field(default=None, compare=False, repr=False)
    window_in_key: bool = True


@dataclass
class PreOutcome:
    """Declared before execution: whether this request may be cached at all."""
    eligible: bool = True
    reason: str = ""
    env_dims: dict = field(default_factory=dict)
    window: Optional[tuple] = None


@dataclass
class AnalysisScope:
    """The structured conclusion a tool wants recorded, if any.

    ``claim_class`` says what kind of statement this is, and the store refuses the
    unsupported combinations: an ``observed_fact`` needs a complete evidence
    manifest, and an ``inferred_assessment`` needs a confidence. An inference can
    therefore never be filed as verified source evidence.
    """
    analysis_type: str
    claim_class: str
    subject: str
    verdict: str = ""
    confidence: Optional[float] = None
    summary: str = ""


@dataclass
class ToolOutcome:
    """Declared by the tool after execution: what it produced, and whether it is
    safe to store. The default is deliberately not cacheable."""
    completeness: str = "unknown"
    cacheable: bool = False
    payload: Any = None
    evidence_locators: Optional[list] = None
    records_total: Optional[int] = None
    records_returned: Optional[int] = None
    analysis: Optional[AnalysisScope] = None


_OUTCOME: ContextVar[Optional[ToolOutcome]] = ContextVar("blue_team_tool_outcome",
                                                         default=None)


def set_outcome(outcome: ToolOutcome):
    """Publish the outcome for the current call.

    A tool calls this and does not reset: ``begin()`` installs the empty outcome and
    ``commit()`` clears it, so the lifetime belongs to the engine. Resetting inside a
    tool would discard the outcome before the store can read it.
    """
    return _OUTCOME.set(outcome)


def reset_outcome(token) -> None:
    _OUTCOME.reset(token)


def current_outcome() -> ToolOutcome:
    return _OUTCOME.get() or ToolOutcome()


# Distinguishable from an empty mapping: a caller that could not be read is not a
# caller with no parameters, and memory must refuse rather than assume the latter.
_EXTRACTION_FAILED = object()


def _param_mapping(params: Any) -> Any:
    """Every parameter as supplied, secrets included. Detection only, never storage.

    Returns ``{}`` for ``None``, a dict for a model or mapping, and the
    ``_EXTRACTION_FAILED`` sentinel when the parameters cannot be read at all. An
    empty dict means "no parameters"; the sentinel means "unknown", and unknown is
    never eligible for memory.
    """
    if params is None:
        return {}
    if hasattr(params, "model_dump"):
        try:
            # Conversion is inside the guard: a mapping whose iteration raises is a
            # failed extraction, not an empty parameter set.
            dumped = params.model_dump()
            return dict(dumped) if isinstance(dumped, Mapping) else _EXTRACTION_FAILED
        except Exception:
            logger.warning("memory_engine: parameter extraction failed; memory disabled")
            return _EXTRACTION_FAILED
    if isinstance(params, Mapping):
        try:
            return dict(params)
        except Exception:
            return _EXTRACTION_FAILED
    return _EXTRACTION_FAILED


def _scrub(value: Any) -> Any:
    """Drop secret keys at every depth, preserving everything else.

    ``forensic_token`` is an operator credential wherever it appears. ``api_key`` and
    ``key`` are filtered at every depth too, for one policy rather than two; no
    schema this server ships uses ``key`` as a non-secret nested field.
    """
    if isinstance(value, Mapping):
        return {k: _scrub(v) for k, v in value.items() if k not in SECRET_PARAM_KEYS}
    if isinstance(value, list):
        return [_scrub(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_scrub(item) for item in value)
    return value


def clean_params(params: Any) -> dict:
    """Caller parameters minus anything that must not reach an audit, a key or a row."""
    mapping = _param_mapping(params)
    if mapping is _EXTRACTION_FAILED:
        return {}
    return _scrub(mapping)


def render_class_for(params: Any) -> str:
    fmt = str(getattr(params, "response_format", "") or "").lower()
    return "markdown" if fmt == "markdown" else "structured"


def response_format_for(params: Any) -> str:
    fmt = str(getattr(params, "response_format", "") or "").lower()
    return fmt if fmt in ("json", "toon", "markdown") else "json"


@lru_cache(maxsize=1)
def live_policy_fingerprint() -> str:
    """Redaction state as it is configured at import. Cached: config is frozen."""
    import mcp_server as server
    flags = (bool(getattr(server, "BLUETEAM_REDACT_EMAILS", False)),
             bool(getattr(server, "BLUETEAM_REDACT_PII", False)),
             bool(getattr(server, "BLUETEAM_REDACT_DOMAINS", False)),
             bool(getattr(server, "BLUETEAM_REDACT_LOCATIONS", False)),
             bool(getattr(server, "BLUETEAM_REDACT_IDENTITIES", False)),
             bool(getattr(server, "BLUETEAM_ALLOW_FORENSIC_BYPASS", False)))
    return policy_fingerprint(
        policy=str(getattr(server, "BLUETEAM_REDACTION_POLICY", "full") or "full"),
        layer_flags=flags,
        reveal_identities=False,
        salt_hash=_sha256(str(getattr(server, "BLUETEAM_REDACT_SALT", "") or "")),
        owned_domains_hash=_sha256(str(getattr(server, "BLUETEAM_OWNED_DOMAINS", "") or "")))


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _age_seconds(stamp: str) -> Optional[int]:
    try:
        then = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None
    return max(0, int((datetime.now(timezone.utc) - then).total_seconds()))


def freshness_state(window_end: str) -> str:
    """``open_window`` or ``settled_after_configured_lag``.

    The lag is an assumption, not a measured watermark; the replay prints it rather
    than implying the window is complete.
    """
    if not window_end:
        return "open_window"
    lag = int(getattr(config.memory, "memo_ingest_lag_seconds", 900) or 0)
    try:
        end = datetime.strptime(window_end, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return "open_window"
    settled = (datetime.now(timezone.utc) - end).total_seconds() >= lag
    return "settled_after_configured_lag" if settled else "open_window"


def replay_meta(snapshot: Mapping) -> dict:
    """Replay provenance. ``captured_at`` is when the snapshot was stored, and it is
    the only field a reader should use to judge how old the body is.

    ``stored_at`` is kept because it is part of the published replay contract; the two
    always carry the same value.
    """
    return {
        "hit": True,
        "replay": True,
        "memref": snapshot["memref"],
        "fingerprint": str(snapshot["snapshot_id"])[:12],
        "captured_at": snapshot["created_at"],
        "stored_at": snapshot["created_at"],
        "age_seconds": _age_seconds(snapshot["created_at"]),
        "window": {"from": snapshot["window_start"], "to": snapshot["window_end"]},
        "freshness": freshness_state(snapshot["window_end"]),
        "ingest_lag_assumed_seconds": int(
            getattr(config.memory, "memo_ingest_lag_seconds", 900) or 0),
        "capture_gen": snapshot["created_gen"],
    }


def render_replay(render_class: str, payload_text: str, meta: Mapping,
                  response_format: str) -> str:
    """Render a stored payload for a replay.

    Structured payloads keep their field names; ``_replay`` is the only key added.
    A body that is not an object (a list or a scalar) is wrapped as
    ``{"_replay": ..., "payload": <body>}`` instead of being returned verbatim: a
    replay that is byte-identical to a fresh answer hides its own age, and age is the
    one thing a replay must never conceal. Markdown bodies are returned verbatim after
    a metadata block and a separator, so the body itself stays byte-identical to the
    fresh response.
    """
    if render_class == "markdown":
        block = json.dumps(dict(meta), indent=2, ensure_ascii=False)
        return f"{block}\n---\n{payload_text}"
    try:
        body = json.loads(payload_text)
    except (TypeError, ValueError):
        return payload_text
    if isinstance(body, dict):
        merged = {"_replay": dict(meta), **body}
    else:
        merged = {"_replay": dict(meta), "payload": body}
    if response_format == "toon":
        from mcp_server.core.toon import encode_toon
        return encode_toon(merged)
    return json.dumps(merged, indent=2, ensure_ascii=False)


def scope_for_permission(permission: str) -> str:
    """The canonical scope that grants one partition permission."""
    for scope, name in SCOPE_TO_PERMISSION.items():
        if name == permission:
            return scope
    return permission


def has_permission(identity, permission: str) -> bool:
    return scope_for_permission(permission) in identity.scopes


def _caller_partitions(identity) -> set[str]:
    """Every partition this caller may read, one per scope it actually holds."""
    tenant = str(getattr(config.memory, "tenant_id", "default") or "default")
    namespace = str(getattr(config.memory, "data_namespace", "") or "")
    if not namespace:
        return set()
    return {security_partition(identity.principal_hash, tenant, namespace, permission)
            for permission in authorized_permissions(identity)}


# Transitional shared bucket. Rows written before the partition stamp existed, and
# PDF ingestion today, live here. It is a legacy location, not a security boundary.
LEGACY_SHARED_PARTITION = "default"


def generic_partitions() -> Optional[list[str]]:
    """Partitions a generic, non-case RAG read may use, or None when refused.

    Bound to the caller's derived partition plus the legacy shared bucket, so a T2
    deployment keeps every corpus it can read today while a second principal's
    partition stays out of reach.

    None means refuse, not "everything": a caller with no identity, no read scope, or
    no configured data namespace gets nothing. Defaulting such a caller to the legacy
    bucket would hand it the corpus on the strength of not having authenticated.
    """
    identity = memory_identity()
    if identity is None:
        return None
    if "read" not in authorized_permissions(identity):
        return None
    if not str(getattr(config.memory, "data_namespace", "") or ""):
        return None
    return [caller_partition(identity, "read"), LEGACY_SHARED_PARTITION]


def caller_partition(identity, required_permission: str) -> str:
    tenant = str(getattr(config.memory, "tenant_id", "default") or "default")
    namespace = str(getattr(config.memory, "data_namespace", "") or "")
    return security_partition(identity.principal_hash, tenant, namespace,
                              required_permission)


def _lookup_sync(memo_key: str, partition: str, render_class: str,
                 response_format: str) -> tuple[Optional[str], Optional[dict]]:
    head = memory_store.current_head(memo_key)
    if not head or head.get("security_partition") != partition:
        return None, None
    snapshot = memory_store.get_snapshot(head.get("current_memref", ""))
    if snapshot is None or snapshot.get("security_partition") != partition:
        return None, None
    if snapshot.get("expires_at") and snapshot["expires_at"] <= memory_store.now_iso():
        return None, None
    payload = memory_store.get_payload(snapshot["payload_id"])
    if payload is None:
        return None, None
    meta = replay_meta(snapshot)
    return render_replay(render_class, payload["content"], meta, response_format), meta


async def begin(policy: MemoPolicy, params: Any) -> BeginResult:
    """Decide whether this call may be served from memory, and reserve its generation.

    Never raises: every failure becomes a status the caller ignores, so the tool runs
    exactly as it would without memory.
    """
    try:
        if not memory_store.is_result_memory_enabled():
            return BeginResult(status="disabled")
        identity = memory_identity()
        if identity is None:
            return BeginResult(status="unauthenticated")
        if not has_permission(identity, policy.required_permission):
            return BeginResult(status="forbidden")
        # One extraction, two uses: detection needs the parameters as supplied,
        # because the token is stripped from the sanitized copy. A caller that cannot
        # be read is unknown, not empty, so memory refuses instead of guessing.
        original = _param_mapping(params)
        if original is _EXTRACTION_FAILED:
            return BeginResult(status="ineligible",
                               detail={"reason": "parameter_extraction_failed"})
        reason = privileged_reason(original)
        raw = _scrub(original)
        if reason:
            return BeginResult(status="ineligible", detail={"reason": reason})
        pre = PreOutcome()
        if policy.precheck is not None:
            pre = policy.precheck(params) or PreOutcome()
            if not pre.eligible:
                return BeginResult(status="ineligible", detail={"reason": pre.reason})

        partition = caller_partition(identity, policy.required_permission)
        policy_fp = live_policy_fingerprint()
        fmt = response_format_for(params)
        key = request_key(security_partition=partition, policy_fingerprint=policy_fp,
                          tool_name=policy.tool_name,
                          required_permission=policy.required_permission,
                          render_class=policy.render_class, params=raw,
                          window=pre.window if policy.window_in_key else None,
                          env_dims=pre.env_dims)

        if not getattr(params, "refresh", False):
            replay, meta = await asyncio.to_thread(_lookup_sync, key, partition,
                                                   policy.render_class, fmt)
            if replay is not None:
                _audit_log(policy.tool_name, {k: str(v)[:100] for k, v in raw.items()},
                           detail={"memory": {"result": "hit",
                                              "memref": meta.get("memref"),
                                              "age_seconds": meta.get("age_seconds"),
                                              "capture_gen": meta.get("capture_gen")}},
                           phase="replay")
                return BeginResult(status="hit", replay=replay, detail=meta)

        capture_gen = await asyncio.to_thread(memory_store.allocate_capture_gen)
        window_start, window_end = (pre.window or ("", ""))
        outcome_token = _OUTCOME.set(ToolOutcome())
        return BeginResult(status="ok", capture=CaptureContext(
            capture_gen=capture_gen, memo_key=key, security_partition=partition,
            policy_fingerprint=policy_fp, policy=policy, response_format=fmt,
            window_start=window_start, window_end=window_end,
            outcome_token=outcome_token))
    except Exception as exc:  # noqa: BLE001 - memory is best-effort by contract
        logger.warning("memory_engine: lookup skipped (%s)", exc)
        return BeginResult(status="error", detail={"error": type(exc).__name__})


def _payload_from_result(capture: CaptureContext, result: Any):
    """``(payload, canonical_text, stored_text)`` or ``(None, None, None)``.

    The canonical form is the identity input; the stored text is what the caller
    actually received, so a replay reproduces that rendering instead of a
    reformatted one.
    """
    outcome = current_outcome()
    if capture.policy.render_class == "markdown":
        text = result if isinstance(result, str) else str(result)
        return text, text, text
    payload = outcome.payload
    if payload is None:
        if isinstance(result, (dict, list)):
            payload = result
        else:
            try:
                payload = json.loads(result)
            except (TypeError, ValueError):
                return None, None, None
    canonical_text = canonical_json(payload)
    if isinstance(result, str):
        try:
            parsed = json.loads(result)
        except (TypeError, ValueError):
            return None, None, None
        # Canonical text, not Python equality: ``{"n": 1} == {"n": True}`` is true
        # but the two render differently, and the stored bytes must be the delivered
        # bytes. ``sort_keys`` keeps key order from counting as a difference. A side
        # that could not be serialized rejects the pair; two failures are not a match.
        payload_json = _strict_canonical(payload)
        result_json = _strict_canonical(parsed)
        if payload_json is None or result_json is None:
            return None, None, None
        if payload_json != result_json:
            return None, None, None
        stored_text = result
    else:
        # For a dict/list the decorator redacts the return value and leaves the
        # published outcome untouched. If the two render differently, the published
        # one is not what the caller saw, so it cannot be stored; redacting it here
        # would run the layer twice and corrupt the masks.
        payload_json = _strict_canonical(payload)
        result_json = _strict_canonical(result)
        if payload_json is None or result_json is None:
            return None, None, None
        if payload_json != result_json:
            return None, None, None
        stored_text = json.dumps(payload, indent=2, ensure_ascii=False)
    return payload, canonical_text, stored_text


async def commit(capture: CaptureContext, result: Any) -> dict:
    """Store the capture when the tool declared it complete and cacheable."""
    try:
        outcome = current_outcome()
        if outcome.completeness not in COMPLETENESS_STATES:
            return {"status": "ineligible", "reason": "bad_completeness"}
        if outcome.completeness != "complete":
            return {"status": "ineligible", "reason": f"completeness={outcome.completeness}"}
        if not outcome.cacheable:
            return {"status": "ineligible", "reason": "tool_declared_not_cacheable"}
        payload, canonical_text, stored_text = _payload_from_result(capture, result)
        if canonical_text is None:
            return {"status": "ineligible", "reason": "payload_render_mismatch"}
        manifest_hash, manifest_state = evidence_manifest(outcome.evidence_locators)
        if manifest_state == "unknown":
            return {"status": "ineligible", "reason": "manifest_unknown"}
        stored = await asyncio.to_thread(
            record,
            capture_gen=capture.capture_gen, memo_key=capture.memo_key,
            security_partition=capture.security_partition,
            policy_fingerprint=capture.policy_fingerprint,
            tool_name=capture.policy.tool_name, payload=payload,
            stored_text=stored_text,
            evidence_manifest_hash=manifest_hash, manifest_state=manifest_state,
            window_start=capture.window_start, window_end=capture.window_end,
            records_total=outcome.records_total,
            records_returned=outcome.records_returned)
        result = {"status": stored.get("status", "ok"), "memref": stored.get("memref"),
                  "capture_gen": capture.capture_gen}
        if result["status"] == "capacity":
            # Admission control, not a storage failure: the tool's own result is
            # returned unchanged. Counts and the generation only - a partition id has
            # no business in an audit line, and neither does a payload.
            _audit_log(capture.policy.tool_name, {},
                       detail={"memory": {"result": "capacity",
                                          "cap": stored.get("cap"),
                                          "live": stored.get("live"),
                                          "capture_gen": capture.capture_gen}},
                       phase="memory", record_metric=False)
            return result
        if result["status"] == "ok" and outcome.analysis is not None:
            result["analysis"] = await _record_analysis(
                capture, outcome, payload_id=stored.get("payload_id", ""),
                stored_text=stored_text, manifest_hash=manifest_hash,
                manifest_state=manifest_state)
        return result
    except Exception as exc:  # noqa: BLE001 - storage failures are not tool failures
        logger.warning("memory_engine: store skipped (%s)", exc)
        return {"status": "error", "error": type(exc).__name__}


async def fetch(memref: str) -> dict:
    """Resolve a reference for the current caller, or report why it cannot.

    The reference is not a credential: the snapshot must belong to one of the
    caller's own security partitions, checked here and not only at lookup time.
    """
    try:
        if not memory_store.is_result_memory_enabled():
            return {"status": "disabled"}
        identity = memory_identity()
        if identity is None:
            return {"status": "unauthenticated"}
        snapshot = await asyncio.to_thread(memory_store.get_snapshot, memref)
        if snapshot is None:
            return {"status": "not_found"}
        if snapshot["security_partition"] not in _caller_partitions(identity):
            return {"status": "not_found"}
        if snapshot.get("expires_at") and snapshot["expires_at"] <= memory_store.now_iso():
            return {"status": "expired", "captured_at": snapshot["created_at"]}
        payload = await asyncio.to_thread(memory_store.get_payload, snapshot["payload_id"])
        if payload is None:
            return {"status": "not_found", "reason": "content_expired"}
        return {"status": "ok", "snapshot": snapshot, "payload_text": payload["content"],
                "payload_bytes": payload["content_bytes"]}
    except Exception as exc:  # noqa: BLE001
        logger.warning("memory_engine: fetch failed (%s)", exc)
        return {"status": "error", "error": type(exc).__name__}


def _capped(result: Any, params: Any) -> Any:
    """Apply the transport ceiling to a memoized response.

    The same rule ``@blueteam_tool`` already applies, so the two registration paths
    cannot hand a caller different output sizes for the same body: the caller sees at
    most ``CHARACTER_LIMIT``, the store keeps the full result, and an over-cap JSON
    document becomes a valid JSON size notice rather than a sliced one. Skipped for
    TOON (slicing corrupts the format) and for non-strings that FastMCP serializes
    itself.
    """
    if not isinstance(result, str):
        return result
    if str(getattr(params, "response_format", "") or "").lower() == "toon":
        return result
    return _truncate_if_needed(
        result, bypass=bool(getattr(params, "bypass_character_limit", False)))


def memoized(*, tool_name: str, required_permission: str = "read",
             precheck: Optional[Any] = None, window_in_key: bool = True):
    """Adapter for a function registered through ``@mcp.tool(...)``.

    Apply it *under* the registration decorator::

        @mcp.tool(name="my_tool", annotations={...})
        @memoized(tool_name="my_tool")
        async def my_tool(params: MyInput) -> str: ...

    It runs the same engine calls as ``@blueteam_tool(memo=True)``: one lookup before
    the tool, one store after it. It does not redact. A tool using this path is
    responsible for sanitizing its own output, and the engine stores only the payload
    the tool publishes in its ``ToolOutcome``.

    PEP 563 deferred annotations are resolved here for the same reason
    ``blueteam_tool`` resolves them: FastMCP builds the schema from this signature.
    """
    import functools
    import inspect
    import logging as _logging
    _log = _logging.getLogger("blue_team_mcp.memory_engine")

    def decorator(func):
        try:
            sig = inspect.signature(func)
        except (TypeError, ValueError):
            sig = None

        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            params = args[0] if args else next(iter(kwargs.values()), None)
            policy = MemoPolicy(tool_name, required_permission,
                                render_class_for(params), precheck,
                                window_in_key=window_in_key)
            started = await begin(policy, params)
            if started.replay is not None:
                # begin() already wrote the replay audit entry; logging here as well
                # would give one invocation two records.
                return _capped(started.replay, params)
            # A miss has no entry yet, and this adapter has no decorator audit of its
            # own, so the call would otherwise be invisible in the trail.
            _audit_log(tool_name, {key: str(value)[:100]
                                   for key, value in clean_params(params).items()})
            try:
                result = await func(*args, **kwargs)
                if started.capture is not None:
                    await commit(started.capture, result)
                return _capped(result, params)
            finally:
                if started.capture is not None:
                    reset_outcome(started.capture.outcome_token)

        resolved = {
            key: (eval(value, func.__globals__)  # noqa: S307 - same file's globals
                  if isinstance(value, str) else value)
            for key, value in getattr(func, "__annotations__", {}).items()
        }
        if sig is not None:
            # Resolve the signature's annotations too, not only __annotations__. Under
            # PEP 563 both carry strings, and a consumer that reads __signature__ then
            # hands pydantic an unresolvable forward reference for the params model.
            try:
                sig = sig.replace(
                    parameters=[p.replace(annotation=resolved.get(p.name, p.annotation))
                                for p in sig.parameters.values()],
                    return_annotation=resolved.get("return", sig.return_annotation))
            except (TypeError, ValueError):
                pass
            wrapper.__signature__ = sig
        wrapper.__annotations__ = resolved
        wrapper.__module__ = func.__module__
        return wrapper

    return decorator


def _evidence_rows(locators: Optional[list], security_partition: str,
                   analysis_id: str) -> list:
    """Locator rows for the analysis, with a stable id per cited document.

    The id includes the citing analysis: two analyses in the same partition may cite
    the same Wazuh document, and each needs its own reference row. Without that, the
    second one silently lost its evidence and still reported a complete manifest.

    Only locators are stored: source, namespace, index, document id, timestamp and
    the hash of the original document. The document itself stays in the Indexer,
    which remains the authoritative copy.
    """
    rows = []
    for locator in locators or []:
        if not isinstance(locator, Mapping):
            continue
        fields = [str(locator.get(key) or "") for key in
                  ("source", "data_namespace", "index_name", "doc_id", "doc_timestamp",
                   "doc_sha256")]
        if not all(fields):
            continue
        ref_id = _sha256("|".join([security_partition, analysis_id] + fields))[:32]
        rows.append({"ref_id": ref_id, "source": fields[0],
                     "data_namespace": fields[1], "index_name": fields[2],
                     "doc_id": fields[3], "doc_timestamp": fields[4],
                     "doc_sha256": fields[5], "retrieval_state": "locatable"})
    return rows


async def _record_analysis(capture: CaptureContext, outcome: ToolOutcome, *,
                           payload_id: str, stored_text: str, manifest_hash: str,
                           manifest_state: str) -> dict:
    """Write the L2 revision and its RAG document. Best-effort, like the snapshot."""
    scope = outcome.analysis
    try:
        if not payload_id:
            return {"status": "ineligible", "reason": "no_payload"}
        kind = scope.subject.split(":", 1)[0] if ":" in scope.subject else ""
        if kind not in memory_store.SUBJECT_KINDS:
            return {"status": "ineligible", "reason": "bad_subject"}
        analysis_id = _sha256(canonical_json([
            capture.security_partition, capture.policy_fingerprint, scope.analysis_type,
            capture.memo_key, payload_id, manifest_hash]))[:40]
        source = f"analysis:{capture.security_partition[:12]}:{analysis_id}"
        result = await asyncio.to_thread(
            memory_store.record_analysis,
            analysis_id=analysis_id, analysis_type=scope.analysis_type,
            claim_class=scope.claim_class, subject=scope.subject, subject_kind=kind,
            security_partition=capture.security_partition,
            policy_fingerprint=capture.policy_fingerprint,
            params_hash=capture.memo_key, payload_id=payload_id,
            created_gen=capture.capture_gen,
            assessment_status=outcome.completeness,
            freshness_state=freshness_state(capture.window_end),
            evidence_manifest_hash=manifest_hash, manifest_state=manifest_state,
            summary=(scope.summary or "")[:1200], verdict=scope.verdict,
            confidence=scope.confidence, window_start=capture.window_start,
            window_end=capture.window_end, content_ref=source,
            evidence=_evidence_rows(outcome.evidence_locators,
                                    capture.security_partition, analysis_id),
            # Stated explicitly as well as defaulted in the store: the production
            # path should not depend on a fallback for its retention policy.
            ttl_seconds=int(getattr(config.memory, "analysis_ttl_seconds", 7776000)))
        if result.get("status") != "ok":
            return result
        state, detail = await _index_analysis(source, stored_text, capture, scope,
                                              analysis_id, result)
        await asyncio.to_thread(memory_store.set_analysis_index_state, analysis_id,
                                state, source)
        return {**result, "index_state": state, **detail}
    except Exception as exc:  # noqa: BLE001 - memory must not fail the tool
        logger.warning("memory_engine: analysis skipped (%s)", exc)
        return {"status": "error", "error": type(exc).__name__}


async def _index_analysis(source: str, stored_text: str, capture: CaptureContext,
                          scope: AnalysisScope, analysis_id: str,
                          result: dict) -> tuple:
    """Embed the revision into the RAG corpus, partitioned by security partition."""
    try:
        from mcp_server.core import rag_store
    except Exception as exc:  # noqa: BLE001
        return "skipped", {"index_detail": f"import:{type(exc).__name__}"}
    meta = {"analysis_id": analysis_id, "analysis_type": scope.analysis_type,
            "claim_class": scope.claim_class, "subject": scope.subject,
            "verdict": scope.verdict, "confidence": scope.confidence,
            "freshness_state": freshness_state(capture.window_end),
            "revision_of": result.get("revision_of", ""),
            "superseded_by": "", "captured_at": memory_store.now_iso(),
            "security_partition": capture.security_partition,
            "policy_fingerprint": capture.policy_fingerprint}
    try:
        inserted, status = await rag_store.add_documents(
            [{"source": source, "text": stored_text,
              "partition": capture.security_partition,
              "policy": capture.policy_fingerprint, "meta": meta}])
    except Exception as exc:  # noqa: BLE001
        return "failed", {"index_detail": f"{type(exc).__name__}"}
    if inserted:
        return "indexed", {"index_chunks": inserted}
    return ("skipped" if status in ("disabled", "empty") else "failed",
            {"index_detail": status or "no_chunks"})




# Context digest
#
# A derived, on-demand summary of the *metadata* of current analyses. It never
# restates a body, never merges claim classes, and never claims to be the evidence:
# it points at the analysis ids and their evidence counts. Nothing renders it on a
# schedule, and nothing pushes it into a model's context. The client asks for it.

DIGEST_CLAIM_ORDER = ("observed_fact", "enrichment", "analyst_conclusion",
                      "inferred_assessment")
DIGEST_CLAIM_TITLES = {
    "observed_fact": "Observed facts",
    "enrichment": "Enrichment",
    "analyst_conclusion": "Analyst conclusions",
    "inferred_assessment": "Machine inferences",
}


DIGEST_SUMMARY_CHARS = 200
"""Per-entry ceiling for the stored summary.

The digest exists to replace N full records with one bounded view, so an entry carries
the conclusion plus enough context to judge it, never the body behind it. The whole
entry is one string: ``_digest_fit`` can therefore only drop an analysis, never cut one
between its metadata and its summary.
"""


def _digest_line(hit: Mapping) -> str:
    confidence = ("n/a" if hit.get("confidence") is None
                  else f"{hit['confidence']:.2f}")
    head = (f"- `{hit['subject']}` · {hit['analysis_type']} · "
            f"verdict {hit['verdict'] or 'none'} · conf {confidence} · "
            f"{hit['freshness_state']} · {hit['created_at']} · "
            f"{hit['evidence_count']} ref(s) · id {hit['analysis_id'][:10]}")
    summary = " ".join(str(hit.get("summary") or "").split())
    if not summary:
        return head
    if len(summary) > DIGEST_SUMMARY_CHARS:
        summary = summary[:DIGEST_SUMMARY_CHARS - 1] + "\u2026"
    return f"{head}\n  {summary}"


def _digest_header(result: Mapping) -> str:
    parts = [f"searched {', '.join(result.get('searched_scopes') or []) or 'nothing'}"]
    if result.get("failed_scopes"):
        parts.append(f"unavailable: {', '.join(result['failed_scopes'])}")
    if result.get("capped_scopes"):
        parts.append(f"capped: {', '.join(result['capped_scopes'])}")
    state = "complete" if result.get("status") == "ok" else "incomplete"
    return f"Memory digest ({state}): " + "; ".join(parts)


def _digest_compose(header: str, sections: list, keeps: list, notes: list) -> str:
    lines = [header, ""]
    for (title, rows), keep in zip(sections, keeps):
        if keep <= 0:
            continue
        lines.append(title)
        lines.extend(rows[:keep])
    if notes:
        lines.append("")
        lines.extend(notes)
    return "\n".join(lines)


def _digest_fit(header: str, sections: list, notes: list, bound: int) -> tuple[str, bool]:
    """Largest prefix of entries whose full rendering fits ``bound``.

    Measured on the assembled string, so headings, separators and notes count too.
    Whole lines only; the smallest possible fallback is the header itself, cut to the
    ceiling with a marker rather than allowed to overflow.
    """
    total = sum(len(rows) for _title, rows in sections)
    for count in range(total, -1, -1):
        remaining, keeps = count, []
        for _title, rows in sections:
            take = min(remaining, len(rows))
            keeps.append(take)
            remaining -= take
        text = _digest_compose(header, sections, keeps, notes)
        if len(text) <= bound:
            return text, count < total
    marker = "…"
    return (header if len(header) + len(marker) <= bound else header[:bound - 1]) + marker, True


async def build_digest(query: str, *, top_k: int = 8, max_chars: int = 2000,
                       analysis_type: Optional[str] = None,
                       claim_class: Optional[str] = None,
                       subject: Optional[str] = None,
                       since: Optional[str] = None) -> dict:
    """Render a bounded digest of current analyses for the caller's own scopes.

    A digest is derived: it carries subjects, verdicts, confidence, freshness,
    evidence counts and analysis ids, grouped by claim class and nothing else. The
    stored bodies and the original evidence stay where they are, one `fetch` or one
    Indexer query away.

    ``chars`` is the length of the rendered digest, never an estimate, and the
    rendering never exceeds ``max_chars``: headings, header and notes are measured
    with the body. An incomplete search stays labelled incomplete even when it
    returns nothing.
    """
    result = await search_analysis(query, top_k=top_k, analysis_type=analysis_type,
                                   claim_class=claim_class, subject=subject, since=since)
    status = result.get("status", "error")
    hits = result.get("hits") or []
    if status not in ("ok", "partial", "empty"):
        return {"status": status, "digest": "", "chars": 0, "hits": 0, "search": result}

    bound = max(500, min(int(max_chars or 2000), 8000))
    header = _digest_header(result)
    partial = status == "partial"
    partial_note = ("_Retrieval incomplete: some authorized scopes were unavailable "
                    "or capped; this digest is not a complete picture._")
    truncation_note = ("_Digest truncated: more analyses matched than fit here; "
                       "narrow the query or raise max_chars._")

    if not hits:
        base = ["No current analysis matched."] + ([partial_note] if partial else [])
        body, truncated = _digest_fit(header, [], base, bound)
        if truncated:
            # The truncation note has to fit as well, so measure again with it
            # included; the flag from that second pass is what gets reported.
            body, truncated = _digest_fit(
                header, [], ["No current analysis matched.", truncation_note]
                + ([partial_note] if partial else []), bound)
        return {"status": "partial" if partial else "empty", "digest": body,
                "chars": len(body), "hits": 0, "search": result, "truncated": truncated}

    sections = []
    for claim in DIGEST_CLAIM_ORDER:
        group = [hit for hit in hits if hit["claim_class"] == claim]
        if group:
            sections.append((f"**{DIGEST_CLAIM_TITLES[claim]}** ({len(group)})",
                             [_digest_line(hit) for hit in group]))

    notes = [partial_note] if partial else []
    digest, truncated = _digest_fit(header, sections, notes, bound)
    if truncated:
        # The truncation note has to fit too, so measure again with it included.
        digest, truncated = _digest_fit(header, sections, [truncation_note] + notes, bound)
    return {"status": "partial" if partial else "ok", "digest": digest,
            "chars": len(digest), "hits": sum(1 for hit in hits if hit.get("analysis_id")),
            "truncated": truncated, "search": result}


# Scoped analysis retrieval and its maintenance
#
# RAG is an index, not the record. A chunk can outlive the row it describes - an
# unindex can fail, a delete can be skipped - so every candidate is checked against
# the analysis table before it is returned. Unindexing stays useful for tidiness;
# correctness never depends on it having succeeded.

def analysis_is_current(row: Mapping, partition: str, policy: str,
                       now: Optional[str] = None) -> bool:
    """True only for a live, current revision inside the caller's exact scope."""
    stamp = now or memory_store.now_iso()
    return (row.get("security_partition") == partition
            and row.get("policy_fingerprint") == policy
            and row.get("superseded_by", "") == ""
            and row.get("invalidated_at", "") == ""
            and row.get("deleted_at", "") == ""
            and bool(row.get("expires_at")) and row["expires_at"] > stamp)


# The canonical scope string a caller holds maps to the partition permission the
# capture side recorded. No default, no wildcard: an unrecognised scope grants no
# partition at all.


def authorized_permissions(identity) -> list[str]:
    """Partition permissions this caller may **read**, from its own validated scopes.

    Reading analysis memory is a read operation, so ``wazuh:read`` is required before
    any partition is returned. ``wazuh:write`` and ``threatintel:report`` add their own
    partitions for a caller who also holds read; on their own they grant nothing,
    because a write permission does not imply the right to read what it produced.
    """
    if scope_for_permission("read") not in identity.scopes:
        return []
    held = {SCOPE_TO_PERMISSION[scope] for scope in identity.scopes
            if scope in SCOPE_TO_PERMISSION}
    return sorted(held | {"read"})


def _hit_from_row(row: Mapping, permission: str, evidence: Sequence[Mapping],
                  score: float = 0.0) -> dict:
    """One analysis row in the shape every retrieval backend returns.

    Both backends emit exactly these keys, so the digest renders the same fields
    whichever one answered and a caller never has to know which ran.
    """
    return {
        "analysis_id": row["analysis_id"],
        "analysis_type": row["analysis_type"],
        "claim_class": row["claim_class"],
        "subject": row["subject"],
        "verdict": row["verdict"],
        "summary": row.get("summary") or "",
        "confidence": row["confidence"],
        "freshness_state": row["freshness_state"],
        "assessment_status": row["assessment_status"],
        "created_at": row["created_at"],
        "revision_of": row["revision_of"],
        "security_partition": row["security_partition"],
        "permission": permission,
        "score": score,
        "evidence_count": len(evidence),
        "evidence": [
            {"source": e["source"], "data_namespace": e["data_namespace"],
             "index_name": e["index_name"], "doc_id": e["doc_id"],
             "doc_timestamp": e["doc_timestamp"], "doc_sha256": e["doc_sha256"],
             "retrieval_state": e["retrieval_state"]} for e in evidence],
    }


def _recent_hits(rows: Sequence[Mapping], permission: str, filters: Mapping):
    """Validated hits for rows already scoped by subject and partition."""
    kept, reasons = [], {"missing": 0, "superseded": 0, "filtered": 0}
    for row in rows:
        if not row.get("analysis_id"):
            reasons["missing"] += 1
            continue
        if row.get("superseded_by"):
            # A superseded revision is history, not the current conclusion; the digest
            # must not render it as a second, competing answer for the same subject.
            reasons["superseded"] += 1
            continue
        if not _matches_filters(row, filters):
            reasons["filtered"] += 1
            continue
        try:
            evidence = memory_store.evidence_for_analysis(row["analysis_id"])
        except memory_store.MemoryStoreError:
            continue
        kept.append(_hit_from_row(row, permission, evidence))
    return kept, reasons


def _subject_rows_sync(subject: str, partition: str, limit: int, permission: str,
                       filters: Mapping):
    rows = memory_store.analyses_for_subject(subject, partition, limit)
    hits, _reasons = _recent_hits(rows, permission, filters)
    return rows, hits


async def _recent_by_subject(identity, permissions: Sequence[str], subject: str,
                             filters: Mapping, bound: int) -> dict:
    """Subject-recency retrieval that needs no index.

    ``analyses_for_subject`` is already scoped to one subject and one partition, so
    nothing here can cross a principal, tenant or namespace boundary. One spare row is
    requested so "there is more history" is observable instead of implied: a scope that
    returns the full window is reported as capped, and the digest says so.
    """
    want = min(bound + 1, 100)
    merged: dict[str, dict] = {}
    scopes: list[dict] = []
    capped: list[dict] = []
    for permission in permissions:
        partition = caller_partition(identity, permission)
        rows, kept = await asyncio.to_thread(
            _subject_rows_sync, subject, partition, want, permission, filters)
        scopes.append({"permission": permission, "status": "ok",
                       "candidates": len(rows), "kept": len(kept)})
        # `want` is already clamped to the store's 100-row ceiling; the second test
        # states that invariant so a future raise of the bound cannot silently turn a
        # truncated history into an apparently complete one.
        if len(rows) >= want or len(rows) >= 100:
            capped.append({"permission": permission})
        for hit in kept:
            merged.setdefault(hit["analysis_id"], hit)

    ranked = sorted(merged.values(), key=lambda hit: hit["created_at"],
                    reverse=True)[:bound]
    detail = {"searched_scopes": [scope["permission"] for scope in scopes],
              "failed_scopes": [],
              "capped_scopes": [scope["permission"] for scope in capped][:5],
              "candidate_window": max((scope["candidates"] for scope in scopes),
                                      default=0),
              "cap_reached": bool(capped)}
    status = "partial" if capped else ("ok" if ranked else "empty")
    return {"status": status, "hits": ranked, "scopes": scopes,
            "backend": "subject_recency", **detail}


def _current_hits(hits: list, partition: str, policy: str, permission: str,
                  filters: Optional[Mapping] = None) -> tuple[list, dict, str]:
    """Keep only hits whose analysis row is current, in scope, and matching filters.

    Returns ``(kept, reasons, read_error)``. A storage failure while reading the row
    or its evidence fails the whole scope; a row that is not there is counted
    as ``missing``. Those are different outcomes and must not be merged.
    """
    stamp = memory_store.now_iso()
    filters = filters or {}
    kept, reasons = [], {"superseded": 0, "invalidated": 0, "expired": 0,
                         "missing": 0, "scope": 0, "filtered": 0}
    for hit in hits:
        analysis_id = (hit.get("meta") or {}).get("analysis_id") or ""
        try:
            row = memory_store.get_analysis(analysis_id) if analysis_id else None
        except memory_store.MemoryStoreError:
            return [], reasons, "analysis_read_failed"
        if row is None:
            reasons["missing"] += 1
            continue
        if row.get("security_partition") != partition or row.get(
                "policy_fingerprint") != policy:
            reasons["scope"] += 1
            continue
        if row.get("superseded_by"):
            reasons["superseded"] += 1
            continue
        if row.get("invalidated_at") or row.get("deleted_at"):
            reasons["invalidated"] += 1
            continue
        if not row.get("expires_at") or row["expires_at"] <= stamp:
            reasons["expired"] += 1
            continue
        if not _matches_filters(row, filters):
            reasons["filtered"] += 1
            continue
        try:
            evidence = memory_store.evidence_for_analysis(analysis_id)
        except memory_store.MemoryStoreError:
            return [], reasons, "evidence_read_failed"
        kept.append(_hit_from_row(row, permission, evidence, hit.get("vector_score", 0.0)))
    return kept, reasons, ""


def _matches_filters(row: Mapping, filters: Mapping) -> bool:
    for field in ("analysis_type", "claim_class", "subject"):
        wanted = filters.get(field)
        if wanted and row.get(field) != wanted:
            return False
    since = filters.get("since")
    if since and str(row.get("created_at", "")) < since:
        return False
    return True


# Candidate windows. Over-fetch is bounded: stale or filtered rows can occupy the
# first page, and widening once or twice recovers the valid rows below them without
# turning a search into a corpus scan.
SEARCH_FETCH_FACTOR = 5
SEARCH_FETCH_MIN = 20
SEARCH_MAX_CANDIDATES = 100
SEARCH_WIDEN_ATTEMPTS = 6


def _candidate_k(top_k: int) -> int:
    return min(max(int(top_k) * SEARCH_FETCH_FACTOR, SEARCH_FETCH_MIN),
               SEARCH_MAX_CANDIDATES)


async def _search_one_scope(text, partition, policy, permission, filters, k):
    """One scope, one pair, one window. Returns ``(validated_hits, report, truncated)``."""
    from mcp_server.core import rag_store
    try:
        hits, status = await rag_store.query_scoped(
            text, partitions=[partition], policies=[policy], top_k=k)
    except Exception as exc:  # noqa: BLE001 - one scope failing is not all of them
        return [], {"permission": permission, "status": "error",
                    "error": type(exc).__name__}, False
    if status not in (None, "no_corpus"):
        return [], {"permission": permission, "status": status}, False
    kept, reasons, read_error = await asyncio.to_thread(
        _current_hits, hits, partition, policy, permission, filters)
    if read_error:
        return [], {"permission": permission, "status": "error", "error": read_error,
                    "candidates": len(hits)}, False
    report = {"permission": permission, "status": "ok", "candidates": len(hits),
              "kept": len(kept), "excluded": reasons}
    return kept, report, len(hits) >= k


async def _collect_scope(text, partition, policy, permission, filters, bound):
    """Widen one scope on its own until it is satisfied, exhausted, or capped.

    Other scopes do not influence this loop. A scope that already has plenty of
    matches from one permission must not stop another permission's search short,
    because the second scope may still be holding a better candidate below a window
    full of stale rows.
    """
    window = _candidate_k(bound)
    kept, report, truncated = [], {"permission": permission, "status": "ok"}, False
    for _ in range(SEARCH_WIDEN_ATTEMPTS):
        kept, report, truncated = await _search_one_scope(
            text, partition, policy, permission, filters, window)
        if report["status"] != "ok":
            return kept, dict(report, window=window, cap_reached=False)
        if len(kept) >= bound or not truncated or window >= SEARCH_MAX_CANDIDATES:
            break
        window = min(window * 2, SEARCH_MAX_CANDIDATES)
    return kept, dict(report, window=window,
                      cap_reached=bool(truncated and window >= SEARCH_MAX_CANDIDATES
                                       and len(kept) < bound))


async def search_analysis(text: str, *, top_k: int = 10,
                          analysis_type: Optional[str] = None,
                          claim_class: Optional[str] = None,
                          subject: Optional[str] = None,
                          since: Optional[str] = None) -> dict:
    """Semantic retrieval across every permission partition the caller may read.

    One canonical ``(security_partition, policy_fingerprint)`` pair per permission,
    each through the scoped boundary. Reading requires ``wazuh:read``: write and
    report partitions appear only for a caller that also holds read. Candidates are
    over-fetched and widened **per scope**, validated against the analysis row, then
    merged, ranked and truncated.

    Status contract: ``ok`` (every scope searched, at least one hit), ``empty``
    (every scope searched, no hits), ``partial`` (at least one scope failed),
    ``unavailable`` (every scope failed), ``forbidden`` (no read scope),
    ``unauthenticated``, ``disabled``, ``error``. ``partial`` also covers a scope
    that reached the candidate cap without establishing a complete candidate set:
    that is a completeness limitation, not a backend failure, and it is listed in
    ``capped_scopes`` while ``failed_scopes`` stays empty.
    """
    try:
        if not memory_store.is_result_memory_enabled():
            return {"status": "disabled", "hits": []}
        identity = memory_identity()
        if identity is None:
            return {"status": "unauthenticated", "hits": []}
        if not (text or "").strip():
            return {"status": "empty", "hits": []}
        permissions = authorized_permissions(identity)
        if not permissions:
            return {"status": "forbidden", "hits": []}

        policy = live_policy_fingerprint()
        filters = {"analysis_type": analysis_type, "claim_class": claim_class,
                   "subject": subject, "since": since}
        bound = max(1, min(int(top_k or 10), 50))
        if not config.rag.enabled and subject:
            # No index, exact subject: the store already answers this, and answering
            # "disabled" would hide history sitting in the same database.
            return await _recent_by_subject(identity, permissions, subject, filters,
                                            bound)

        merged, scopes = {}, []
        for permission in permissions:
            partition = caller_partition(identity, permission)
            kept, report = await _collect_scope(
                text, partition, policy, permission, filters, bound)
            scopes.append(report)
            for hit in kept:
                previous = merged.get(hit["analysis_id"])
                if previous is None or hit["score"] > previous["score"]:
                    merged[hit["analysis_id"]] = hit

        ranked = sorted(merged.values(), key=lambda hit: hit["created_at"], reverse=True)
        ranked.sort(key=lambda hit: -hit["score"])
        ranked = ranked[:bound]

        ok_scopes = [scope for scope in scopes if scope["status"] == "ok"]
        failed = [scope for scope in scopes if scope["status"] != "ok"]
        capped = [scope for scope in scopes if scope.get("cap_reached")]
        detail = {"searched_scopes": [scope["permission"] for scope in ok_scopes],
                  "failed_scopes": [scope["permission"] for scope in failed][:5],
                  # A capped scope is not a backend failure: its query worked, the
                  # window just ran out before enough valid candidates were found.
                  "capped_scopes": [scope["permission"] for scope in capped][:5],
                  "candidate_window": max((scope.get("window", 0) for scope in scopes),
                                          default=0),
                  "cap_reached": bool(capped)}
        if not ok_scopes:
            status = "unavailable" if failed else "empty"
        elif failed or capped:
            status = "partial"
        else:
            status = "ok" if ranked else "empty"
        return {"status": status, "hits": ranked, "scopes": scopes, **detail}
    except Exception as exc:  # noqa: BLE001
        logger.warning("memory_engine: analysis search failed (%s)", exc)
        return {"status": "error", "hits": [], "error": type(exc).__name__}


async def prune_analysis_records(now: Optional[str] = None) -> dict:
    """The deliberate maintenance pass: soft-delete expired analyses, unindex them.

    No scheduler and no background worker run this. The payload stays protected
    until ``purge_analysis`` removes the row; unindexing is an efficiency measure,
    not the correctness boundary.
    """
    report = await asyncio.to_thread(memory_store.prune_analyses, now)
    expired = report.get("expired") or []
    unindexed = 0
    for item in expired:
        label = item.get("content_ref")
        if not label:
            continue
        try:
            from mcp_server.core import rag_store
            unindexed += await rag_store.delete_source(label)
        except Exception as exc:  # noqa: BLE001
            logger.warning("memory_engine: unindex failed for %s (%s)", item.get(
                "analysis_id"), exc)
    return {"status": report.get("status", "ok"), "expired": len(expired),
            "unindexed": unindexed}
