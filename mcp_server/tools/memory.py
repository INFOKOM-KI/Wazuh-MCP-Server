#!/usr/bin/env python3
"""
© NAuliajati - TangerangKota-CSIRT
Subject-scoped memory recall: prior analyst decisions recorded for one IP.

Structured history only: no free-text query, no SQL, no embedding.

NOTE: No ``from __future__ import annotations`` deferred annotation evaluation
      (PEP 563) breaks @blueteam_tool type resolution. Same constraint as
      tools/rag_kb.py, tools/yara_rules.py and tools/sigma_rules.py.
"""
import json
from typing import Literal, Optional
from pydantic import BaseModel, ConfigDict, Field
from mcp_server.core import memory_engine, memory_store, metrics
from mcp_server.core.audit import _audit_log
from mcp_server.core.tool_decorator import blueteam_tool


class MemoryRecallInput(BaseModel):
    """Input model for blueteam_memory_recall."""
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    srcip: str = Field(..., min_length=7, max_length=45,
        description="Source IP whose prior decisions to read.")
    limit: int = Field(default=5, ge=1, le=20,
        description="Decisions and reasons returned per list (max 20).")
    response_format: Literal["markdown", "json"] = Field(default="markdown",
        description="'markdown' or 'json'.")


def _age(decision: dict) -> str:
    days = decision.get("age_days")
    return f"{days:g}d ago" if isinstance(days, (int, float)) else "age unknown"


def _render(envelope: dict) -> str:
    decisions = envelope.get("decisions") or []
    reasons = envelope.get("recent_reasons") or []
    lines = [f"**Subject**: `{envelope.get('subject')}`",
             f"**Status**: {envelope.get('status')}",
             f"**Boundary**: {envelope.get('boundary')}"]
    if not decisions and not reasons:
        lines.append("")
        lines.append("No prior decisions for this subject.")
        return "\n".join(lines)
    if decisions:
        lines.append("")
        lines.append(f"**Prior decisions** ({len(decisions)})")
        for unit in decisions:
            origin = unit.get("recorded_by") or "unknown"
            if unit.get("advisory"):
                origin += ", machine-recorded"
            lines.append(
                f"- `{unit.get('verdict') or 'unknown'}` via {origin}, last confirmed "
                f"{_age(unit)}, support {unit.get('support_count')}, "
                f"decay {unit.get('decay_weight')}")
    if reasons:
        lines.append("")
        lines.append(f"**Recent reasons** ({len(reasons)}, tainted free text)")
        for unit in reasons:
            lines.append(f"- {str(unit.get('text') or '')[:300]}")
    return "\n".join(lines)


@blueteam_tool(
    name="blueteam_memory_recall",
    annotations={"readOnlyHint": True, "destructiveHint": False,
                 "idempotentHint": True, "openWorldHint": False},
    audit=True, truncate=True, redact=True,
)
async def blueteam_memory_recall(params: MemoryRecallInput) -> str:
    """Read prior analyst decisions recorded for one subject.

    Structured history: each decision carries its verdict, who recorded it, when it
    was last confirmed and how many times. Free-text reasons come back in a separate
    list marked tainted, because a reason can quote attacker content. It is not
    document search (that is `blueteam_rag_query`) and it cannot change a score, a
    verdict or a suppression.

    **Required**: BLUETEAM_MEM_ENABLED=true and BLUETEAM_MEM_DB. A disabled store
    or an unknown subject returns an empty envelope instead of an error.

    **Worked Examples**

    1. *Before re-investigating an IP*:
       ``blueteam_memory_recall(srcip="103.107.116.202")``
    2. *Machine-readable, wider*:
       ``blueteam_memory_recall(srcip="8.8.8.8", limit=10, response_format="json")``
    3. *Subject with no history*: returns ``status="empty"`` and only the boundary
       line, so an absent history is never read as an absent indicator.
    """
    _audit_log("blueteam_memory_recall", {"srcip": params.srcip, "limit": params.limit})
    envelope = memory_store.recall_subject(memory_store.subject_for_srcip(params.srcip),
                                           limit=params.limit)
    if params.response_format == "json":
        return json.dumps(envelope, indent=2, ensure_ascii=False)
    return _render(envelope)


class MemoryFetchInput(BaseModel):
    """Input model for blueteam_memory_fetch."""
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    memref: str = Field(..., pattern=r"^mem:[a-z2-7]{26}$",
        description="Snapshot reference from a replay block or a search result.")
    mode: Literal["summary", "full"] = Field(default="summary",
        description="'summary' returns metadata only; 'full' returns the stored body.")
    response_format: Literal["markdown", "json"] = Field(default="markdown")


def _fetch_render(result: dict, mode: str, response_format: str) -> str:
    status = result.get("status", "error")
    if status != "ok":
        payload = {"status": status}
        for key in ("captured_at", "reason", "error"):
            if result.get(key):
                payload[key] = result[key]
        if response_format == "json":
            return json.dumps(payload, indent=2, ensure_ascii=False)
        detail = ", ".join(f"{k}={v}" for k, v in payload.items() if k != "status")
        return f"**Memory fetch**: {status}" + (f" ({detail})" if detail else "")

    snapshot = result["snapshot"]
    meta = memory_engine.replay_meta(snapshot)
    body_text = result["payload_text"]
    if mode == "summary":
        payload = {"_memory": meta, "status": "ok", "bytes": result["payload_bytes"],
                   "payload_available": True}
    else:
        try:
            body = json.loads(body_text)
        except (TypeError, ValueError):
            body = body_text
        payload = {"_memory": meta, "status": "ok", "bytes": result["payload_bytes"],
                   "payload": body}

    if response_format == "json":
        return json.dumps(payload, indent=2, ensure_ascii=False)
    header = (f"**Snapshot** `{meta['memref']}` · {meta['age_seconds']}s old · "
              f"capture {meta['capture_gen']} · {meta['freshness']}")
    if mode == "summary":
        return header + f"\n\n{result['payload_bytes']} bytes stored. " \
               "Call with mode=\"full\" to read the body."
    return header + "\n\n" + body_text


@blueteam_tool(
    name="blueteam_memory_fetch",
    annotations={"readOnlyHint": True, "destructiveHint": False,
                 "idempotentHint": True, "openWorldHint": False},
    audit=True, truncate=True, redact=False,
)
async def blueteam_memory_fetch(params: MemoryFetchInput) -> str:
    """Read a stored result snapshot by reference, for a caller allowed to see it.

    The reference is not a credential. The stored snapshot carries the security
    partition it was captured under, and a caller from another principal, tenant,
    namespace or permission set gets ``not_found`` - the same answer a nonexistent
    reference gets, so this endpoint cannot be used to probe for existence.

    **What this returns**: the sanitized body that was stored at capture time. It is
    not forensic retrieval and cannot return unredacted evidence; re-masking is
    deliberately not applied, because running the redaction layers over an already
    masked value corrupts the masks (identity fields lose their tails under
    ``protect_victim``).

    **Required**: ``BLUETEAM_MEMO_ENABLED=true``, ``BLUETEAM_MEM_DB``,
    ``BLUETEAM_DATA_NAMESPACE``, and an authenticated caller. On stdio, memory stays
    off unless ``BLUETEAM_STDIO_PRINCIPAL`` names the operator.

    **Worked Examples**

    1. *Check what is stored, without pulling the body*:
       ``blueteam_memory_fetch(memref="mem:ms43lunzjxv4p5palbp3kfelrp")``
    2. *Read the body*:
       ``blueteam_memory_fetch(memref="mem:ms43lunzjxv4p5palbp3kfelrp", mode="full")``
    3. *Machine-readable*:
       ``blueteam_memory_fetch(memref="mem:...", mode="full", response_format="json")``
    """
    _audit_log("blueteam_memory_fetch", {"memref": params.memref, "mode": params.mode})
    result = await memory_engine.fetch(params.memref)
    return _fetch_render(result, params.mode, params.response_format)


class MemorySearchInput(BaseModel):
    """Input model for blueteam_memory_search."""
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    query: str = Field(..., min_length=2, max_length=1000,
        description="What to look for, in the analyst's own words.")
    analysis_type: Optional[Literal["curated_report", "investigation", "triage",
                                    "cve_assess", "beacon"]] = Field(default=None,
        description="Restrict to one analysis type.")
    claim_class: Optional[Literal["observed_fact", "enrichment", "inferred_assessment",
                                 "analyst_conclusion"]] = Field(default=None,
        description="Restrict to one claim class.")
    subject: Optional[str] = Field(default=None, max_length=256,
        description="Exact subject key, e.g. 'srcip:203.0.113.5'.")
    since: Optional[str] = Field(default=None, max_length=40,
        description="Only analyses created at or after this ISO-8601 UTC timestamp.")
    top_k: int = Field(default=10, ge=1, le=50,
        description="Maximum results after ranking and deduplication.")
    response_format: Literal["markdown", "json"] = Field(default="markdown")


def _search_render(result: dict, response_format: str) -> str:
    status = result.get("status", "error")
    hits = result.get("hits") or []
    meta = {"searched_scopes": result.get("searched_scopes", []),
            "failed_scopes": result.get("failed_scopes", []),
            "capped_scopes": result.get("capped_scopes", []),
            "cap_reached": result.get("cap_reached", False),
            "candidate_window": result.get("candidate_window")}

    if response_format == "json":
        payload = {"_memory": meta, "status": status, "hits": hits}
        if result.get("error"):
            payload["error"] = result["error"]
        return json.dumps(payload, indent=2, ensure_ascii=False)

    if status not in ("ok", "partial"):
        return f"**Memory search**: {status}"
    lines = [f"**Memory search**: {len(hits)} current analyses ({status})"]
    for hit in hits:
        confidence = ("n/a" if hit.get("confidence") is None
                      else f"{hit['confidence']:.2f}")
        lines.append(
            f"- `{hit['claim_class']}` · {hit['analysis_type']} · `{hit['subject']}` · "
            f"verdict {hit['verdict'] or 'none'} · confidence {confidence} · "
            f"{hit['freshness_state']} · {hit['created_at']} · "
            f"{hit['evidence_count']} evidence ref(s) · score {hit['score']:.3f} · "
            f"`{hit['analysis_id'][:12]}`")
    if status == "partial":
        failed = ", ".join(result.get("failed_scopes") or [])
        capped = ", ".join(result.get("capped_scopes") or [])
        reasons = []
        if failed:
            reasons.append(f"{failed} could not be searched")
        if capped:
            reasons.append(f"{capped} reached the candidate cap before finding enough")
        lines.append("\n**Partial result**: " + "; ".join(reasons or ["incomplete"]) +
                     ". Treat this as incomplete.")
    if result.get("cap_reached"):
        lines.append("\n**Search cap reached**: more candidates exist than were "
                     "examined; narrow the query or filters for a complete answer.")
    if not hits:
        lines.append("No current analysis matched. Superseded, invalidated, deleted and "
                     "expired records are excluded.")
    return "\n".join(lines)


@blueteam_tool(
    name="blueteam_memory_search",
    annotations={"readOnlyHint": True, "destructiveHint": False,
                 "idempotentHint": True, "openWorldHint": False},
    audit=True, truncate=True, redact=True,
)
async def blueteam_memory_search(params: MemorySearchInput) -> str:
    """Find current SOC analyses relevant to a question, across memory the caller owns.

    Every permission partition the caller's own scopes justify is searched, one
    canonical ``(security_partition, policy_fingerprint)`` pair at a time. There is no
    generic "read" fallback: a caller whose scopes grant no memory scope gets
    ``no_scope`` rather than an unrestricted search, and no request parameter can
    name a principal, tenant, partition or permission.

    **Claim classes stay separate.** An ``inferred_assessment`` or an ``enrichment``
    is returned as itself, never folded into an ``observed_fact``. Each hit carries
    its confidence, freshness, creation time, revision link and evidence references.

    **Status is explicit.** ``ok`` means every scope was searched sufficiently and
    something matched; ``empty`` means every scope was searched and nothing matched;
    ``partial`` means at least one scope failed or reached its candidate cap, so the
    answer is incomplete; ``unavailable`` means every scope failed. A capped scope is
    reported in ``capped_scopes``, not ``failed_scopes``. ``cap_reached`` says the candidate
    window was exhausted, so narrowing the query may find more.

    **Only current revisions are returned.** Superseded, invalidated, deleted and
    expired analyses are excluded even when their RAG chunk still exists; the
    analysis row is authoritative, the index is not. `blueteam_memory_fetch` reads
    the stored sanitized body; neither tool is forensic retrieval, and the Wazuh
    Indexer remains the authoritative source for original evidence.

    **Required**: ``BLUETEAM_MEMO_ENABLED=true``, ``BLUETEAM_MEM_DB``,
    ``BLUETEAM_DATA_NAMESPACE``, an authenticated caller, and a RAG corpus for
    semantic recall. Without RAG the response reports ``disabled`` and no hits.

    **Worked Examples**

    1. *Has anything been concluded about this IP?*
       ``blueteam_memory_search(query="credential stuffing", subject="srcip:203.0.113.5")``
    2. *Only machine inferences, last week*:
       ``blueteam_memory_search(query="brute force pattern", claim_class="inferred_assessment", since="2026-11-22T00:00:00Z")``
    3. *Machine-readable*:
       ``blueteam_memory_search(query="beaconing", response_format="json")``
    """
    _audit_log("blueteam_memory_search",
               {"query": params.query[:100], "analysis_type": params.analysis_type,
                "claim_class": params.claim_class, "subject": params.subject,
                "since": params.since, "top_k": params.top_k})
    result = await memory_engine.search_analysis(
        params.query, top_k=params.top_k, analysis_type=params.analysis_type,
        claim_class=params.claim_class, subject=params.subject, since=params.since)
    return _search_render(result, params.response_format)


class MemoryDigestInput(BaseModel):
    """Input model for blueteam_memory_digest."""
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    query: str = Field(..., min_length=2, max_length=1000,
        description="What the digest is for, in the analyst's own words.")
    subject: Optional[str] = Field(default=None, max_length=256,
        description="Exact subject key, e.g. 'srcip:203.0.113.5'.")
    analysis_type: Optional[Literal["curated_report", "investigation", "triage",
                                    "cve_assess", "beacon"]] = None
    claim_class: Optional[Literal["observed_fact", "enrichment", "inferred_assessment",
                                 "analyst_conclusion"]] = None
    since: Optional[str] = Field(default=None, max_length=40,
        description="Only analyses created at or after this ISO-8601 UTC timestamp.")
    top_k: int = Field(default=8, ge=1, le=50)
    max_chars: int = Field(default=2000, ge=500, le=8000,
        description="Digest length ceiling. Lines are dropped, never cut mid-line.")
    response_format: Literal["markdown", "json"] = Field(default="markdown")


@blueteam_tool(
    name="blueteam_memory_digest",
    annotations={"readOnlyHint": True, "destructiveHint": False,
                 "idempotentHint": True, "openWorldHint": False},
    audit=True, truncate=True, redact=True,
)
async def blueteam_memory_digest(params: MemoryDigestInput) -> str:
    """Render a compact digest of prior analyses relevant to a question.

    This is the context-saving path: it returns subjects, verdicts, confidence,
    freshness, evidence counts and analysis ids grouped by **claim class**, instead
    of whole stored bodies. An ``inferred_assessment`` is labelled as one; the digest
    never restates an inference as an observed Wazuh fact, and it is a derived view,
    not a replacement for the analysis or the evidence behind it.

    **Retrieval is on demand.** Nothing renders this on a schedule and nothing pushes
    it into a model's context: the client asks for it and decides what to keep. The
    MCP server cannot inject text into a client's conversation by itself.

    **Scope and completeness are stated in the digest.** It searches the same
    permission partitions `blueteam_memory_search` does, and says so when a scope was
    unavailable, capped, or the length ceiling cut the list short.

    **Worked Examples**

    1. *Prime an investigation*:
       ``blueteam_memory_digest(query="repeated ssh failures", subject="srcip:203.0.113.5")``
    2. *Inferences only, compact*:
       ``blueteam_memory_digest(query="lateral movement", claim_class="inferred_assessment", max_chars=1200)``
    3. *Machine-readable*:
       ``blueteam_memory_digest(query="beaconing", response_format="json")``
    """
    _audit_log("blueteam_memory_digest",
               {"query": params.query[:100], "subject": params.subject,
                "analysis_type": params.analysis_type, "claim_class": params.claim_class,
                "since": params.since, "top_k": params.top_k,
                "max_chars": params.max_chars})
    result = await memory_engine.build_digest(
        params.query, top_k=params.top_k, max_chars=params.max_chars,
        analysis_type=params.analysis_type, claim_class=params.claim_class,
        subject=params.subject, since=params.since)
    metrics.record_digest(result.get("chars", 0))
    if params.response_format == "json":
        search = result.get("search") or {}
        return json.dumps({"_memory": {"chars": result.get("chars", 0),
                                      "truncated": result.get("truncated", False),
                                      "searched_scopes": search.get("searched_scopes"),
                                      "failed_scopes": search.get("failed_scopes"),
                                      "capped_scopes": search.get("capped_scopes")},
                           "status": result.get("status"), "digest": result.get("digest", "")},
                          indent=2, ensure_ascii=False)
    return result.get("digest") or f"**Memory digest**: {result.get('status')}"
