#!/usr/bin/env python3
"""
© NAuliajati - TangerangKota-CSIRT
Alert summarization IoC extraction, rule grouping, MITRE mapping, compact digest.
"""
from __future__ import annotations
import hashlib, json, re, math, asyncio, os
from datetime import datetime, timedelta
from typing import Optional, Literal, Any
from collections import Counter
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator
from mcp_server import (mcp, CHARACTER_LIMIT, WAZUH_INDEXER_URL, WAZUH_INDEXER_PASSWORD,
                        _WAZUH_INDEXER_MAX_SIZE, _BYPASS_REDACTION_DESC, _REDACTION_POLICY_DESC, _REVEAL_OWNED_DESC, _REVEAL_IDENTITIES_DESC, _FORENSIC_TOKEN_DESC, _FORENSIC_FULL_OUTPUT_DESC,
                        CROWDSEC_API_KEY_ENV, ARGUS_API_KEY_ENV,
                        ABUSEIPDB_API_KEY, VIRUSTOTAL_API_KEY,
                        GREYNOISE_COMMUNITY_BASE_URL, ABUSEIPDB_BASE_URL,
                        VIRUSTOTAL_BASE_URL, ARGUS_BASE_URL)
from mcp_server.core import memory_engine
from mcp_server.core.audit import _audit_log, _truncate_if_needed, _escape_md_table
from mcp_server.core.config import config
from mcp_server.core.http_client import ValidPublicIp
from mcp_server.core.redact import _redact_alert_data
from mcp_server.core.http_client import _api_call, _get_client
from mcp_server.core.validators import ValidAgentName, ValidKeyword, ValidRuleGroups
from mcp_server.core.constants import (ACTIVE_RESPONSE_WRAPPER_RULES,
                                      MITRE_TACTIC_TO_CATEGORY)
from mcp_server.wazuh.indexer import _wazuh_indexer_post, _WAZUH_INDEX_PATTERNS, _srcip_should_clauses
from mcp_server.wazuh.time_utils import _parse_time_window, _duration_minutes
from mcp_server.threat_intel.crowdsec import _crowdsec_request

class AlertSummarizeInput(BaseModel):
    """Input model for blueteam_wazuh_alert_summarize."""
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    srcip: str = Field(
        ...,
        min_length=7,
        max_length=45,
        description="Source IP to summarize alerts for (e.g. '103.107.116.202').",
    )
    agent_name: ValidAgentName = Field(
        default=None,
        max_length=64,
        description="Optional Wazuh agent name filter.",
    )
    since: Optional[str] = Field(
        default="24h",
        max_length=30,
        description="Start of time window. ISO 8601 or relative ('5m','1h','24h','7d','30d').",
    )
    until: Optional[str] = Field(
        default=None,
        max_length=30,
        description="End of time window. Defaults to now.",
    )
    limit: int = Field(
        default=200,
        ge=10,
        le=2000,
        description="Max alerts to fetch for summarization (default 200).",
    )
    response_format: Literal["markdown", "json"] = Field(
        default="markdown",
        description="Output format: 'markdown' (human-readable digest) or 'json'.",
    )
    refresh: bool = Field(
        default=False,
        description="Ignore a stored summary for this exact request and query the "
                    "Indexer again. Only meaningful when result memory is enabled.")
    # Resolved once by the memo precheck and reused by the query, so the captured
    # window and the executed window are the same object, not two clock reads.
    _resolved_window: Optional[tuple] = PrivateAttr(default=None)
    redaction_policy: Optional[Literal["full", "protect_victim", "raw"]] = Field(
        default=None,
        description=_REDACTION_POLICY_DESC,
    )
    reveal_owned: bool = Field(default=False, description=_REVEAL_OWNED_DESC)
    reveal_identities: bool = Field(default=False, description=_REVEAL_IDENTITIES_DESC)
    forensic_token: Optional[str] = Field(default=None, max_length=128, description=_FORENSIC_TOKEN_DESC)
    forensic_full_output: bool = Field(default=False, description=_FORENSIC_FULL_OUTPUT_DESC)
    bypass_redaction: bool = Field(
        default=False,
        description=_BYPASS_REDACTION_DESC,
    )


def _memo_precheck(params: "AlertSummarizeInput"):
    """Resolve the window once, before execution.

    The tool and the capture must agree on the window. Resolving it here and handing
    the values back through the params means a relative ``since="24h"`` produces one
    pair of bounds that is both queried and recorded, rather than two bounds a few
    milliseconds apart.
    """
    window = _parse_time_window(params.since, params.until)
    params._resolved_window = window
    return memory_engine.PreOutcome(eligible=True, window=window)


def _analysis_summary(params: "AlertSummarizeInput", docs: list[dict],
                      rule_counts: Counter, total_matching: int, since_iso: str,
                      until_iso: str) -> str:
    """The factual sentence a later agent reads instead of the whole summary.

    Counts and the rules that fired, nothing inferred: this is what an
    ``observed_fact`` may assert, and it is deliberately bounded so a digest entry
    stays small.
    """
    top = ", ".join(f"{rid}x{count}" for rid, count in rule_counts.most_common(3))
    # The subject of an analysis is the IP, but the query may have been narrowed to one
    # agent. Saying which one keeps a filtered summary from reading as the whole history
    # of that IP, which is all a later reader would otherwise see.
    scope = f"agents: {params.agent_name}" if params.agent_name else "agents: all"
    return (f"{len(docs)} alert(s) for {params.srcip} in {since_iso}..{until_iso}; "
            f"{scope}; rules: {top or 'none'}; indexer total {total_matching}")


def _evidence_locators(hits: list[dict]) -> list[dict]:
    """Manifest entries for the documents this summary was built from.

    Only what the manifest contract needs: which index, which document, when it was
    stamped, and a content hash. The ``_source`` itself is never stored here.
    """
    namespace = str(getattr(config.memory, "data_namespace", "") or "")
    locators = []
    for hit in hits:
        source = hit.get("_source") or {}
        canonical = json.dumps(source, sort_keys=True, separators=(",", ":"),
                               default=str)
        locators.append({
            "source": "wazuh-alerts",
            "data_namespace": namespace,
            "index_name": str(hit.get("_index") or ""),
            "doc_id": str(hit.get("_id") or ""),
            "doc_timestamp": str(source.get("@timestamp") or ""),
            "doc_sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        })
    return locators


def _publish_memory_outcome(params: "AlertSummarizeInput", *, hits: list[dict],
                            total_matching: int, total_relation: str, body: str,
                            published, summary: str) -> None:
    """Declare the capture, and an observed-fact analysis when it is warranted.

    Complete means the manifest can cover every document behind the summary: the
    indexer's total is exact, it equals the number of documents returned, the body fits
    the response ceiling, and every locator is populated. A truncated window, an
    unknown total, or a partial locator set is published as ``partial``, which the
    engine refuses to store - so a sample is never filed as a complete fact.
    """
    locators = _evidence_locators(hits)
    exact_total = (total_relation == "eq" and total_matching == len(hits))
    complete = (exact_total and bool(hits) and len(body) <= CHARACTER_LIMIT
                and all(all(str(locator[field] or "").strip() for field in (
                    "data_namespace", "index_name", "doc_id", "doc_timestamp",
                    "doc_sha256")) for locator in locators))
    outcome = memory_engine.ToolOutcome(
        completeness="complete" if complete else "partial",
        cacheable=complete,
        payload=published,
        evidence_locators=locators,
        records_total=total_matching,
        records_returned=len(hits))
    if complete and not params.agent_name:
        # A filtered run is a slice of one agent's alerts. Recording it as the subject's
        # triage analysis would supersede the all-agent conclusion with a narrower one,
        # so it is cached (the body still says which agents it covers) but never filed
        # as the IP's current analysis.
        outcome.analysis = memory_engine.AnalysisScope(
            analysis_type="triage", claim_class="observed_fact",
            subject=f"srcip:{params.srcip}", summary=summary)
    memory_engine.set_outcome(outcome)


@mcp.tool(
    name="blueteam_wazuh_alert_summarize",
    annotations={
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
)
@memory_engine.memoized(tool_name="blueteam_wazuh_alert_summarize",
                        precheck=_memo_precheck, window_in_key=False)
async def blueteam_wazuh_alert_summarize(params: AlertSummarizeInput) -> str:
    """Summarize Wazuh alerts for a source IP into a compact threat digest.

    Extracts IoCs (domains, URLs, user-agents), groups alerts by rule.id
    with counts, computes first_seen / last_seen per rule, and flags
    unusual user-agent strings (old browsers, scripted clients).

    Returns a markdown report or JSON with the structured digest. The LLM
    can reason about attack patterns from the summary without scanning
    raw alert documents.

    **Required Permissions**: Wazuh Indexer user with ``read`` access.

    Args:
        params.redaction_policy: 'full' (shape-based, default), 'protect_victim' (mask victim-owned indicators only), 'raw' (Layer 1 credential strip only, requires BLUETEAM_ALLOW_FORENSIC_BYPASS).
        params.reveal_owned: When true (forensic), expose emails/subdomains at owned domains (BLUETEAM_OWNED_DOMAINS) unmasked; Layer 1 credentials remain masked.
        params.forensic_token: Operator forensic token (matches BLUETEAM_FORENSIC_TOKEN); required for redaction_policy='raw' / bypass_redaction when that env is set.
        params.bypass_redaction: When true, skip PII/credential redaction for audit investigations.

    **Worked Examples**

    1. *Basic IP summary*:
       ``blueteam_wazuh_alert_summarize(srcip="103.107.116.202")``

    2. *Focused time window*:
       ``blueteam_wazuh_alert_summarize(srcip="103.107.116.202", since="1h")``

    3. *Single agent only*:
       ``blueteam_wazuh_alert_summarize(srcip="103.107.116.202", agent_name="thezoo-prod")``
    """
    _audit_log("blueteam_wazuh_alert_summarize", {"srcip": params.srcip})
    if not WAZUH_INDEXER_URL or not WAZUH_INDEXER_PASSWORD:
        return json.dumps({
            "error": "WAZUH_INDEXER_URL and WAZUH_INDEXER_PASSWORD must be set.",
        }, indent=2)

    window = getattr(params, "_resolved_window", None)
    if window:
        since_iso, until_iso = window
    else:
        # Memoization is off, so no precheck ran; resolve here and now.
        since_iso, until_iso = _parse_time_window(params.since, params.until)

    must_clauses: list[dict] = [
        {"range": {"@timestamp": {"gte": since_iso, "lt": until_iso,
                                     "format": "strict_date_optional_time"}}},
        _srcip_should_clauses(params.srcip),
    ]
    if params.agent_name:
        must_clauses.append({"match": {"agent.name": params.agent_name.strip()}})

    body = {
        "size": min(params.limit, _WAZUH_INDEXER_MAX_SIZE),
        "track_total_hits": True,
        "sort": [{"@timestamp": {"order": "asc"}}],
        "query": {"bool": {"must": must_clauses}},
        "_source": [
            "@timestamp", "agent.name", "rule.id", "rule.level",
            "rule.description", "rule.groups", "rule.mitre.tactic",
            "data.srcip", "data.domain", "data.url", "data.user_agent",
        ],
    }
    raw = await _wazuh_indexer_post(body)
    if "error" in raw:
        return json.dumps(raw, indent=2)

    hits = raw.get("hits", {}).get("hits", [])
    total_node = raw.get("hits", {}).get("total")
    if isinstance(total_node, dict):
        total_matching = int(total_node.get("value", 0))
        total_relation = total_node.get("relation", "eq")
    elif total_node is not None:
        total_matching = int(total_node)
        total_relation = "eq"
    else:
        total_matching = len(hits)
        total_relation = "eq"
    omitted_alerts = max(0, total_matching - len(hits))
    truncated = omitted_alerts > 0
    docs = [_redact_alert_data(h.get("_source", h), params=params)
            for h in hits]
    ar_wrapper_ids = set(ACTIVE_RESPONSE_WRAPPER_RULES)
    ar_wrappers_in_sample = sum(
        1 for d in docs
        if str((d.get("rule") or {}).get("id", "")) in ar_wrapper_ids)

    if not docs:
        result = {
            "srcip": params.srcip,
            "total_alerts": 0,
            "total_matching": total_matching,
            "alerts_analyzed": 0,
            "truncated": total_matching > 0,
            "omitted_alerts": total_matching,
            "total_relation": total_relation,
            "active_response_wrappers_in_sample": 0,
            "summary": "No alerts found for this IP in the time window.",
        }
        if params.response_format == "json":
            # No documents, no manifest, nothing to file as an observed fact; the
            # capture gate refuses it without an explicit outcome here.
            return json.dumps(result, indent=2)
        note = (f"\n\n**Incomplete window**: {total_matching} matching alert(s) "
                "were reported by the indexer but no documents were returned. "
                "Treat this as unknown, not as a clean window."
                if total_matching > 0 else "")
        return (f"# Alert Digest - {params.srcip}\n\n**No alerts found** in window "
                f"`{since_iso}` -> `{until_iso}`.{note}")

    # IoC extraction
    rule_counts: Counter[str] = Counter()
    rule_descriptions: dict[str, str] = {}
    rule_timestamps: dict[str, list[str]] = {}
    domains: set[str] = set()
    urls: list[dict[str, str]] = []
    uas: Counter[str] = Counter()
    unusual_uas: list[str] = []
    mitre_tactics: set[str] = set()
    first_ts = docs[0].get("@timestamp", "")
    last_ts = docs[-1].get("@timestamp", "")

    for d in docs:
        rid = str(d.get("rule", {}).get("id", "unknown"))
        rule_counts[rid] = rule_counts.get(rid, 0) + 1
        if rid not in rule_descriptions:
            rule_descriptions[rid] = str(d.get("rule", {}).get("description", rid))
        rule_timestamps.setdefault(rid, []).append(str(d.get("@timestamp", "")))

        data = d.get("data", {})
        if isinstance(data, dict):
            dom = str(data.get("domain", "")).strip()
            if dom and dom != "-":
                domains.add(dom)
            url = str(data.get("url", "")).strip()
            if url and url != "-":
                urls.append({"url": url, "ts": str(d.get("@timestamp", ""))})
            ua = str(data.get("user_agent", "")).strip()
            if ua and ua != "-":
                uas[ua] += 1

        mitre = d.get("rule", {}).get("mitre", {})
        if isinstance(mitre, dict):
            tactics = mitre.get("tactic", [])
            if isinstance(tactics, list):
                mitre_tactics.update(tactics)

    # Flag unusual UA
    _UA_SIGNALS = [
        (re.compile(r"Firefox/(?:[1-6]\d|7[0-7])\."), "Old Firefox (pre-78)"),
        (re.compile(r"Chrome/(?:[1-5]\d|6[0-9])\."), "Old Chrome (pre-70)"),
        (re.compile(r"curl|wget|python|go-http|libwww|Java/"), "Scripted/automated client"),
        (re.compile(r"zgrab|masscan|nmap|nikto|sqlmap|ffuf|burp"), "Scanner/exploitation tool"),
    ]
    for ua, _ in uas.most_common(20):
        for pat, label in _UA_SIGNALS:
            if pat.search(ua):
                unusual_uas.append(f"{label}: `{ua}`")
                break

    if params.response_format == "json":
        result = {
            "srcip": params.srcip,
            "window": {"since": since_iso, "until": until_iso},
            "total_alerts": len(docs),
            "total_matching": total_matching,
            "alerts_analyzed": len(docs),
            "truncated": truncated,
            "omitted_alerts": omitted_alerts,
            "total_relation": total_relation,
            "active_response_wrappers_in_sample": ar_wrappers_in_sample,
            "first_seen": first_ts,
            "last_seen": last_ts,
            "rules": [
                {
                    "id": rid,
                    "count": cnt,
                    "description": rule_descriptions.get(rid, ""),
                    "first_seen": rule_timestamps[rid][0],
                    "last_seen": rule_timestamps[rid][-1],
                }
                for rid, cnt in rule_counts.most_common()
            ],
            "iocs": {
                "domains": sorted(domains),
                "urls": urls[:50],
                "top_user_agents": [{"ua": ua, "count": n}
                                    for ua, n in uas.most_common(5)],
            },
            "mitre_tactics": sorted(mitre_tactics),
            "unusual_user_agents": unusual_uas,
        }
        body = json.dumps(result, indent=2, ensure_ascii=False)
        _publish_memory_outcome(
            params, hits=hits, total_matching=total_matching,
            total_relation=total_relation, body=body, published=result,
            summary=_analysis_summary(params, docs, rule_counts, total_matching,
                                      since_iso, until_iso))
        return _truncate_if_needed(body, params=params)

    # Markdown digest
    lines = [
        f"# Alert Digest - `{params.srcip}`",
        "",
        f"- **Window**: `{since_iso}` -> `{until_iso}`",
        f"- **Alerts analyzed**: {len(docs)} of {total_matching} matching"
        f"{' (truncated by `limit`)' if truncated else ''}",
        f"- **First seen**: `{first_ts}` | **Last seen**: `{last_ts}`",
        "",
    ]
    if truncated:
        lines += [
            f"> **Incomplete window**: {omitted_alerts} matching alert(s) were not "
            "fetched, so rule counts and IoCs below describe the analyzed sample only. "
            "Raise `limit` or narrow the time window for a complete digest.",
            "",
        ]
    if ar_wrappers_in_sample:
        lines += [
            f"> **Document population**: the sample includes "
            f"{ar_wrappers_in_sample} Active Response wrapper event(s). They are "
            "counted as documents; this digest does not deduplicate them.",
            "",
        ]
    lines += [
        "## Rules Triggered",
        "",
        "| Rule ID | Count | Description | First → Last |",
        "|---------|-------|-------------|--------------|",
    ]
    for rid, cnt in rule_counts.most_common():
        desc = _escape_md_table(rule_descriptions.get(rid, ""))
        fst = rule_timestamps[rid][0][:19] if rule_timestamps[rid] else "-"
        lst = rule_timestamps[rid][-1][:19] if rule_timestamps[rid] else "-"
        lines.append(f"| {rid} | {cnt} | {desc} | {fst} → {lst} |")

    if domains:
        lines.append("")
        lines.append("## Target Domains")
        for d in sorted(domains):
            lines.append(f"- `{d}`")

    if urls:
        lines.append("")
        lines.append(f"## URLs Accessed ({len(urls)} total, showing first 15)")
        for u in urls[:15]:
            ts_short = u["ts"][:19] if len(u["ts"]) > 19 else u["ts"]
            lines.append(f"- `[{ts_short}]` `{u['url']}`")
        if len(urls) > 15:
            lines.append(f"- ... and {len(urls) - 15} more")

    if mitre_tactics:
        lines.append("")
        lines.append("## MITRE ATT&CK Tactics")
        for t in sorted(mitre_tactics):
            cat = MITRE_TACTIC_TO_CATEGORY.get(t, "?")
            lines.append(f"- {t} (3-Sum Cat: `{cat}`)")

    if unusual_uas:
        lines.append("")
        lines.append("## Unusual User-Agents Flagged")
        for ua_flag in unusual_uas:
            lines.append(f"- {ua_flag}")

    if uas:
        lines.append("")
        lines.append("## Top User-Agents")
        for ua, n in uas.most_common(3):
            lines.append(f"- ({n}×) `{ua}`")

    body = "\n".join(lines)
    _publish_memory_outcome(
        params, hits=hits, total_matching=total_matching,
        total_relation=total_relation, body=body, published=body,
        summary=_analysis_summary(params, docs, rule_counts, total_matching,
                                  since_iso, until_iso))
    return _truncate_if_needed(
        body, params=params,
        recovery_hint="Narrow the time window; the same srcip can be searched with "
                      "blueteam_wazuh_indexer_search, whose results carry _id for "
                      "blueteam_wazuh_forensic_window.")


# 2: Beacon Detection
