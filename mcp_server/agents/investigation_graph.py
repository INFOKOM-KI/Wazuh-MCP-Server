#!/usr/bin/env python3
"""
© NAuliajati - TangerangKota-CSIRT
LangGraph SOC investigation workflow - orchestrates the platform's in-process
tool functions as a stateful, conditionally-routed graph.
Graph: START -> extract -> fp_check -> enrich -> vuln -> correlate -> cluster -> label -> analytics -> baseline -> report -> verdict -> END
Conditional routing:
- enrich/vuln/correlate skipped when there are no IOCs, no srcip, and no manifest
- killchain runs only when a srcip is provided
- baseline runs only when 3-Sum flagged anomalies
- report/verdict run only when requested (generate_report / record_verdict)
Every node degrades gracefully: steps without required credentials (indexer,
API keys) are recorded in `errors` and the workflow continues.
"""
from __future__ import annotations
import asyncio, hashlib, json, logging, os, uuid
from typing import Annotated, Optional, TypedDict
from operator import add
from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.memory import InMemorySaver
from mcp_server.core.tool_decorator import full_payload
from mcp_server.tools.report_export import default_report_dir

logger = logging.getLogger("blue_team_mcp.investigation_graph")

# Per-node timeout in seconds, so one stuck Indexer call cannot block the
# whole workflow indefinitely.
_NODE_TIMEOUT = float(os.environ.get("BLUETEAM_LANGGRAPH_NODE_TIMEOUT", "120"))

# State persistence: BLUETEAM_LANGGRAPH_DB (SQLite file) enables durable
# checkpointing; empty/unset falls back to InMemorySaver (state lost on restart).
# AsyncSqliteSaver must be created lazily inside the running event loop (see
# run_investigation): aiosqlite connections are bound to the loop that created
# them, so a module-level checkpointer would die on the first asyncio.run().
_DB_PATH = os.environ.get("BLUETEAM_LANGGRAPH_DB", "").strip()

# Cap on the checkpointed step/error log. A durable thread appends across runs,
# so an uncapped log grows the checkpoint row on every repeat investigation.
_STEP_LOG_CAP = 200

# Prior decisions shown per subject. Historical context, not a transcript.
_RECALL_LIMIT = 5

# First entry of every run on a durable thread. The cap trims from the front, so
# an index into the log cannot survive it; the last marker delimits this run.
_RUN_MARKER = "run: start"


def _capped_add(prev: list[str], new: list[str]) -> list[str]:
    return (prev + new)[-_STEP_LOG_CAP:]


def _this_run(log: list[str]) -> list[str]:
    """Entries written since this run's marker."""
    if _RUN_MARKER not in log:
        return log
    return log[len(log) - 1 - log[::-1].index(_RUN_MARKER) + 1:]


def thread_id_for(db_path: str, subject: Optional[str]) -> str:
    """Thread id for a run. Subject-keyed only when the SQLite checkpointer is
    configured; without it a stable id would pin every subject in this process's
    InMemorySaver for the process lifetime.
    """
    return subject if (db_path and subject) else uuid.uuid4().hex


def subject_key(prefix: str, value: str) -> str:
    """Case-insensitive key for a thread subject (IPs, indicators)."""
    return f"{prefix}:{(value or '').strip().lower()}"


def _subject_for_run(srcip: Optional[str], alert_text: Optional[str]) -> Optional[str]:
    """Thread and memory subject for a run: the entity when there is one, else a
    fingerprint of the alert body, so the same alert repeats into the same thread."""
    if srcip:
        return subject_key("srcip", srcip)
    if alert_text:
        return "alert:" + hashlib.sha256(alert_text.encode("utf-8")).hexdigest()[:16]
    return None


def _ensure_aiosqlite_is_alive() -> None:
    """Backport langgraph-checkpoint-sqlite 3.x's aiosqlite compat shim.
    langgraph-checkpoint-sqlite 2.x (the version the ``<3.0`` pin allows) calls
    ``aiosqlite.Connection.is_alive()`` in AsyncSqliteSaver.setup(), but aiosqlite
    never shipped that method. 3.x fixed it by falling back to the worker thread's
    ``is_alive()``; replicate that here so the async saver works without a full
    langgraph major-version bump.
    """
    import aiosqlite
    if hasattr(aiosqlite.Connection, "is_alive"):
        return

    def _is_alive(self: aiosqlite.Connection) -> bool:
        thread = getattr(self, "_thread", None)
        return thread is not None and thread.is_alive()

    aiosqlite.Connection.is_alive = _is_alive


class InvestigationState(TypedDict, total=False):
    # inputs
    alert_text: str
    srcip: Optional[str]
    window: str
    dependency_manifest: Optional[str]
    use_attack_graph: bool
    check_false_positive: bool
    generate_report: bool
    record_verdict: bool
    verdict_label: str
    report_dir: str
    # step outputs
    extract_iocs: Optional[dict]
    fp_validation: Optional[dict]
    enrichment: Optional[dict]
    vulnerabilities: Optional[list]
    correlation: Optional[dict]
    clusters: Optional[dict]
    incident_label: Optional[dict]
    attack_graph: Optional[dict]
    killchain: Optional[dict]
    baseline: Optional[dict]
    report_path: Optional[str]
    verdict: Optional[dict]
    recalled_memory: Optional[dict]
    # execution log
    steps: Annotated[list[str], _capped_add]
    errors: Annotated[list[str], _capped_add]
    # One input write per invocation, no node writes: counts runs on the thread.
    runs: Annotated[int, add]


# Per-node timeout wrapper, catches TimeoutError and degrades gracefully.
async def _with_timeout(coro, label: str) -> dict:
    try:
        return await asyncio.wait_for(coro, timeout=_NODE_TIMEOUT)
    except asyncio.TimeoutError:
        return {"errors": [f"{label}: timed out after {_NODE_TIMEOUT:.0f}s"],
                "steps": [f"{label}: timed out"]}


# Node adapters - call existing tool handlers in-process
async def recall_step(state: InvestigationState) -> dict:
    """Subject-scoped historical context, read before anything else runs.

    Advisory by construction: the envelope carries prior decisions and their tainted
    reasons, and no node reads it as an input. It writes only its own channel, so it
    cannot reach a score, a verdict or a routing predicate.
    """
    from mcp_server.core import memory_store
    if not memory_store.is_enabled():
        return {"recalled_memory": None, "steps": ["recall: disabled"]}
    subject = _subject_for_run(state.get("srcip"), state.get("alert_text"))
    if not subject:
        return {"recalled_memory": None, "steps": ["recall: skipped (no subject)"]}
    try:
        envelope = memory_store.recall_subject(subject, limit=_RECALL_LIMIT)
    except Exception as e:
        return {"recalled_memory": None, "errors": [f"recall: {e}"],
                "steps": ["recall: degraded"]}
    update: dict = {
        "recalled_memory": envelope,
        "steps": [f"recall: {len(envelope['decisions'])} decisions, "
                  f"{len(envelope['recent_reasons'])} reasons ({envelope['status']})"],
    }
    if str(envelope.get("status") or "").startswith("unavailable"):
        update["errors"] = [f"recall: {envelope['status']}"]
    return update


async def extract_step(state: InvestigationState) -> dict:
    text = state.get("alert_text")
    if not text:
        return {"steps": ["extract: skipped (no alert_text)"]}
    from mcp_server.tools.ioc_tools import _extract_iocs
    from mcp_server.core.ioc_store import record_iocs
    iocs = _extract_iocs(text)
    all_iocs = (iocs["ips"] + iocs["domains"] + iocs["urls"] + iocs["emails"]
                + iocs["hashes"]["md5"] + iocs["hashes"]["sha1"] + iocs["hashes"]["sha256"])
    record_iocs(all_iocs, source="investigation_graph")
    cve_count = len(iocs.get("cves", []))
    return {"extract_iocs": iocs,
            "steps": [f"extract: {len(all_iocs)} IOCs + {cve_count} CVEs extracted"]}


async def fp_check_step(state: InvestigationState) -> dict:
    """Early triage gate: consult the local corpus before spending anything on
    enrichment or correlation.

    Two outcomes matter here. An indicator already in the suppression set is
    authoritative: the 3-Sum engine excludes it anyway, so enrichment would only
    burn API quota. A corpus match is advisory and is recorded, not acted on, by
    this node. Opt-in via ``check_false_positive`` because it needs the local
    RAG store configured.
    """
    if not state.get("check_false_positive"):
        return {"steps": ["fp_check: skipped (not requested)"]}
    srcip = state.get("srcip")
    if not srcip:
        return {"steps": ["fp_check: skipped (no srcip)"]}
    from mcp_server.agents.fp_validator_graph import run_fp_validation
    result = await _with_timeout(
        run_fp_validation(srcip, (state.get("alert_text") or "")[:2000]), "fp_check")
    if "verdict" not in result:
        # _with_timeout returns {errors, steps} on timeout; run_fp_validation always
        # returns a verdict key, so its absence is the only reliable signal here.
        return {"errors": list(result.get("errors", [])),
                "steps": ["fp_check: degraded"]}
    return {"fp_validation": result,
            "steps": [f"fp_check: {result['verdict']} ({len(result.get('matches') or [])} matches)"]}


async def enrich_step(state: InvestigationState) -> dict:
    """IP threat-intel enrichment only. CVE handling lives in vuln_step."""
    iocs = state.get("extract_iocs") or {}
    ips = list(iocs.get("ips", []))
    if state.get("srcip") and state["srcip"] not in ips:
        ips.insert(0, state["srcip"])
    ips = ips[:10]

    if not ips:
        return {"steps": ["enrich: skipped (no IPs)"]}

    from mcp_server.tools.correlation import _enrich_ips
    try:
        enr = await _with_timeout(_enrich_ips(ips), "enrich")
        return {"enrichment": enr, "steps": [f"enrich: {len(enr)} IPs enriched"]}
    except Exception as e:
        return {"errors": [f"enrich: degraded ({e})"],
                "steps": ["enrich: degraded"]}


async def vuln_step(state: InvestigationState) -> dict:
    """CVE pipeline: optional dependency-manifest scan, then composite risk
    score + SSVC action band + MITRE attack mapping for every discovered CVE.
    Populates `vulnerabilities`, which `correlate_step` consumes as the 3-Sum
    `vuln_context` (risk_score + techniques). SSVC stays out of the scoring
    math; it rides along as advisory triage metadata in the final state."""
    iocs = state.get("extract_iocs") or {}
    cves: list[str] = list(iocs.get("cves", []))[:5]

    manifest = state.get("dependency_manifest")
    if manifest:
        from mcp_server.tools.dependency_scan import (
            blueteam_dependency_scan, DependencyScanInput)
        try:
            raw = await _with_timeout(
                blueteam_dependency_scan(DependencyScanInput(
                    raw_text=manifest, response_format="json")), "vuln_depscan")
            dep = json.loads(raw)
            for r in dep.get("results", []):
                for v in r.get("vulns", []):
                    for cid in v.get("cve_ids", []):
                        if cid and cid not in cves:
                            cves.append(cid)
        except Exception:
            pass  # depscan is best-effort; alert-text CVE still process
        cves = cves[:10]

    if not cves:
        return {"steps": ["vuln: skipped (no CVEs)"]}

    from mcp_server.tools.cve_enrichment import _gather_cve_data
    from mcp_server.threat_intel.cve_enrichment import (
        _extract_cvss_score, _lookup_kev, score_cve)
    from mcp_server.threat_intel.ssvc import ssvc_decision
    from mcp_server.tools.stix_correlation import get_attack_mapping

    vulns: list[dict] = []
    for cid in cves:
        entry: dict = {"cve_id": cid}
        # One fetch per CVE (NVD + EPSS + KEV + PoC, all cached), then derive both
        # the numeric score and the SSVC band from the same data - avoids
        # doubling NVD requests (the 5 req/30s unauth limit is the constraint).
        try:
            nvd, epss_entries, kev_catalog, poc = await _with_timeout(
                _gather_cve_data(cid), "vuln_score")
            cvss = _extract_cvss_score(nvd)
            epss_entry = next((e for e in epss_entries if e.get("cve") == cid), None)
            epss_probability = float(epss_entry["epss"]) if epss_entry else 0.0
            kev_entry = _lookup_kev(kev_catalog, cid)
            epss_data = {"probability": epss_probability} if epss_entry else None
            entry["score"] = score_cve(cid, nvd, epss_data, kev_entry, poc)
            entry["ssvc"] = ssvc_decision(
                in_kev=bool(kev_entry),
                epss_probability=epss_probability,
                poc_confidence=(poc or {}).get("confidence", "NONE"),
                cvss_score=cvss,
                exposure="open",
            )
        except Exception:
            entry["score"] = None
            entry["ssvc"] = None
        try:
            entry["attack_mapping"] = await asyncio.to_thread(get_attack_mapping, cid)
        except Exception:
            entry["attack_mapping"] = None
        vulns.append(entry)

    return {"vulnerabilities": vulns,
            "steps": [f"vuln: {len(vulns)} CVE enriched (score+SSVC+MITRE)"]}


async def correlate_step(state: InvestigationState) -> dict:
    from mcp_server.tools.correlation import three_sum_correlation, ThreeSumCorrelationInput
    vuln_context: list[dict] = []
    for v in state.get("vulnerabilities") or []:
        mapping = v.get("attack_mapping") or {}
        if mapping.get("techniques"):
            score = v.get("score") or {}
            vuln_context.append({
                "cve_id": v.get("cve_id"),
                "risk_score": score.get("risk_score"),
                "techniques": mapping.get("techniques", []),
            })
    try:
        out = await _with_timeout(
            three_sum_correlation(ThreeSumCorrelationInput(
                response_format="json",
                follow_up="threat_intel" if state.get("srcip") else "none",
                use_attack_graph=state.get("use_attack_graph", True),
                vuln_srcip=state.get("srcip"),
                vuln_context=vuln_context or None,
            )), "correlate")
        result = _as_json(out)
        if result.get("error"):
            return {"correlation": result,
                    "errors": [f"correlate: {result['error']}"],
                    "steps": ["correlate: degraded (no indexer data)"]}
        return {"correlation": result, "steps": ["correlate: 3-Sum complete"]}
    except Exception as e:
        return {"errors": [f"correlate: {e}"], "steps": ["correlate: degraded"]}


def _as_json(raw) -> dict:
    """Parse a step handler's JSON output, degrading instead of raising.

    The attack-graph and killchain handlers return JSON on success but a plain
    error string when they degrade. An unguarded ``json.loads`` there killed the
    whole investigation on one bad step, which contradicts this module's
    contract that every node degrades and is recorded in ``errors``.
    """
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return {"error": "non-JSON response"}


async def cluster_step(state: InvestigationState) -> dict:
    """Assign the investigation's srcip to the stored cluster fit.
    Assignment only, never a fit: a refit inside every investigation would change
    the label space under an analyst. Skipped (and said so) when clustering is
    disabled, when there is no srcip, and when no fit has been stored yet.
    """
    from mcp_server.core.config import config
    if not config.cluster.enabled:
        return {"steps": ["cluster: disabled"]}
    srcip = state.get("srcip")
    if not srcip:
        return {"steps": ["cluster: skipped (no srcip)"]}
    from mcp_server.tools.cluster import blueteam_alert_cluster_assign, AlertClusterAssignInput
    try:
        out = await _with_timeout(
            blueteam_alert_cluster_assign(AlertClusterAssignInput(
                srcip=srcip, response_format="json")), "cluster")
        payload = _as_json(out)
        if payload.get("error"):
            return {"errors": [f"cluster: {payload['error']}"], "steps": ["cluster: degraded"]}
        if payload.get("status") != "ok":
            return {"clusters": payload, "steps": [f"cluster: {payload.get('status')}"]}
        assignment = payload.get("assignment") or {}
        return {"clusters": payload,
                "steps": [f"cluster: label {assignment.get('label')} "
                          f"(novelty={assignment.get('novelty')})"]}
    except Exception as e:
        return {"errors": [f"cluster: {e}"], "steps": ["cluster: degraded"]}


async def label_step(state: InvestigationState) -> dict:
    """Label the investigation subject with one ATT&CK tactic.
    Text mode only: the state carries ``alert_text``, not the raw alert object, so
    the tool's ``mode='alert'`` is not reachable here. Skipped (and said so) when
    labeling is disabled or there is no text; ``uncertain`` is a result, an
    ``unavailable`` backend is recorded as an error.
    """
    from mcp_server.core.config import config
    if not config.label.enabled:
        return {"steps": ["label: disabled"]}
    text = (state.get("alert_text") or "").strip()
    if not text:
        return {"steps": ["label: skipped (no alert_text)"]}
    from mcp_server.label.labeler import MAX_STATE_CHARS
    from mcp_server.tools.label import blueteam_incident_label, LabelClassifyInput
    try:
        result = await _with_timeout(
            blueteam_incident_label(LabelClassifyInput(
                mode="text", text=text[:MAX_STATE_CHARS], response_format="json")), "label")
        if isinstance(result, dict):
            return {"errors": list(result.get("errors", [])),
                    "steps": list(result.get("steps", ["label: timed out"]))}
        payload = _as_json(result)
        if payload.get("error"):
            return {"errors": [f"label: {payload['error']}"], "steps": ["label: degraded"]}
        if payload.get("status") == "unavailable":
            return {"incident_label": payload,
                    "errors": [f"label: unavailable ({payload.get('reason')})"],
                    "steps": ["label: degraded (backend unavailable)"]}
        return {"incident_label": payload,
                "steps": [f"label: {payload.get('label') or 'uncertain'} "
                          f"(confidence={payload.get('confidence')}, "
                          f"status={payload.get('status')})"]}
    except Exception as e:
        return {"errors": [f"label: {e}"], "steps": ["label: degraded"]}


async def analytics_step(state: InvestigationState) -> dict:
    """Run attack graph analysis + STIX killchain in parallel.
    graph_step and killchain_step are independent, the attack graph
    operates on the IOC store while the killchain queries the Indexer
    per-srcip. Running them concurrently cuts ~30% from the serial path.
    """
    srcip = state.get("srcip")

    async def _run_graph():
        from mcp_server.tools.attack_graph import blueteam_attack_graph, AttackGraphInput
        out = await blueteam_attack_graph(AttackGraphInput(response_format="json"))
        return ("graph", _as_json(out), None)

    async def _run_killchain():
        if not srcip:
            return ("killchain", None, "skipped (no srcip)")
        from mcp_server.tools.stix_correlation import blueteam_stix_killchain, StixKillchainInput
        out = await blueteam_stix_killchain(StixKillchainInput(
            srcip=srcip, since=state.get("window", "24h"), response_format="json"))
        return ("killchain", _as_json(out), None)

    tasks = [
        _with_timeout(_run_graph(), "graph"),
        _with_timeout(_run_killchain(), "killchain"),
    ]
    results = await asyncio.gather(*tasks)

    update: dict = {"steps": [], "errors": []}
    for key, data, skip_reason in results:
        if skip_reason:
            update["steps"].append(f"{key}: {skip_reason}")
        elif isinstance(data, dict) and "error" not in data:
            update[key] = data
            if key == "graph":
                update["steps"].append("graph: attack graph analyzed")
            elif data.get("status") == "no_mitre_data":
                update["steps"].append("killchain: skipped (no rule.mitre.id in window)")
            else:
                update["steps"].append("killchain: STIX chain built")
        else:
            err = data.get("error", "unknown") if isinstance(data, dict) else str(data)
            update["errors"].append(f"{key}: {err}")
            update["steps"].append(f"{key}: degraded")
    return update


async def baseline_step(state: InvestigationState) -> dict:
    from mcp_server.tools.baseline import blueteam_baseline_drift, BaselineDriftInput
    try:
        out = await _with_timeout(
            blueteam_baseline_drift(BaselineDriftInput(
                window=state.get("window", "24h"), response_format="json")),
            "baseline")
        payload = _as_json(out)
        if payload.get("error"):
            return {"errors": [f"baseline: {payload['error']}"], "steps": ["baseline: degraded"]}
        return {"baseline": payload, "steps": ["baseline: drift evaluated"]}
    except Exception as e:
        return {"errors": [f"baseline: {e}"], "steps": ["baseline: degraded"]}


def _format_decision(decision: dict) -> str:
    """One report line per prior decision. The heading carries the advisory status,
    so each line only has to name the decision, its origin and its age."""
    age = decision.get("age_days")
    when = f"last confirmed {age:g}d ago" if isinstance(age, (int, float)) else "age unknown"
    origin = decision.get("recorded_by") or "unknown"
    if decision.get("advisory"):
        origin += ", machine-recorded"
    return (f"{decision.get('verdict') or 'unknown'} via {origin}, {when}, "
            f"support {int(decision.get('support_count') or 1)}")


async def _advisory_paragraphs(cve_ids: list[str]) -> list[str]:
    """Flatten vendor advisories for the top CVEs into report paragraphs.
    One line per CVE, best-effort: a failed/timed-out lookup degrades to a note."""
    if not cve_ids:
        return []
    from mcp_server.threat_intel.vendor_advisory import get_vendor_advisory
    lines: list[str] = []
    for cid in cve_ids[:5]:
        try:
            adv = await _with_timeout(get_vendor_advisory(cid), "report_advisory")
        except Exception:
            lines.append(f"{cid}: advisory lookup failed")
            continue
        if not isinstance(adv, dict) or "microsoft" not in adv:
            lines.append(f"{cid}: advisory lookup timed out")
            continue
        ms = adv.get("microsoft") or {}
        rh = adv.get("redhat") or {}
        ub = adv.get("ubuntu") or {}
        parts = [cid]
        if ms.get("_error"):
            parts.append("Microsoft: lookup failed")
        elif ms.get("title"):
            parts.append(f"Microsoft: {ms['title'][:80]}")
        if rh.get("_error"):
            parts.append("Red Hat: lookup failed")
        elif rh.get("severity"):
            ids = [a["advisory"] for a in rh.get("advisories", []) if a.get("advisory")][:3]
            parts.append(f"Red Hat: {rh['severity']}" + (f" ({', '.join(ids)})" if ids else ""))
        if ub.get("_error"):
            parts.append("Ubuntu: lookup failed")
        elif ub.get("priority"):
            notices = [n["id"] for n in ub.get("notices", []) if n.get("id")][:3]
            parts.append(f"Ubuntu: {ub['priority']}" + (f" ({', '.join(notices)})" if notices else ""))
        lines.append(" | ".join(parts))
    return lines


async def report_step(state: InvestigationState) -> dict:
    if not state.get("generate_report"):
        return {"steps": ["report: skipped"]}
    from mcp_server.tools.report_export import blueteam_export_report, ReportExportInput
    try:
        steps = list(state.get("steps") or [])
        corr = state.get("correlation") or {}
        summary = f"{len(steps)} investigation steps executed"
        vulns = state.get("vulnerabilities") or []
        cve_ids = [v.get("cve_id") for v in vulns if v.get("cve_id")]

        sections: list[dict] = [{
            "heading": "Investigation Summary",
            "paragraphs": [summary, json.dumps(corr.get("unified_scoring", {}), indent=2)],
            "bullets": steps[-10:],
        }]
        clusters = state.get("clusters") or {}
        assignment = clusters.get("assignment") if isinstance(clusters, dict) else None
        if assignment:
            sections[0]["bullets"].append(
                f"cluster: label {assignment.get('label')} "
                f"(novelty={assignment.get('novelty')}, distance={assignment.get('distance')})")
        label = state.get("incident_label") or {}
        if label:
            sections[0]["bullets"].append(
                f"label: {label.get('label') or label.get('status')} "
                f"(confidence={label.get('confidence')}, status={label.get('status')})")
        recalled = state.get("recalled_memory") or {}
        prior = [_format_decision(unit) for unit in recalled.get("decisions") or []]
        reasons = [f"reason (tainted): {(unit.get('text') or '')[:200]}"
                   for unit in recalled.get("recent_reasons") or []]
        if prior or reasons:
            paragraphs = [str(recalled.get("boundary") or "")]
            if reasons:
                paragraphs.append(
                    "The evidence entries below are subject-scoped history, not the reason "
                    "for any single decision above.")
            sections.append({
                "heading": "Prior decisions (historical memory, advisory)",
                "paragraphs": paragraphs,
                "bullets": prior + reasons,
            })
        if cve_ids:
            advisory = await _advisory_paragraphs(cve_ids)
            sections.append({
                "heading": "Vendor Advisories",
                "paragraphs": advisory or ["No vendor advisories returned."],
                "bullets": [],
            })

        out = await blueteam_export_report(ReportExportInput(
            format="docx",
            path=f"{state.get('report_dir') or default_report_dir()}/investigation_{uuid.uuid4().hex[:8]}.docx",
            title="SOC Investigation (Blue Team MCP)",
            docx_sections=sections,
        ))
        payload = _as_json(out)
        if payload.get("error"):
            return {"errors": [f"report: {payload['error']}"], "steps": ["report: degraded"]}
        return {"report_path": payload.get("path"),
                "steps": [f"report: {payload.get('path')}"]}
    except Exception as e:
        return {"errors": [f"report: {e}"], "steps": ["report: degraded"]}


async def verdict_step(state: InvestigationState) -> dict:
    srcip = state.get("srcip")
    if not state.get("record_verdict") or not srcip:
        return {"steps": ["verdict: skipped"]}
    # The internal entry point, not the MCP tool: the tool refuses anything that did not
    # arrive as an authenticated HTTP request, and an automated verdict must never be
    # filed as an analyst decision.
    from mcp_server.tools.investigation_history import (MarkInvestigatedInput,
                                                        record_workflow_verdict)
    try:
        out = await record_workflow_verdict(MarkInvestigatedInput(
            srcip=srcip, verdict=state.get("verdict_label", "suspicious"),
            notes="auto investigation workflow"))
        payload = _as_json(out)
        if payload.get("error"):
            return {"errors": [f"verdict: {payload['error']}"], "steps": ["verdict: degraded"]}
        return {"verdict": payload, "steps": ["verdict: recorded"]}
    except Exception as e:
        return {"errors": [f"verdict: {e}"], "steps": ["verdict: degraded"]}


# Conditional routing
def _has_targets(state: InvestigationState) -> str:
    if (state.get("extract_iocs") or state.get("srcip")
            or state.get("dependency_manifest")):
        return "enrich"
    return "analytics"


def _after_fp_check(state: InvestigationState) -> str:
    """Short-circuit the expensive path for an indicator an analyst already
    resolved, otherwise fall through to the pre-existing target routing."""
    verdict = (state.get("fp_validation") or {}).get("verdict")
    if verdict in ("suppressed_exact", "conflicting_state"):
        return "suppressed"
    return _has_targets(state)


def _correlate_flagged(state: InvestigationState) -> bool:
    us = (state.get("correlation") or {}).get("unified_scoring", {})
    return bool(us.get("engine_a_triggers") or us.get("engine_b_anomalies"))


def _after_analytics(state: InvestigationState) -> str:
    if _correlate_flagged(state):
        return "baseline"
    if state.get("generate_report"):
        return "report"
    return "verdict" if state.get("record_verdict") else END


def _after_baseline(state: InvestigationState) -> str:
    if state.get("generate_report"):
        return "report"
    return "verdict" if state.get("record_verdict") else END


def _after_report(state: InvestigationState) -> str:
    return "verdict" if state.get("record_verdict") else END


def build_investigation_graph(checkpointer=None):
    """Build and compile the StateGraph. checkpointer defaults to InMemorySaver;
    pass an AsyncSqliteSaver (created inside the running loop) for durable
    persistence.
    Graph: START -> extract -> fp_check -> enrich -> vuln -> correlate -> cluster -> label -> analytics -> baseline -> report -> verdict -> END
    fp_check is opt-in (check_false_positive) and routes straight to verdict when
    the indicator is already suppressed, skipping enrichment, correlation and the
    report for an alert an analyst already closed.
    analytics runs graph (networkx) and killchain (STIX) concurrently.
    """
    g = StateGraph(InvestigationState)
    g.add_node("recall", recall_step)
    g.add_node("extract", extract_step)
    g.add_node("fp_check", fp_check_step)
    g.add_node("enrich", enrich_step)
    g.add_node("vuln", vuln_step)
    g.add_node("correlate", correlate_step)
    g.add_node("cluster", cluster_step)
    g.add_node("label", label_step)
    g.add_node("analytics", analytics_step)
    g.add_node("baseline", baseline_step)
    g.add_node("report", report_step)
    g.add_node("verdict", verdict_step)
    g.add_edge(START, "recall")
    g.add_edge("recall", "extract")
    g.add_edge("extract", "fp_check")
    g.add_conditional_edges("fp_check", _after_fp_check, {
        "suppressed": "verdict", "enrich": "enrich", "analytics": "analytics"})
    g.add_edge("enrich", "vuln")
    g.add_edge("vuln", "correlate")
    g.add_edge("correlate", "cluster")
    g.add_edge("cluster", "label")
    g.add_edge("label", "analytics")
    g.add_conditional_edges("analytics", _after_analytics, {
        "baseline": "baseline", "report": "report", "verdict": "verdict", END: END})
    g.add_conditional_edges("baseline", _after_baseline, {
        "report": "report", "verdict": "verdict", END: END})
    g.add_conditional_edges("report", _after_report, {"verdict": "verdict", END: END})
    g.add_edge("verdict", END)
    return g.compile(checkpointer=checkpointer or InMemorySaver())


# In-memory singleton (not event-loop-bound; safe to reuse across ainvoke calls).
_investigation_graph = build_investigation_graph()


async def run_investigation(alert_text: str | None = None, srcip: str | None = None,
                            window: str = "24h", use_attack_graph: bool = True,
                            generate_report: bool = False,
                            record_verdict: bool = False, verdict_label: str = "suspicious",
                            report_dir: str | None = None,
                            dependency_manifest: str | None = None,
                            check_false_positive: bool = False) -> dict:
    """Run the investigation workflow end-to-end and return the final state summary.
    With BLUETEAM_LANGGRAPH_DB set the thread is subject-keyed, so `prior_runs` and
    `prior_verdict` report what earlier runs of the same subject recorded.
    """
    initial: InvestigationState = {
        "alert_text": alert_text or "",
        "srcip": srcip,
        "window": window,
        "dependency_manifest": dependency_manifest,
        "use_attack_graph": use_attack_graph,
        "check_false_positive": check_false_positive,
        "generate_report": generate_report,
        "record_verdict": record_verdict,
        "verdict_label": verdict_label,
        "report_dir": report_dir or default_report_dir(),
        # Reset output channels: on a durable thread a step this run skips would
        # otherwise report the previous run's value, and three routing predicates
        # read fp_validation / correlation / extract_iocs.
        "extract_iocs": None,
        "fp_validation": None,
        "enrichment": None,
        "vulnerabilities": None,
        "correlation": None,
        "clusters": None,
        "incident_label": None,
        "attack_graph": None,
        "killchain": None,
        "baseline": None,
        "report_path": None,
        "verdict": None,
        "recalled_memory": None,
        "steps": [],
        "errors": [],
        "runs": 1,
    }
    subject = _subject_for_run(srcip, alert_text)
    config = {"configurable": {"thread_id": thread_id_for(_DB_PATH, subject)}}
    before = None
    if _DB_PATH:
        # context-managed AsyncSqliteSaver: the aiosqlite connection is
        # opened and closed on THIS running loop, avoiding the stale-loop deadlock
        # that killed the module-level checkpointer.
        _ensure_aiosqlite_is_alive()
        from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
        parent = os.path.dirname(_DB_PATH)
        if parent:
            os.makedirs(parent, exist_ok=True)
        async with AsyncSqliteSaver.from_conn_string(_DB_PATH) as cp:
            graph = build_investigation_graph(cp)
            # Read the subject's prior runs before this run's input write lands.
            before = await graph.aget_state(config)
            initial["steps"] = [_RUN_MARKER]
            initial["errors"] = [_RUN_MARKER]
            with full_payload():
                final = await graph.ainvoke(initial, config=config)
    else:
        with full_payload():
            final = await _investigation_graph.ainvoke(initial, config=config)
    prior = (before.values or {}) if before is not None else {}
    # Without a durable thread there is no marker, and the log is already this run's.
    steps = _this_run(final.get("steps") or [])
    errors = _this_run(final.get("errors") or [])
    summary = {
        "status": "degraded" if errors else "complete",
        "srcip": srcip,
        "prior_runs": int(prior.get("runs") or 0),
        "prior_verdict": prior.get("verdict"),
        "steps": steps,
        "errors": errors,
        "extract_iocs": (final.get("extract_iocs") or {}).get("ips", [])[:10],
        "fp_validation": final.get("fp_validation"),
        "enrichment": final.get("enrichment"),
        "vulnerabilities": final.get("vulnerabilities"),
        "correlation": (final.get("correlation") or {}).get("unified_scoring"),
        "incident_label": final.get("incident_label"),
        "attack_graph": final.get("attack_graph"),
        "killchain": (final.get("killchain") or {}).get("tactics_seen"),
        "baseline": (final.get("baseline") or {}).get("stats"),
        "report_path": final.get("report_path"),
        "verdict": final.get("verdict"),
    }
    # Only when memory produced something, so a disabled store leaves this summary
    # identical to the pre-memory behaviour.
    recalled = final.get("recalled_memory")
    return summary if recalled is None else {**summary, "recalled_memory": recalled}
