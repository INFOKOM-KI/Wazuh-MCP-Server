#!/usr/bin/env python3
"""
© NAuliajati - TangerangKota-CSIRT
Prometheus /metrics instrumentation - zero-dependency counters.

Instrumented choke points (one line each):
  - _audit_log()                     -> tool call counters (all audited tools)
  - response_pipeline()              -> per-tool duration (pipeline tools)
  - _redact_alert_data() gate raise  -> forensic-bypass rejections
  - _check_rate_limit() hit          -> rate-limit rejections
  - tool return, in BlueTeamFastMCP.add_tool -> per-tool response size

Rendered by the `metrics://prometheus` MCP resource in tools/metrics.py, which is an
MCP resource rather than an HTTP `/metrics` endpoint: a standard Prometheus scraper
cannot poll it, so retrieval needs an MCP-aware collector.
"""
from __future__ import annotations
import math
import threading
import time
import uuid
from contextvars import ContextVar
from typing import Optional

_calls: dict[str, int] = {}
_durations: dict[str, float] = {}   # {tool: total_ms}
_pipeline_calls: dict[str, int] = {}
_gate_failures = 0
_rate_limit_hits = 0
_digest_chars = 0
_digest_renders = 0
_lock = threading.Lock()


def record_call(tool: str) -> None:
    """Increment the call counter for a tool (audit path)."""
    with _lock:
        _calls[tool] = _calls.get(tool, 0) + 1


def record_timing(tool: str, duration_ms: float) -> None:
    """Record a completed pipeline execution duration."""
    with _lock:
        _durations[tool] = _durations.get(tool, 0.0) + duration_ms
        _pipeline_calls[tool] = _pipeline_calls.get(tool, 0) + 1


def record_gate_failure() -> None:
    global _gate_failures
    with _lock:
        _gate_failures += 1


def record_digest(chars: int) -> None:
    """Count a rendered context digest and the characters it added to the response.

    Characters, not tokens: no tokenizer is installed and claiming tokens from a
    character count would be a fabricated measurement.
    """
    global _digest_chars, _digest_renders
    with _lock:
        _digest_renders += 1
        _digest_chars += max(0, int(chars))


def record_rate_limit_hit() -> None:
    global _rate_limit_hits
    with _lock:
        _rate_limit_hits += 1


# Per-call probe the tool wrapper opens and closes. It lives here because metrics has
# no package imports: tool_schema -> audit -> mcp_server/__init__ -> tool_schema is
# already a cycle, and adding another edge to it would bite at import time.
_response_probe: ContextVar[Optional[dict]] = ContextVar("response_size_probe",
                                                        default=None)


def begin_response_probe():
    """Open a size probe for the tool call about to run. Returns the reset token."""
    return _response_probe.set({"chars_in": 0, "truncated": False})


def end_response_probe(token) -> dict:
    """Close the probe and return what it saw. Safe when nothing was probed."""
    probe = _response_probe.get() or {"chars_in": 0, "truncated": False}
    _response_probe.reset(token)
    return probe


def note_response_chars(chars: int) -> None:
    """Record a pre-truncation body size. The largest one seen during a call wins."""
    probe = _response_probe.get()
    if probe is not None and chars > probe["chars_in"]:
        probe["chars_in"] = chars


def note_response_truncation() -> None:
    """Mark that this call replaced a body for being over the character limit."""
    probe = _response_probe.get()
    if probe is not None:
        probe["truncated"] = True


# Fixed bucket bounds in characters. A 1-2-5 ladder reads as round numbers in a report,
# which a pure power-of-two ladder does not. A value goes in the first bucket whose upper
# bound exceeds it; anything at or above the last bound lands in the overflow bucket.
RESPONSE_BUCKET_BOUNDS = (0, 100, 200, 500, 1_000, 2_000, 5_000, 10_000, 20_000,
                          50_000, 100_000, 200_000, 500_000, 1_000_000)
# Bucket i covers [BOUNDS[i], BOUNDS[i+1]) for every i except the last, which covers
# [BOUNDS[-1], +Inf). So there are len(BOUNDS) buckets and the final one is the overflow.
RESPONSE_BUCKET_COUNT = len(RESPONSE_BUCKET_BOUNDS)

_response_size: dict[str, dict] = {}

# A random token per process, so a collector can tell a restart from a counter reset.
# Not derived from the hostname or any deployment detail.
PROCESS_INSTANCE = uuid.uuid4().hex[:12]
PROCESS_STARTED_AT = time.time()


def _bucket_index(chars: int) -> int:
    """Index of the bucket holding ``chars``. The last index is the overflow bucket."""
    for index in range(RESPONSE_BUCKET_COUNT - 1, 0, -1):
        if chars >= RESPONSE_BUCKET_BOUNDS[index]:
            return index
    return 0


def _empty_entry() -> dict:
    return {"responses": 0, "chars_in_total": 0, "chars_out_total": 0, "truncations": 0,
            "max_chars_in": 0, "max_chars_out": 0,
            "hist_in": [0] * RESPONSE_BUCKET_COUNT,
            "hist_out": [0] * RESPONSE_BUCKET_COUNT}


def record_response_size(tool: str, chars_in: int, chars_out: int,
                         truncated: bool) -> None:
    """Record one completed tool response by size.

    ``chars_in`` is the largest pre-truncation body seen while the call ran, so a tool
    that truncates internally and then passes through the decorator still reports the
    raw size. ``chars_out`` is what the caller actually received.

    Counters, maxima and histogram buckets are cumulative for the life of the process.
    No individual response is retained, and no payload, parameter, indicator or address
    is stored: a bounded tool-name label and integers only. These are characters, not
    tokens. No tokenizer is installed, so calling them tokens would be fabricated.
    """
    chars_in = max(0, int(chars_in))
    chars_out = max(0, int(chars_out))
    in_bucket = _bucket_index(chars_in)
    out_bucket = _bucket_index(chars_out)
    with _lock:
        entry = _response_size.get(tool)
        if entry is None:
            entry = _empty_entry()
            _response_size[tool] = entry
        entry["responses"] += 1
        entry["chars_in_total"] += chars_in
        entry["chars_out_total"] += chars_out
        if truncated:
            entry["truncations"] += 1
        # Independent monotonic maxima: a bucket boundary moving is no reason for the
        # observed maximum to fall back.
        if chars_in > entry["max_chars_in"]:
            entry["max_chars_in"] = chars_in
        if chars_out > entry["max_chars_out"]:
            entry["max_chars_out"] = chars_out
        entry["hist_in"][in_bucket] += 1
        entry["hist_out"][out_bucket] += 1


def bucket_percentile(counts: list[int], fraction: float) -> dict:
    """Percentile from bucket counts, reported as the landing bucket's upper bound.

    Returns ``{"value": int | None, "overflow": bool, "lower": int, "upper": int | None}``.
    A percentile in the overflow bucket returns ``value: None``: the bucket has no upper
    bound, so any number would be invented rather than measured.
    """
    total = sum(counts)
    if total <= 0:
        return {"value": None, "overflow": False, "lower": 0, "upper": None}
    rank = max(1, math.ceil(fraction * total))
    seen = 0
    for index, count in enumerate(counts):
        if count == 0:
            continue
        seen += count
        if seen < rank:
            continue
        lower = RESPONSE_BUCKET_BOUNDS[index]
        if index >= RESPONSE_BUCKET_COUNT - 1:
            # The overflow bucket has no upper bound, so a number here would be invented.
            return {"value": None, "overflow": True, "lower": lower, "upper": None}
        upper = RESPONSE_BUCKET_BOUNDS[index + 1]
        return {"value": upper, "overflow": False, "lower": lower, "upper": upper}
    return {"value": None, "overflow": False, "lower": 0, "upper": None}


def merge_histograms(histograms: list[list[int]]) -> list[int]:
    """Add bucket counts from several collection intervals or process epochs.

    Buckets are fixed, so addition is exact: no bucket needs resampling to merge, which
    is the whole reason the histogram replaced per-response samples.
    """
    merged = [0] * RESPONSE_BUCKET_COUNT
    for histogram in histograms:
        if len(histogram) != RESPONSE_BUCKET_COUNT:
            raise ValueError("histogram length does not match the bucket layout")
        for index, count in enumerate(histogram):
            merged[index] += int(count)
    return merged


def _response_size_report() -> dict:
    """Per-tool response-size summary. Caller holds the lock."""
    report = {}
    for tool, entry in sorted(_response_size.items()):
        median_out = bucket_percentile(entry["hist_out"], 0.5)
        p95_out = bucket_percentile(entry["hist_out"], 0.95)
        report[tool] = {
            "responses": entry["responses"],
            "chars_in_total": entry["chars_in_total"],
            "chars_out_total": entry["chars_out_total"],
            "truncations": entry["truncations"],
            "max_chars_in": entry["max_chars_in"],
            "max_chars_out": entry["max_chars_out"],
            "approx_median_chars_out": median_out["value"],
            "approx_p95_chars_out": p95_out["value"],
            "p95_overflow": p95_out["overflow"],
            "median_overflow": median_out["overflow"],
            "hist_chars_in": list(entry["hist_in"]),
            "hist_chars_out": list(entry["hist_out"]),
        }
    return report


def reset_response_size() -> None:
    """Clear the response-size counters (tests and an operator starting a new window)."""
    with _lock:
        _response_size.clear()


def snapshot() -> dict:
    """JSON-safe snapshot (used by the metrics resource + tests)."""
    with _lock:
        return {
            "tool_calls": dict(_calls),
            "pipeline": {
                "tools": dict(_pipeline_calls),
                "duration_ms_total": dict(_durations),
            },
            "redaction_gate_failures": _gate_failures,
            "rate_limit_hits": _rate_limit_hits,
            "digest": {"renders": _digest_renders, "chars": _digest_chars},
            "response_size": {
                "unit": "characters",
                "not_tokens": "no tokenizer is installed; these are character counts",
                "process_instance": PROCESS_INSTANCE,
                "process_started_at": round(PROCESS_STARTED_AT, 3),
                "cumulative": "counters, maxima and buckets cover this process only",
                "bucket_bounds": list(RESPONSE_BUCKET_BOUNDS),
                "bucket_layout": "index i covers [bounds[i], bounds[i+1]) except the "
                                 "last, which is the overflow bucket [last bound, +Inf)",
                "percentiles": "bucket-approximated: the upper bound of the landing "
                               "bucket, never an exact sample",
                "by_tool": _response_size_report(),
            },
        }


def _prometheus_le(bucket_index: int) -> str:
    """`le` label for a bucket: its exclusive upper bound, or +Inf for the overflow one."""
    if bucket_index >= RESPONSE_BUCKET_COUNT - 1:
        return "+Inf"
    return str(RESPONSE_BUCKET_BOUNDS[bucket_index + 1])


def _q(name: str) -> str:
    """Escape a Prometheus label value."""
    return name.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prometheus() -> str:
    """Render the Prometheus text exposition format."""
    with _lock:
        lines = [
            "# HELP blue_team_mcp_tool_calls_total Tool calls recorded via the audit path.",
            "# TYPE blue_team_mcp_tool_calls_total counter",
        ]
        for tool, n in sorted(_calls.items()):
            lines.append(f'blue_team_mcp_tool_calls_total{{tool="{_q(tool)}"}} {n}')
        lines += [
            "# HELP blue_team_mcp_pipeline_calls_total response_pipeline tool executions.",
            "# TYPE blue_team_mcp_pipeline_calls_total counter",
        ]
        for tool, n in sorted(_pipeline_calls.items()):
            lines.append(f'blue_team_mcp_pipeline_calls_total{{tool="{_q(tool)}"}} {n}')
        lines += [
            "# HELP blue_team_mcp_pipeline_duration_ms_total Cumulative pipeline execution time.",
            "# TYPE blue_team_mcp_pipeline_duration_ms_total counter",
        ]
        for tool, ms in sorted(_durations.items()):
            lines.append(f'blue_team_mcp_pipeline_duration_ms_total{{tool="{_q(tool)}"}} {ms:.1f}')
        lines.append("# HELP blue_team_mcp_redaction_gate_failures_total Forensic bypass attempts rejected.")
        lines.append("# TYPE blue_team_mcp_redaction_gate_failures_total counter")
        lines.append(f"blue_team_mcp_redaction_gate_failures_total {_gate_failures}")
        lines.append("# HELP blue_team_mcp_rate_limit_hits_total Rate-limit rejections.")
        lines.append("# TYPE blue_team_mcp_rate_limit_hits_total counter")
        lines.append(f"blue_team_mcp_rate_limit_hits_total {_rate_limit_hits}")

        # Response size. Characters, not tokens. Bucket counters are cumulative (`le`
        # semantics) so a standard histogram_quantile works after collection, but they
        # are approximate to the bucket width; the HELP text says so.
        lines.append("# HELP blue_team_mcp_responses_total Completed tool responses measured.")
        lines.append("# TYPE blue_team_mcp_responses_total counter")
        for tool, entry in sorted(_response_size.items()):
            lines.append(f'blue_team_mcp_responses_total{{tool="{_q(tool)}"}} {entry["responses"]}')

        lines.append("# HELP blue_team_mcp_response_chars_out Response characters returned, "
                     "bucket-approximated by the upper bound.")
        lines.append("# TYPE blue_team_mcp_response_chars_out histogram")
        for tool, entry in sorted(_response_size.items()):
            _le = _prometheus_le
            running = 0
            for index, count in enumerate(entry["hist_out"]):
                running += count
                lines.append('blue_team_mcp_response_chars_out_bucket'
                             f'{{tool="{_q(tool)}",le="{_le(index)}"}} {running}')
            lines.append(f'blue_team_mcp_response_chars_out_sum{{tool="{_q(tool)}"}} '
                         f'{entry["chars_out_total"]}')
            lines.append(f'blue_team_mcp_response_chars_out_count{{tool="{_q(tool)}"}} '
                         f'{entry["responses"]}')

        lines.append("# HELP blue_team_mcp_response_chars_in Response characters before "
                     "truncation, bucket-approximated by the upper bound.")
        lines.append("# TYPE blue_team_mcp_response_chars_in histogram")
        for tool, entry in sorted(_response_size.items()):
            _le = _prometheus_le
            running = 0
            for index, count in enumerate(entry["hist_in"]):
                running += count
                lines.append('blue_team_mcp_response_chars_in_bucket'
                             f'{{tool="{_q(tool)}",le="{_le(index)}"}} {running}')
            lines.append(f'blue_team_mcp_response_chars_in_sum{{tool="{_q(tool)}"}} '
                         f'{entry["chars_in_total"]}')

        lines.append("# HELP blue_team_mcp_response_truncations_total Responses whose body "
                     "was replaced for exceeding the character limit.")
        lines.append("# TYPE blue_team_mcp_response_truncations_total counter")
        for tool, entry in sorted(_response_size.items()):
            lines.append('blue_team_mcp_response_truncations_total'
                         f'{{tool="{_q(tool)}"}} {entry["truncations"]}')

        lines.append("# HELP blue_team_mcp_response_chars_out_max Largest response observed "
                     "in this process lifetime.")
        lines.append("# TYPE blue_team_mcp_response_chars_out_max gauge")
        for tool, entry in sorted(_response_size.items()):
            lines.append('blue_team_mcp_response_chars_out_max'
                         f'{{tool="{_q(tool)}"}} {entry["max_chars_out"]}')

    # registry / store sizes (imported lazily to avoid import cycles)
    try:
        from mcp_server.core.attacker_registry import registry_stats as _reg_stats
        lines.append("# HELP blue_team_mcp_attacker_registry_entries Registered attacker IOCs.")
        lines.append("# TYPE blue_team_mcp_attacker_registry_entries gauge")
        lines.append(f"blue_team_mcp_attacker_registry_entries {_reg_stats()['entries']}")
    except Exception:
        pass
    try:
        from mcp_server.core.ioc_store import ioc_stats as _ioc_stats
        lines.append("# HELP blue_team_mcp_ioc_store_entries Recorded IOC lifecycle entries.")
        lines.append("# TYPE blue_team_mcp_ioc_store_entries gauge")
        lines.append(f"blue_team_mcp_ioc_store_entries {_ioc_stats()['entries']}")
    except Exception:
        pass
    return "\n".join(lines) + "\n"
