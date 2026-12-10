#!/usr/bin/env python3
"""C0b: does bounded case retrieval cost fewer provider tokens than the verbatim corpus?

This module is the measurement harness only. It defines the record shape, aggregates
records, and checks the required-fact manifest. It does **not** call a provider: the
usage numbers have to come from a client that talks to a model, and no model is
available in this environment.

What that means in practice:

- ``summarize()`` refuses to invent a result. Hand it no records and it says so.
- ``median_reduction()`` returns ``None`` until both arms have a record, so the 25%
  threshold cannot be "met" by an empty baseline.
- ``main()`` exits non-zero with a plain message when there is nothing to measure,
  rather than printing zeros that look like a measurement.

Design of the comparison, pre-registered:

- Baseline arm: every eligible case record body supplied verbatim, same partition,
  same case id, no summarisation and no chunk truncation.
- Bounded arm: ``blueteam_rag_query(case_id=...)`` over the same records.
- 20 paired replays per scenario per arm, identical task and instructions.
- Pass condition: median provider-reported input tokens fall by at least 25%, and no
  scenario loses a required IOC, verdict, evidence locator, or temporal distinction.

Run: ``python3 -m tests.bench_c0b_memory --help``
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path
from typing import Iterable, Optional, Sequence

# Scenario ids are the eight registered in the plan. A record whose scenario is not
# here is a typo or an unregistered run, and would silently land in the wrong bucket.
SCENARIOS = (
    "s1_short_case",
    "s2_long_case",
    "s3_multiple_iocs",
    "s4_sequential_updates",
    "s5_superseded_verdict",
    "s6_cross_case_same_partition",
    "s7_cross_partition_same_case_id",
    "s8_no_match",
)

ARMS = ("baseline", "bounded")

REPLAYS = 20

# The pre-registered threshold, in one place so a report cannot quietly use a softer one.
THRESHOLD = 0.25

# Every field a usage record must carry. A record missing one is rejected at load time,
# because a half-filled record aggregates into a confident-looking number.
REQUIRED_FIELDS = (
    "scenario", "arm", "replay", "provider", "model", "input_tokens",
    "output_tokens", "completed", "required_facts_ok",
)

OPTIONAL_FIELDS = ("cached_input_tokens", "cost_usd", "latency_ms", "failure_reason")


class HarnessError(ValueError):
    """A record or a report would be misleading if it were produced."""


def validate_record(record: dict) -> None:
    missing = [field for field in REQUIRED_FIELDS if field not in record]
    if missing:
        raise HarnessError(f"usage record is missing {missing}")
    if record["scenario"] not in SCENARIOS:
        raise HarnessError(f"unknown scenario {record['scenario']!r}")
    if record["arm"] not in ARMS:
        raise HarnessError(f"unknown arm {record['arm']!r}")
    for field in ("input_tokens", "output_tokens", "replay"):
        if not isinstance(record[field], int) or record[field] < 0:
            raise HarnessError(f"{field} must be a non-negative int, got {record[field]!r}")


def median_iqr(values: Sequence[float]) -> dict:
    """Median and interquartile spread. Twenty replays of a deterministic client measure
    model nondeterminism, so a bare median hides exactly the variance worth reporting."""
    if not values:
        raise HarnessError("no values to summarise")
    ordered = sorted(values)
    if len(ordered) == 1:
        return {"n": 1, "median": float(ordered[0]), "iqr_low": None, "iqr_high": None}
    quartiles = statistics.quantiles(ordered, n=4, method="inclusive")
    return {"n": len(ordered), "median": float(statistics.median(ordered)),
            "iqr_low": float(quartiles[0]), "iqr_high": float(quartiles[2])}


def _arm_values(records: Iterable[dict], scenario: str, arm: str,
                field: str = "input_tokens") -> list[float]:
    return [float(r[field]) for r in records
            if r["scenario"] == scenario and r["arm"] == arm and r["completed"]]


def required_facts_missing(record: dict, required: Sequence[str],
                           context: str) -> list[str]:
    """Which required items are absent from the model-visible context.

    Called per replay with the exact text the model received, so "the prompt got
    smaller" cannot be confused with "the retrieval worked".
    """
    return [item for item in required if item not in context]


def summarize(records: Sequence[dict]) -> dict:
    """Per-scenario and overall stats, plus whether the threshold was met.

    ``reduction`` is ``None`` unless both arms have at least one completed replay. It is
    never defaulted to 1.0 or 0.0, because either default reads as a measured result.
    """
    if not records:
        raise HarnessError("no usage records: nothing has been measured, so nothing "
                           "can be reported")
    for record in records:
        validate_record(record)

    per_scenario: dict[str, dict] = {}
    for scenario in SCENARIOS:
        baseline = _arm_values(records, scenario, "baseline")
        bounded = _arm_values(records, scenario, "bounded")
        entry: dict = {"baseline": median_iqr(baseline) if baseline else None,
                       "bounded": median_iqr(bounded) if bounded else None,
                       "reduction": None,
                       "facts_lost": [r.get("failure_reason") or ""
                                      for r in records
                                      if r["scenario"] == scenario
                                      and not r.get("required_facts_ok", True)]}
        if baseline and bounded:
            base_median = entry["baseline"]["median"]
            bound_median = entry["bounded"]["median"]
            if base_median > 0:
                entry["reduction"] = round(1.0 - bound_median / base_median, 4)
        per_scenario[scenario] = entry

    reductions = [entry["reduction"] for entry in per_scenario.values()
                  if entry["reduction"] is not None]
    overall = median_iqr(reductions) if reductions else None
    incomplete = [name for name, entry in per_scenario.items()
                  if entry["reduction"] is None]
    lost = [name for name, entry in per_scenario.items() if entry["facts_lost"]]

    met = (overall is not None and overall["median"] >= THRESHOLD and not lost)
    return {"threshold": THRESHOLD,
            "replays_expected": REPLAYS,
            "scenarios_complete": len(SCENARIOS) - len(incomplete),
            "scenarios_incomplete": incomplete,
            "scenarios_losing_required_facts": lost,
            "overall_reduction": overall,
            "threshold_met": met,
            "per_scenario": per_scenario,
            # Kept verbatim: a reader has to be able to check the aggregate against the
            # models and settings that produced it.
            "models": [list(pair) for pair in
                       sorted({(r["provider"], r["model"]) for r in records})]}


def load_records(path: Path) -> list[dict]:
    """Read a JSONL usage log produced by the measuring client."""
    if not path.exists():
        raise HarnessError(f"no usage log at {path}")
    records = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except ValueError as exc:
            raise HarnessError(f"{path}:{lineno} is not JSON: {exc}") from exc
    return records


def write_report(report: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Aggregate a C0b usage log. Does not call a provider.")
    parser.add_argument("--usage", type=Path, default=None,
                        help="JSONL usage log written by the measuring client.")
    parser.add_argument("--out", type=Path, default=None,
                        help="Where to write the JSON report.")
    args = parser.parse_args(argv)

    if args.usage is None:
        print("Nothing measured. This harness aggregates a provider usage log; it does "
              "not produce one. Run the measuring client against an approved provider "
              "and pass its log with --usage.", file=sys.stderr)
        return 2

    try:
        report = summarize(load_records(args.usage))
    except HarnessError as exc:
        print(f"Cannot report: {exc}", file=sys.stderr)
        return 2

    if args.out:
        write_report(report, args.out)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
