#!/usr/bin/env python3
"""The C0b harness itself: aggregation, the manifest check, and the refusal paths.

No provider is called and no token figure is asserted as a finding. The point of these
tests is that the harness cannot manufacture a result: an empty log, a half-filled
record, and a single-arm log all have to fail loudly rather than report a saving.
"""
from __future__ import annotations
import json
import os

# Seeded before the conftest fixtures import mcp_server, which hard-fails without them.
os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import pytest

from tests import bench_c0b_memory as bench


def _record(scenario="s1_short_case", arm="baseline", replay=0, input_tokens=1000,
            **overrides):
    record = {"scenario": scenario, "arm": arm, "replay": replay,
              "provider": "example", "model": "example-1", "input_tokens": input_tokens,
              "output_tokens": 100, "completed": True, "required_facts_ok": True}
    record.update(overrides)
    return record


def test_empty_log_is_refused_rather_than_reported_as_zero():
    with pytest.raises(bench.HarnessError):
        bench.summarize([])


def test_missing_file_is_refused(tmp_path):
    with pytest.raises(bench.HarnessError):
        bench.load_records(tmp_path / "absent.jsonl")


def test_main_without_a_usage_log_exits_nonzero(capsys):
    assert bench.main([]) == 2
    assert "Nothing measured" in capsys.readouterr().err


def test_record_missing_a_required_field_is_rejected():
    record = _record()
    del record["input_tokens"]
    with pytest.raises(bench.HarnessError, match="input_tokens"):
        bench.summarize([record])


def test_unknown_scenario_is_rejected():
    with pytest.raises(bench.HarnessError, match="unknown scenario"):
        bench.summarize([_record(scenario="s9_invented")])


def test_unknown_arm_is_rejected():
    with pytest.raises(bench.HarnessError, match="unknown arm"):
        bench.summarize([_record(arm="optimised")])


def test_one_arm_alone_cannot_produce_a_reduction():
    """A baseline with no bounded arm is not a 100% saving, it is an unfinished run."""
    report = bench.summarize([_record(arm="baseline")])

    entry = report["per_scenario"]["s1_short_case"]
    assert entry["reduction"] is None
    assert report["overall_reduction"] is None
    assert report["threshold_met"] is False
    assert "s1_short_case" in report["scenarios_incomplete"]


def test_reduction_is_computed_between_paired_arms():
    records = ([_record(arm="baseline", replay=i, input_tokens=1000) for i in range(3)]
               + [_record(arm="bounded", replay=i, input_tokens=700) for i in range(3)])

    entry = bench.summarize(records)["per_scenario"]["s1_short_case"]

    assert entry["reduction"] == pytest.approx(0.3)
    assert entry["baseline"]["median"] == 1000.0
    assert entry["bounded"]["median"] == 700.0


def test_threshold_is_30_percent_cases():
    """At 25% exactly the threshold holds; below it, it does not. Both are pinned."""
    at_threshold = ([_record(arm="baseline", replay=i, input_tokens=1000) for i in range(2)]
                    + [_record(arm="bounded", replay=i, input_tokens=750) for i in range(2)])
    below = ([_record(arm="baseline", replay=i, input_tokens=1000) for i in range(2)]
             + [_record(arm="bounded", replay=i, input_tokens=800) for i in range(2)])

    assert bench.summarize(at_threshold)["per_scenario"]["s1_short_case"]["reduction"] == 0.25
    assert bench.summarize(below)["per_scenario"]["s1_short_case"]["reduction"] < bench.THRESHOLD


def test_losing_a_required_fact_blocks_the_pass_even_when_tokens_fall():
    """The whole point of the manifest: a smaller prompt is not a successful one."""
    records = ([_record(arm="baseline", replay=i, input_tokens=1000) for i in range(2)]
               + [_record(arm="bounded", replay=i, input_tokens=100,
                          required_facts_ok=False, failure_reason="missing IOC 203.0.113.9")
                  for i in range(2)])

    report = bench.summarize(records)

    assert report["per_scenario"]["s1_short_case"]["reduction"] == pytest.approx(0.9)
    assert report["scenarios_losing_required_facts"] == ["s1_short_case"]
    assert report["threshold_met"] is False


def test_incomplete_replays_are_excluded_from_the_median():
    records = ([_record(arm="baseline", replay=0, input_tokens=1000),
                _record(arm="baseline", replay=1, input_tokens=1000),
                _record(arm="baseline", replay=2, input_tokens=999999, completed=False)]
               + [_record(arm="bounded", replay=i, input_tokens=500) for i in range(2)])

    entry = bench.summarize(records)["per_scenario"]["s1_short_case"]

    assert entry["baseline"]["n"] == 2
    assert entry["baseline"]["median"] == 1000.0


def test_median_and_iqr_report_spread():
    stats = bench.median_iqr([10, 20, 30, 40, 50])

    assert stats["median"] == 30.0
    assert stats["n"] == 5
    assert stats["iqr_low"] < stats["median"] < stats["iqr_high"]


def test_single_value_has_no_spread_instead_of_fake_quartiles():
    stats = bench.median_iqr([42])

    assert stats == {"n": 1, "median": 42.0, "iqr_low": None, "iqr_high": None}


def test_manifest_naming_lists_every_missing_item():
    required = ["203.0.113.9", "true_positive", "rule.id:5710"]

    missing = bench.required_facts_missing({}, required,
                                           "case note: true_positive from 203.0.113.9")

    assert missing == ["rule.id:5710"]


def test_manifest_accepts_a_context_that_carries_everything():
    required = ["203.0.113.9", "true_positive"]

    assert bench.required_facts_missing({}, required,
                                        "true_positive for 203.0.113.9") == []


def test_jsonl_round_trip(tmp_path):
    path = tmp_path / "usage.jsonl"
    path.write_text("\n".join(json.dumps(_record()) for _ in range(2)) + "\n",
                    encoding="utf-8")

    assert len(bench.load_records(path)) == 2


def test_models_are_carried_into_the_report():
    """A reduction is only meaningful next to the model that produced it."""
    records = ([_record(arm="baseline"), _record(arm="bounded")]
               + [_record(arm="baseline", model="other-2"), _record(arm="bounded", model="other-2")])

    assert bench.summarize(records)["models"] == [["example", "example-1"],
                                                  ["example", "other-2"]]


def test_report_writes_where_told(tmp_path):
    out = tmp_path / "c0b" / "report.json"
    bench.write_report(bench.summarize([_record(arm="baseline"), _record(arm="bounded")]), out)

    assert json.loads(out.read_text(encoding="utf-8"))["threshold"] == bench.THRESHOLD


def test_all_eight_scenarios_are_registered():
    assert bench.SCENARIOS == (
        "s1_short_case", "s2_long_case", "s3_multiple_iocs", "s4_sequential_updates",
        "s5_superseded_verdict", "s6_cross_case_same_partition",
        "s7_cross_partition_same_case_id", "s8_no_match")
    assert bench.REPLAYS == 20
    assert bench.THRESHOLD == 0.25
