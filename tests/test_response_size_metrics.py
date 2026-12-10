#!/usr/bin/env python3
"""Response-size telemetry: coverage, exact counters, bucket-approximated percentiles.

Three populations are kept deliberately separate, and the payload names each one:

* cumulative counters and maxima, for the life of the process;
* fixed bucket histograms, mergeable across process epochs;
* anything a collector derives over seven days, which this process never computes.

Every value here is characters. No tokenizer is installed, so a token figure would be
invented.
"""
from __future__ import annotations
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json

import pytest

from mcp_server.core import metrics
from mcp_server.core.metrics import (RESPONSE_BUCKET_BOUNDS, RESPONSE_BUCKET_COUNT,
                                     bucket_percentile, merge_histograms)
from mcp_server.core.audit import _truncate_if_needed
from mcp_server.core.tool_schema import measure_response_size
from mcp_server import CHARACTER_LIMIT


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


@pytest.fixture(autouse=True)
def _clean_metrics():
    metrics.reset_response_size()
    yield
    metrics.reset_response_size()


def _tool(name: str) -> dict:
    return metrics.snapshot()["response_size"]["by_tool"][name]


def _section() -> dict:
    return metrics.snapshot()["response_size"]


# coverage

def test_a_tool_that_never_truncates_is_still_measured():
    """The bypass case: no _truncate_if_needed anywhere in the path."""
    async def raw_log_reader():
        return "line of log output\n" * 500

    result = _run(measure_response_size(raw_log_reader, "blueteam_fake_logs")())

    entry = _tool("blueteam_fake_logs")
    assert entry["responses"] == 1
    assert entry["chars_out_total"] == len(result)
    assert entry["chars_in_total"] == len(result)
    assert entry["truncations"] == 0


def test_the_wrapper_returns_the_payload_untouched():
    payload = "α exact payload\n" * 40

    async def tool():
        return payload

    assert _run(measure_response_size(tool, "blueteam_fake_payload")()) == payload


def test_an_exception_propagates_and_records_nothing():
    async def broken():
        raise RuntimeError("upstream died")

    with pytest.raises(RuntimeError, match="upstream died"):
        _run(measure_response_size(broken, "blueteam_fake_broken")())

    assert "blueteam_fake_broken" not in _section()["by_tool"]


def test_a_non_string_return_is_measured_by_its_rendering():
    async def structured():
        return {"rows": [1, 2, 3]}

    result = _run(measure_response_size(structured, "blueteam_fake_dict")())

    assert _tool("blueteam_fake_dict")["chars_out_total"] == len(str(result))


# semantics

def test_truncation_separates_the_input_and_output_sizes():
    """chars_in is what the tool produced, chars_out is what the client received."""
    oversized = "x" * (CHARACTER_LIMIT + 5000)

    async def tool():
        return _truncate_if_needed(oversized)

    _run(measure_response_size(tool, "blueteam_fake_big")())

    entry = _tool("blueteam_fake_big")
    assert entry["truncations"] == 1
    assert entry["chars_in_total"] == len(oversized)
    assert entry["chars_out_total"] < entry["chars_in_total"]
    assert entry["max_chars_in"] == len(oversized)


def test_an_under_limit_body_has_equal_input_and_output():
    async def tool():
        return _truncate_if_needed("small body")

    _run(measure_response_size(tool, "blueteam_fake_small")())

    entry = _tool("blueteam_fake_small")
    assert entry["truncations"] == 0
    assert entry["chars_in_total"] == entry["chars_out_total"] == len("small body")


def test_nested_truncation_reports_the_largest_pre_truncation_size():
    raw = "y" * (CHARACTER_LIMIT + 1000)

    async def tool():
        inner = _truncate_if_needed(raw)
        return _truncate_if_needed(inner + "tail")

    _run(measure_response_size(tool, "blueteam_fake_nested")())

    assert _tool("blueteam_fake_nested")["chars_in_total"] == len(raw)


# bucket layout

@pytest.mark.parametrize("chars,expected", [
    (0, 0), (99, 0), (100, 1), (199, 1), (200, 2), (999, 3), (1_000, 4),
    (999_999, 12), (1_000_000, 13), (5_000_000, 13),
])
def test_each_size_lands_in_the_documented_bucket(chars, expected):
    assert metrics._bucket_index(chars) == expected


def test_the_layout_is_fixed_documented_and_has_an_overflow_bucket():
    assert RESPONSE_BUCKET_COUNT == len(RESPONSE_BUCKET_BOUNDS) == 14
    assert RESPONSE_BUCKET_BOUNDS[0] == 0
    assert RESPONSE_BUCKET_BOUNDS[-1] == 1_000_000
    section = _section()
    assert section["bucket_bounds"] == list(RESPONSE_BUCKET_BOUNDS)
    assert "overflow" in section["bucket_layout"]


def test_a_value_above_the_last_bound_lands_in_overflow():
    metrics.record_response_size("blueteam_over", 5_000_000, 5_000_000, False)

    entry = _tool("blueteam_over")
    assert entry["hist_chars_out"][-1] == 1
    assert sum(entry["hist_chars_out"]) == 1


def test_every_recorded_response_lands_in_exactly_one_bucket():
    for size in (0, 150, 900, 30_000, 2_000_000):
        metrics.record_response_size("blueteam_each", size, size, False)

    entry = _tool("blueteam_each")
    assert sum(entry["hist_chars_in"]) == entry["responses"] == 5
    assert sum(entry["hist_chars_out"]) == 5


# percentiles

def test_median_and_p95_are_bucket_upper_bounds():
    for _ in range(10):
        metrics.record_response_size("blueteam_pct", 4_000, 4_000, False)

    entry = _tool("blueteam_pct")
    assert entry["approx_median_chars_out"] == 5_000
    assert entry["approx_p95_chars_out"] == 5_000
    assert entry["median_overflow"] is False
    assert "bucket-approximated" in _section()["percentiles"]


def test_a_percentile_in_the_overflow_bucket_is_reported_not_estimated():
    for _ in range(20):
        metrics.record_response_size("blueteam_ovf", 2_000_000, 2_000_000, False)

    entry = _tool("blueteam_ovf")
    assert entry["approx_p95_chars_out"] is None
    assert entry["p95_overflow"] is True
    assert entry["max_chars_out"] == 2_000_000, "the exact maximum still exists"


def test_an_empty_histogram_has_no_percentile():
    assert bucket_percentile([0] * RESPONSE_BUCKET_COUNT, 0.5)["value"] is None
    assert bucket_percentile([0] * RESPONSE_BUCKET_COUNT, 0.95)["overflow"] is False


def test_a_single_observation_is_its_own_median_and_p95():
    metrics.record_response_size("blueteam_one", 150, 150, False)

    entry = _tool("blueteam_one")
    assert entry["approx_median_chars_out"] == 200
    assert entry["approx_p95_chars_out"] == 200


# maxima

def test_the_maximum_never_decreases_as_more_responses_arrive():
    """The defect this replaced: a windowed max fell back when old samples rolled out."""
    metrics.record_response_size("blueteam_max", 900_000, 900_000, False)
    first = _tool("blueteam_max")["max_chars_out"]

    for _ in range(400):        # far more than any window used to hold
        metrics.record_response_size("blueteam_max", 100, 100, False)

    assert _tool("blueteam_max")["max_chars_out"] == first == 900_000


def test_maxima_are_independent_for_input_and_output():
    metrics.record_response_size("blueteam_split", 500_000, 1_000, True)

    entry = _tool("blueteam_split")
    assert entry["max_chars_in"] == 500_000
    assert entry["max_chars_out"] == 1_000


# epochs

def test_histograms_merge_by_addition_across_epochs():
    first = [0] * RESPONSE_BUCKET_COUNT
    first[0] = 3
    second = [0] * RESPONSE_BUCKET_COUNT
    second[0] = 2
    second[13] = 1

    merged = merge_histograms([first, second])

    assert merged[0] == 5
    assert merged[13] == 1
    assert sum(merged) == 6


def test_merging_rejects_a_histogram_of_the_wrong_shape():
    with pytest.raises(ValueError, match="bucket layout"):
        merge_histograms([[1, 2, 3]])


def test_the_instance_id_is_stable_within_one_process():
    """A collector compares tokens between snapshots, so this one must not move."""
    assert _section()["process_instance"] == _section()["process_instance"]


def test_a_restarted_process_carries_a_different_instance_id(tmp_path):
    """Restart detection, proven with two real processes rather than a reloaded module."""
    import subprocess
    import sys

    code = (
        "import os;"
        "os.environ.setdefault('WAZUH_INDEXER_URL','https://indexer:9200');"
        "os.environ.setdefault('WAZUH_INDEXER_PASSWORD','x');"
        "from mcp_server.core import metrics;"
        "print(metrics.PROCESS_INSTANCE)"
    )
    tokens = [
        subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                       timeout=240, cwd=os.path.dirname(os.path.dirname(
                           os.path.abspath(__file__)))).stdout.strip().splitlines()[-1]
        for _ in range(2)
    ]

    assert all(len(token) == 12 for token in tokens), tokens
    assert tokens[0] != tokens[1], "two processes must not share an instance token"


# privacy

def test_the_metric_carries_no_payload_parameters_or_addresses():
    secret = "203.0.113.9 http://evil.example/?token=abc123"

    async def tool():
        return secret * 10

    _run(measure_response_size(tool, "blueteam_fake_privacy")())

    encoded = json.dumps(metrics.snapshot())
    for leaked in ("203.0.113.9", "evil.example", "abc123"):
        assert leaked not in encoded

    entry = _tool("blueteam_fake_privacy")
    assert all(isinstance(v, int) for k, v in entry.items() if not isinstance(v, list))


def test_the_payload_declares_its_unit_and_never_mentions_tokens_as_a_metric():
    section = _section()
    assert section["unit"] == "characters"
    assert "no tokenizer" in section["not_tokens"]
    assert "token" not in json.dumps(section["by_tool"]).lower()


def test_reset_clears_counters_and_buckets():
    metrics.record_response_size("blueteam_reset", 500, 500, False)
    metrics.reset_response_size()

    assert _section()["by_tool"] == {}


# prometheus

def test_prometheus_exposition_matches_the_json_snapshot():
    metrics.record_response_size("blueteam_prom", 150, 150, False)
    metrics.record_response_size("blueteam_prom", 2_000_000, 2_000_000, False)

    text = metrics.render_prometheus()

    assert 'blue_team_mcp_responses_total{tool="blueteam_prom"} 2' in text
    assert 'blue_team_mcp_response_chars_out_sum{tool="blueteam_prom"} 2000150' in text
    assert 'blue_team_mcp_response_chars_out_count{tool="blueteam_prom"} 2' in text
    assert 'blue_team_mcp_response_chars_out_max{tool="blueteam_prom"} 2000000' in text
    assert "blue_team_mcp_response_chars_out_bucket" in text
    assert 'le="+Inf"}' in text


def test_bucket_counters_are_cumulative_le_series():
    metrics.record_response_size("blueteam_cum", 50, 50, False)      # bucket 0, le=100
    metrics.record_response_size("blueteam_cum", 150, 150, False)    # bucket 1, le=200

    text = metrics.render_prometheus()
    assert 'le="100"} 1' in text, "bucket 0 holds one response"
    assert 'le="200"} 2' in text, "cumulative through bucket 1"
    assert 'le="+Inf"} 2' in text, "the overflow series is the total"
