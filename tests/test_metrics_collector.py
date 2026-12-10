#!/usr/bin/env python3
"""The response-size collector: configuration, path handling, permissions, aggregation.

Everything here is synthetic. No MCP endpoint is contacted, no Wazuh is involved, and
the snapshots are hand-built dicts with the same shape `metrics.snapshot()` produces.
"""
from __future__ import annotations
import os
import stat

# conftest imports mcp_server, which hard-fails without these
os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import gzip
import importlib.util
import json
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "collect_response_metrics", ROOT / "scripts" / "collect_response_metrics.py")
collector = importlib.util.module_from_spec(_spec)
# dataclasses resolve their module through sys.modules, so it must be registered first
sys.modules["collect_response_metrics"] = collector
_spec.loader.exec_module(collector)

BOUNDS = [0, 100, 200, 500, 1_000, 2_000, 5_000, 10_000, 20_000, 50_000,
          100_000, 200_000, 500_000, 1_000_000]
NB = len(BOUNDS)
KEY = "btm_readonly_test_key_0123456789"


def _tool(responses=1, chars_in=100, chars_out=100, truncations=0, bucket=1):
    hist = [0] * NB
    hist[bucket] = responses
    return {"responses": responses, "chars_in_total": chars_in,
            "chars_out_total": chars_out, "truncations": truncations,
            "max_chars_in": chars_in, "max_chars_out": chars_out,
            "hist_chars_in": list(hist), "hist_chars_out": list(hist)}


def _snapshot(tools: dict, *, instance="proc-aaa111", started=1_700_000_000.0):
    return {"process_instance": instance, "process_started_at": started,
            "bucket_bounds": list(BOUNDS), "by_tool": tools}


def _settings(tmp_path, name="data", **over):
    values = {"BLUETEAM_METRICS_COLLECTOR_DATA_DIR": str(tmp_path / name),
              "BLUETEAM_METRICS_COLLECTOR_INTERVAL": "60",
              "BLUETEAM_METRICS_COLLECTOR_TIMEOUT": "10",
              "BLUETEAM_METRICS_COLLECTOR_RETENTION_DAYS": "14",
              "BLUETEAM_METRICS_COLLECTOR_ENDPOINT": "http://127.0.0.1:8000/mcp",
              "MCP_API_KEY": KEY}
    values.update(over)
    return collector.resolve_settings(values)


def _at(day, hour=0, minute=0):
    from datetime import datetime, timezone
    return datetime(2026, 12, day, hour, minute, tzinfo=timezone.utc)


# config parsing

def test_parsing_strips_quotes_and_export_and_ignores_comments():
    parsed = collector.parse_dotenv(
        "# a comment\n"
        "\n"
        'export BLUETEAM_METRICS_COLLECTOR_DATA_DIR="/data/monitoring/x"\n'
        "BLUETEAM_METRICS_COLLECTOR_INTERVAL=90\n"
        "MCP_API_KEY='single quoted'\n"
        "not a pair\n")

    assert parsed["BLUETEAM_METRICS_COLLECTOR_DATA_DIR"] == "/data/monitoring/x"
    assert parsed["BLUETEAM_METRICS_COLLECTOR_INTERVAL"] == "90"
    assert parsed["MCP_API_KEY"] == "single quoted"
    assert "not a pair" not in parsed.values()


def test_parsing_does_not_interpolate_variables():
    """A dotenv file is data. `${HOME}` stays literal, it is not expanded."""
    parsed = collector.parse_dotenv("PATHLIKE=${HOME}/metrics\n")

    assert parsed["PATHLIKE"] == "${HOME}/metrics"


def test_an_empty_data_dir_is_refused(tmp_path):
    with pytest.raises(collector.ConfigError, match="is empty"):
        _settings(tmp_path, **{"BLUETEAM_METRICS_COLLECTOR_DATA_DIR": ""})


def test_a_relative_data_dir_is_refused(tmp_path):
    with pytest.raises(collector.ConfigError, match="must be an absolute path"):
        _settings(tmp_path, **{"BLUETEAM_METRICS_COLLECTOR_DATA_DIR": "relative/metrics"})


def test_a_missing_endpoint_or_key_is_refused(tmp_path):
    with pytest.raises(collector.ConfigError, match="endpoint"):
        _settings(tmp_path, **{"BLUETEAM_METRICS_COLLECTOR_ENDPOINT": ""})
    with pytest.raises(collector.ConfigError, match="API key"):
        _settings(tmp_path, **{"MCP_API_KEY": ""})


@pytest.mark.parametrize("var,value", [
    ("BLUETEAM_METRICS_COLLECTOR_INTERVAL", "0"),
    ("BLUETEAM_METRICS_COLLECTOR_INTERVAL", "abc"),
    ("BLUETEAM_METRICS_COLLECTOR_TIMEOUT", "-5"),
    ("BLUETEAM_METRICS_COLLECTOR_RETENTION_DAYS", "0"),
])
def test_bad_numeric_settings_are_refused(tmp_path, var, value):
    with pytest.raises(collector.ConfigError):
        _settings(tmp_path, **{var: value})


def test_defaults_apply_when_the_optional_settings_are_absent(tmp_path):
    settings = collector.resolve_settings({
        "BLUETEAM_METRICS_COLLECTOR_DATA_DIR": str(tmp_path / "d"),
        "BLUETEAM_METRICS_COLLECTOR_ENDPOINT": "http://127.0.0.1:8000/mcp",
        "MCP_API_KEY": KEY})

    assert (settings.interval, settings.timeout, settings.retention_days) == (60, 10, 14)


# path handling

def test_a_missing_directory_is_refused_when_not_starting_collection(tmp_path):
    with pytest.raises(collector.ConfigError, match="does not exist"):
        collector.prepare_data_dir(tmp_path / "absent", create=False)


def test_the_directory_is_created_only_when_collection_starts(tmp_path):
    target = tmp_path / "monitoring" / "metrics"
    (tmp_path / "monitoring").mkdir()

    with pytest.raises(collector.ConfigError):
        collector.prepare_data_dir(target, create=False)
    assert not target.exists(), "validation must not create anything"

    collector.prepare_data_dir(target, create=True)
    assert target.is_dir()


def test_a_missing_parent_is_refused_rather_than_created(tmp_path):
    with pytest.raises(collector.ConfigError, match="parent directory"):
        collector.prepare_data_dir(tmp_path / "a" / "b" / "c", create=True)
    assert not (tmp_path / "a").exists()


def test_a_file_where_the_directory_should_be_is_refused(tmp_path):
    blocker = tmp_path / "data"
    blocker.write_text("not a directory")

    with pytest.raises(collector.ConfigError, match="not a directory"):
        collector.prepare_data_dir(blocker, create=False)


@pytest.mark.skipif(os.geteuid() == 0,
                    reason="root bypasses directory permissions, so 0500 is writable")
def test_an_unwritable_directory_is_refused(tmp_path):
    target = tmp_path / "locked"
    target.mkdir()
    os.chmod(target, 0o500)
    try:
        with pytest.raises(collector.ConfigError, match="not writable"):
            collector.prepare_data_dir(target, create=False)
    finally:
        os.chmod(target, 0o700)


def test_two_different_operator_paths_are_independent(tmp_path):
    """The whole point of configuration: the location is the operator's choice."""
    first = _settings(tmp_path, "site_a")
    second = _settings(tmp_path, "site_b/metrics")

    collector.collect_once(first, now=_at(1), snapshot=_snapshot({"blueteam_a": _tool()}))
    (tmp_path / "site_b").mkdir()
    collector.collect_once(second, now=_at(1), snapshot=_snapshot({"blueteam_b": _tool()}))

    assert (first.data_dir / "response-size-2026-12-01.jsonl.gz").exists()
    assert (second.data_dir / "response-size-2026-12-01.jsonl.gz").exists()
    assert not (second.data_dir / "response-size-2026-12-02.jsonl.gz").exists()

    only_first = collector.aggregate(collector.read_records(first.data_dir)[0], interval=60)
    only_second = collector.aggregate(collector.read_records(second.data_dir)[0], interval=60)
    assert set(only_first["by_tool"]) == {"blueteam_a"}
    assert set(only_second["by_tool"]) == {"blueteam_b"}


# permissions

def test_the_directory_and_files_get_restrictive_permissions(tmp_path):
    settings = _settings(tmp_path)
    collector.collect_once(settings, now=_at(1), snapshot=_snapshot({"t": _tool()}))

    dir_mode = stat.S_IMODE(settings.data_dir.stat().st_mode)
    assert dir_mode == 0o700, oct(dir_mode)

    for name in os.listdir(settings.data_dir):
        path = settings.data_dir / name
        mode = stat.S_IMODE(path.stat().st_mode)
        assert mode == 0o600, f"{name} is {oct(mode)}"


def test_the_api_key_never_reaches_the_state_file_or_the_records(tmp_path):
    settings = _settings(tmp_path)
    collector.collect_once(settings, now=_at(1), snapshot=_snapshot({"t": _tool()}))

    state = (settings.data_dir / "state.json").read_text(encoding="utf-8")
    assert KEY not in state

    for path in settings.data_dir.glob("*.jsonl.gz"):
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            assert KEY not in handle.read()


# collection cycles

def test_the_first_collection_writes_a_record_and_a_baseline(tmp_path):
    settings = _settings(tmp_path)
    record = collector.collect_once(settings, now=_at(1), snapshot=_snapshot({"t": _tool()}))

    assert record["record_type"] == "snapshot"
    assert (settings.data_dir / "state.json").exists()
    records, _problems = collector.read_records(settings.data_dir)
    assert len(records) == 1
    assert records[0]["process_instance"] == "proc-aaa111"


def test_daily_files_rotate_by_utc_date(tmp_path):
    settings = _settings(tmp_path)
    collector.collect_once(settings, now=_at(1), snapshot=_snapshot({"t": _tool()}))
    collector.collect_once(settings, now=_at(2), snapshot=_snapshot({"t": _tool()}))

    names = sorted(p.name for p in settings.data_dir.glob("*.jsonl.gz"))
    assert names == ["response-size-2026-12-01.jsonl.gz",
                     "response-size-2026-12-02.jsonl.gz"]


def test_old_daily_files_are_pruned_by_retention(tmp_path):
    settings = _settings(tmp_path, **{"BLUETEAM_METRICS_COLLECTOR_RETENTION_DAYS": "2"})
    collector.collect_once(settings, now=_at(1), snapshot=_snapshot({"t": _tool()}))
    collector.collect_once(settings, now=_at(10), snapshot=_snapshot({"t": _tool()}))

    collector.prune_old_files(settings.data_dir, retention_days=settings.retention_days,
                              now=_at(10))

    names = [p.name for p in settings.data_dir.glob("*.jsonl.gz")]
    assert names == ["response-size-2026-12-10.jsonl.gz"]


def test_repeated_collection_records_a_delta_not_a_double_count(tmp_path):
    settings = _settings(tmp_path)
    first = _snapshot({"t": _tool(responses=2, chars_in=200, chars_out=200, bucket=1)})
    second = _snapshot({"t": _tool(responses=5, chars_in=500, chars_out=500, bucket=1)})

    collector.collect_once(settings, now=_at(1, 0, 0), snapshot=first)
    collector.collect_once(settings, now=_at(1, 0, 1), snapshot=second)

    report = collector.aggregate(collector.read_records(settings.data_dir)[0], interval=60)
    assert report["by_tool"]["t"]["responses"] == 5, "the second snapshot is cumulative"
    assert report["by_tool"]["t"]["chars_out"] == 500


def test_a_duplicate_snapshot_is_counted_once(tmp_path):
    settings = _settings(tmp_path)
    snap = _snapshot({"t": _tool(responses=2)})
    collector.collect_once(settings, now=_at(1, 0, 0), snapshot=snap)
    # write the same timestamp again, as a retry would
    collector.append_record(settings.data_dir, {
        "record_type": "snapshot", "collected_at": _at(1, 0, 0).isoformat(),
        "process_instance": snap["process_instance"],
        "process_started_at": snap["process_started_at"],
        "bucket_bounds": snap["bucket_bounds"], "response_size": snap["by_tool"]})

    report = collector.aggregate(collector.read_records(settings.data_dir)[0], interval=60)
    assert report["coverage"]["observed_cycles"] == 1
    assert report["by_tool"]["t"]["responses"] == 2


def test_records_are_read_back_in_chronological_order(tmp_path):
    """The report path sorts, so a file written out of order still reads oldest-first."""
    settings = _settings(tmp_path)
    collector.collect_once(settings, now=_at(2), snapshot=_snapshot({"t": _tool()}))
    collector.append_record(settings.data_dir, {
        "record_type": "snapshot", "collected_at": _at(1).isoformat(),
        "process_instance": "proc-aaa111", "process_started_at": 1.0,
        "bucket_bounds": BOUNDS, "response_size": {"t": _tool()}})

    stamps = [r["collected_at"] for r in collector.read_records(settings.data_dir)[0]]
    assert stamps == sorted(stamps)


def test_a_backwards_clock_is_refused_instead_of_stored(tmp_path):
    """Collecting with a clock behind the baseline would make the next delta negative."""
    settings = _settings(tmp_path)
    collector.collect_once(settings, now=_at(5), snapshot=_snapshot({"t": _tool()}))

    with pytest.raises(collector.CollectionError, match="earlier than the recorded"):
        collector.collect_once(settings, now=_at(1), snapshot=_snapshot({"t": _tool()}))


def test_a_missing_interval_is_recorded_as_a_gap_not_as_complete_data(tmp_path):
    settings = _settings(tmp_path)
    collector.collect_once(settings, now=_at(1, 0, 0), snapshot=_snapshot({"t": _tool()}))
    collector.collect_once(settings, now=_at(1, 0, 10), snapshot=_snapshot({"t": _tool()}))

    report = collector.aggregate(collector.read_records(settings.data_dir)[0], interval=60)
    coverage = report["coverage"]

    assert coverage["gaps"], "a ten-minute hole at 60 s intervals must be reported"
    assert coverage["gaps"][0]["missed_intervals"] >= 8
    assert coverage["complete"] is False


def test_a_process_restart_opens_a_new_epoch(tmp_path):
    settings = _settings(tmp_path)
    collector.collect_once(settings, now=_at(1, 0, 0),
                           snapshot=_snapshot({"t": _tool(responses=5)}, instance="proc-1"))
    collector.collect_once(settings, now=_at(1, 0, 1),
                           snapshot=_snapshot({"t": _tool(responses=3)}, instance="proc-2"))

    report = collector.aggregate(collector.read_records(settings.data_dir)[0], interval=60)

    assert report["coverage"]["process_epochs"] == ["proc-1", "proc-2"]
    assert report["coverage"]["restarts"] == 1
    assert report["by_tool"]["t"]["responses"] == 8, "5 in the first epoch, 3 in the second"


def test_a_counter_going_backwards_within_an_epoch_is_an_error():
    previous = _tool(responses=9)
    current = _tool(responses=4)

    with pytest.raises(collector.CollectionError, match="backwards"):
        collector.tool_delta(previous, current)


def test_a_failed_fetch_is_recorded_as_a_gap(tmp_path, monkeypatch):
    settings = _settings(tmp_path)

    def dead(_settings):
        raise collector.CollectionError("collection failed: ConnectError")

    monkeypatch.setattr(collector, "fetch_snapshot", dead)

    with pytest.raises(collector.CollectionError):
        collector.collect_once(settings, now=_at(1))

    records, _problems = collector.read_records(settings.data_dir)
    assert records and records[0]["record_type"] == "gap"
    assert records[0]["gap"]["reason"] == "collection_failed"


# aggregation

def test_aggregate_reconciles_buckets_with_response_counts(tmp_path):
    settings = _settings(tmp_path)
    collector.collect_once(settings, now=_at(1, 0, 0),
                           snapshot=_snapshot({"t": _tool(responses=3, bucket=2)}))
    collector.collect_once(settings, now=_at(1, 0, 1),
                           snapshot=_snapshot({"t": _tool(responses=7, bucket=2)}))

    report = collector.aggregate(collector.read_records(settings.data_dir)[0], interval=60)
    entry = report["by_tool"]["t"]

    assert entry["hist_out"] and sum(entry["hist_out"]) == entry["responses"] == 7
    # bucket 2 covers [200, 500); the approximation reports its upper bound
    assert entry["approx_median_chars_out"] == 500
    assert report["unit"] == "characters"
    assert "not_tokens" in report


def test_aggregation_across_two_epochs_merges_histograms(tmp_path):
    settings = _settings(tmp_path)
    collector.collect_once(settings, now=_at(1, 0, 0),
                           snapshot=_snapshot({"t": _tool(responses=4, bucket=1)},
                                              instance="proc-1"))
    collector.collect_once(settings, now=_at(1, 0, 1),
                           snapshot=_snapshot({"t": _tool(responses=6, bucket=13)},
                                              instance="proc-2"))

    report = collector.aggregate(collector.read_records(settings.data_dir)[0], interval=60)
    entry = report["by_tool"]["t"]

    assert entry["responses"] == 10
    assert sum(entry["hist_out"]) == 10
    assert entry["hist_out"][1] == 4 and entry["hist_out"][13] == 6
    assert entry["p95_overflow"] in (True, False)


def test_a_percentile_in_overflow_reports_the_limit_not_a_number():
    bounds = BOUNDS
    counts = [0] * NB
    counts[-1] = 10

    result = collector.bucket_percentile(counts, bounds, 0.95)

    assert result["value"] is None and result["overflow"] is True


def test_ranks_are_by_total_and_by_typical_size(tmp_path):
    settings = _settings(tmp_path)
    tools = {"blueteam_heavy": _tool(responses=5, chars_in=900_000, chars_out=900_000, bucket=12),
             "blueteam_light": _tool(responses=5, chars_in=100, chars_out=100, bucket=0)}
    collector.collect_once(settings, now=_at(1), snapshot=_snapshot(tools))

    report = collector.aggregate(collector.read_records(settings.data_dir)[0], interval=60)

    assert report["rank_by_total_chars_out"][0] == "blueteam_heavy"
    assert report["rank_by_approx_median_chars_out"][0] == "blueteam_heavy"
    assert report["by_tool"]["blueteam_heavy"]["truncation_rate"] == 0.0


# cli behaviour

def _write_config(tmp_path, data_dir, **extra):
    body = [f"BLUETEAM_METRICS_COLLECTOR_DATA_DIR={data_dir}",
            "BLUETEAM_METRICS_COLLECTOR_ENDPOINT=http://127.0.0.1:8000/mcp",
            f"MCP_API_KEY={KEY}"]
    body += [f"{k}={v}" for k, v in extra.items()]
    path = tmp_path / "config.env"
    path.write_text("\n".join(body) + "\n", encoding="utf-8")
    return path


def test_check_validates_without_creating_the_directory(tmp_path, capsys):
    target = tmp_path / "not-yet"
    config = _write_config(tmp_path, target)

    assert collector.main(["--config", str(config), "--check"]) == 0
    assert not target.exists(), "--check must not touch the filesystem"

    payload = json.loads(capsys.readouterr().out)
    assert payload["data_dir"] == str(target)
    assert payload["interval"] == 60
    assert KEY not in json.dumps(payload)


def test_an_empty_configured_path_exits_with_a_clear_error(tmp_path, capsys):
    config = tmp_path / "config.env"
    config.write_text("BLUETEAM_METRICS_COLLECTOR_DATA_DIR=\n", encoding="utf-8")

    assert collector.main(["--config", str(config), "--check"]) == 2
    assert "is empty" in capsys.readouterr().err


def test_a_relative_config_path_is_refused(tmp_path, capsys):
    assert collector.main(["--config", "config.env", "--check"]) == 2
    assert "absolute path" in capsys.readouterr().err


# crash consistency

def _stored(settings):
    records, _problems = collector.read_records(settings.data_dir)
    return records


def test_a_crash_between_the_append_and_the_checkpoint_recovers(tmp_path, monkeypatch):
    """The window that matters: the snapshot is on disk, the checkpoint is not updated."""
    settings = _settings(tmp_path)
    collector.collect_once(settings, now=_at(1, 0, 0),
                           snapshot=_snapshot({"t": _tool(responses=3)}))

    def die(*_a, **_kw):
        raise RuntimeError("terminated before the checkpoint")

    monkeypatch.setattr(collector, "save_state", die)
    with pytest.raises(RuntimeError):
        collector.collect_once(settings, now=_at(1, 0, 1),
                               snapshot=_snapshot({"t": _tool(responses=5)}))

    # the record landed, the checkpoint did not move
    assert [r["collected_at"] for r in _stored(settings)] == [
        _at(1, 0, 0).isoformat(), _at(1, 0, 1).isoformat()]
    assert collector.load_state(settings.data_dir)["last_collected_at"] == \
        _at(1, 0, 0).isoformat()

    monkeypatch.undo()
    collector.collect_once(settings, now=_at(1, 0, 2),
                           snapshot=_snapshot({"t": _tool(responses=6)}))

    report = collector.aggregate(_stored(settings), interval=60)

    assert report["by_tool"]["t"]["responses"] == 6, "the recovered record was counted twice"
    assert sum(report["by_tool"]["t"]["hist_out"]) == 6
    assert report["coverage"]["gaps"] == [], "the recovered baseline invented a gap"
    assert report["coverage"]["complete"] is True


def test_a_missing_state_file_is_rebuilt_from_the_records(tmp_path):
    settings = _settings(tmp_path)
    collector.collect_once(settings, now=_at(1, 0, 0), snapshot=_snapshot({"t": _tool()}))
    (settings.data_dir / "state.json").unlink()

    baseline, source = collector.reconcile_baseline(settings.data_dir)

    assert source == "recovered"
    assert baseline["last_collected_at"] == _at(1, 0, 0).isoformat()


def test_a_corrupt_state_file_is_recovered_not_reset(tmp_path):
    settings = _settings(tmp_path)
    collector.collect_once(settings, now=_at(1, 0, 0),
                           snapshot=_snapshot({"t": _tool(responses=4)}))
    (settings.data_dir / "state.json").write_text("{not json", encoding="utf-8")

    baseline, source = collector.reconcile_baseline(settings.data_dir)

    assert source == "recovered", "a corrupt checkpoint must not silently reset the baseline"
    assert baseline["last_collected_at"] == _at(1, 0, 0).isoformat()

    collector.collect_once(settings, now=_at(1, 0, 1),
                           snapshot=_snapshot({"t": _tool(responses=9)}))
    report = collector.aggregate(_stored(settings), interval=60)
    assert report["by_tool"]["t"]["responses"] == 9


def test_a_stale_checkpoint_loses_to_the_recorded_snapshot(tmp_path):
    settings = _settings(tmp_path)
    collector.collect_once(settings, now=_at(1, 0, 0), snapshot=_snapshot({"t": _tool()}))
    collector.collect_once(settings, now=_at(1, 0, 5), snapshot=_snapshot({"t": _tool()}))
    # roll the checkpoint back, as a crash would have left it
    collector.save_state(settings.data_dir,
                         {"last_collected_at": _at(1, 0, 0).isoformat(),
                          "process_instance": "proc-aaa111"})

    baseline, source = collector.reconcile_baseline(settings.data_dir)

    assert source == "recovered"
    assert baseline["last_collected_at"] == _at(1, 0, 5).isoformat()


def test_a_replayed_record_after_a_restart_is_written_once(tmp_path):
    settings = _settings(tmp_path)
    collector.prepare_data_dir(settings.data_dir, create=True)
    record = {"record_type": "snapshot", "collected_at": _at(1).isoformat(),
              "process_instance": "proc-aaa111", "process_started_at": 1.0,
              "bucket_bounds": BOUNDS, "response_size": {"t": _tool(responses=2)}}

    assert collector.append_record(settings.data_dir, dict(record)) is True
    assert collector.append_record(settings.data_dir, dict(record)) is False

    assert len(_stored(settings)) == 1
    report = collector.aggregate(_stored(settings), interval=60)
    assert report["by_tool"]["t"]["responses"] == 2


def test_every_record_carries_a_stable_identity(tmp_path):
    settings = _settings(tmp_path)
    collector.collect_once(settings, now=_at(1), snapshot=_snapshot({"t": _tool()}))

    record = _stored(settings)[0]
    assert len(record["record_id"]) == 16
    assert collector.record_id(record) == record["record_id"], "the id must be recomputable"


# single instance

def test_the_lock_is_exclusive_within_a_process(tmp_path):
    settings = _settings(tmp_path)
    collector.prepare_data_dir(settings.data_dir, create=True)

    with collector.dir_lock(settings.data_dir) as first:
        assert first is True
        with collector.dir_lock(settings.data_dir) as second:
            assert second is False, "a second holder must not get the directory"


def test_the_lock_is_released_after_an_exception(tmp_path):
    settings = _settings(tmp_path)
    collector.prepare_data_dir(settings.data_dir, create=True)

    with pytest.raises(RuntimeError):
        with collector.dir_lock(settings.data_dir) as owned:
            assert owned
            raise RuntimeError("cycle blew up")

    with collector.dir_lock(settings.data_dir) as again:
        assert again is True, "the lock must not survive a failed cycle"


def test_a_lock_file_does_not_disturb_stored_state(tmp_path):
    settings = _settings(tmp_path)
    collector.collect_once(settings, now=_at(1), snapshot=_snapshot({"t": _tool()}))
    before = {p.name: p.read_bytes() for p in settings.data_dir.iterdir()
              if p.name != collector.LOCK_FILE}

    with collector.dir_lock(settings.data_dir) as owned:
        assert owned

    after = {p.name: p.read_bytes() for p in settings.data_dir.iterdir()
             if p.name != collector.LOCK_FILE}
    assert after == before


def test_a_second_once_run_skips_instead_of_writing(tmp_path, capsys):
    """cron overlap: the second invocation reports and exits without touching files."""
    settings = _settings(tmp_path)
    collector.collect_once(settings, now=_at(1, 0, 0), snapshot=_snapshot({"t": _tool()}))
    config = _write_config(tmp_path, settings.data_dir)

    with collector.dir_lock(settings.data_dir) as owned:
        assert owned
        code = collector.main(["--config", str(config), "--once"])

    assert code == 0, "overlap is not an error for the scheduler"
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "skipped"
    assert "lock" in payload["reason"]

    stored, problems = collector.read_records(settings.data_dir)
    assert len(stored) == 1 and not problems, "the skipped run must not have written"


# torn gzip tail

def _day_file(settings):
    return next(settings.data_dir.glob("response-size-*.jsonl.gz"))


def _valid_blob(record: dict) -> bytes:
    return gzip.compress(json.dumps(record, separators=(",", ":")).encode() + b"\n")


def test_a_truncated_final_member_keeps_the_earlier_records(tmp_path):
    settings = _settings(tmp_path)
    collector.prepare_data_dir(settings.data_dir, create=True)
    for minute in (0, 1):
        collector.collect_once(settings, now=_at(1, 0, minute),
                               snapshot=_snapshot({"t": _tool()}))
    path = _day_file(settings)

    torn = gzip.compress(b'{"collected_at":"2026-12-01T00:02:00+00:00"}\n')
    with open(path, "ab") as handle:
        handle.write(torn[: len(torn) // 2])

    records, problems = collector.read_records(settings.data_dir)

    assert len(records) == 2, "the completed records must survive"
    assert [r["collected_at"][11:16] for r in records] == ["00:00", "00:01"]
    assert problems and "truncated gzip" in problems[0]


def test_a_torn_day_is_repaired_before_the_next_append(tmp_path, capsys):
    """A later append must not become unreachable behind a corrupt member."""
    settings = _settings(tmp_path)
    collector.prepare_data_dir(settings.data_dir, create=True)
    collector.collect_once(settings, now=_at(1, 0, 0),
                           snapshot=_snapshot({"t": _tool(responses=2)}))
    path = _day_file(settings)
    torn = gzip.compress(b'{"half":"a member that never finished"}\n')
    with open(path, "ab") as handle:
        handle.write(torn[: len(torn) // 2])

    collector.collect_once(settings, now=_at(1, 0, 3),
                           snapshot=_snapshot({"t": _tool(responses=4)}))

    assert "repaired" in capsys.readouterr().err

    records, problems = collector.read_records(settings.data_dir)
    assert problems == [], "the repaired file must read cleanly"
    snapshots = [r for r in records if r["record_type"] == "snapshot"]
    assert [r["collected_at"][11:16] for r in snapshots] == ["00:00", "00:03"], \
        "one snapshot before the tear, one after; the half-written member is gone"

    report = collector.aggregate(records, interval=60)
    assert report["by_tool"]["t"]["responses"] == 4, "no double count after repair"
    assert sum(report["by_tool"]["t"]["hist_out"]) == 4


def test_a_torn_tail_is_reported_not_dropped_silently(tmp_path, capsys):
    settings = _settings(tmp_path)
    collector.prepare_data_dir(settings.data_dir, create=True)
    collector.collect_once(settings, now=_at(1), snapshot=_snapshot({"t": _tool()}))
    path = _day_file(settings)
    torn = gzip.compress(b'{"never":"completed"}\n')
    with open(path, "ab") as handle:
        handle.write(torn[: len(torn) // 2])
    config = _write_config(tmp_path, settings.data_dir)

    assert collector.main(["--config", str(config), "--report"]) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["integrity"]["complete"] is False
    assert payload["integrity"]["problems"]
    assert payload["by_tool"]["t"]["responses"] == 1, "the good record still counted"
