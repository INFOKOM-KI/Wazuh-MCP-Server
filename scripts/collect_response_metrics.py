#!/usr/bin/env python3
"""Collect blue_team_mcp response-size metrics into operator-chosen daily files.

Runs outside the MCP server process. It imports no ``mcp_server`` module, so it can sit
in any operations tree: everything it needs comes from an explicit ``config.env`` path.

Three rules this file follows on purpose:

* It parses ``config.env`` and never sources or evals it. A dotenv file is data.
* It never invents a storage location. ``BLUETEAM_METRICS_COLLECTOR_DATA_DIR`` is
  required, must be absolute, and is created only when collection actually starts.
* It stores counts, never content. No response body, parameter, indicator or address
  reaches a record, and the API key is not written anywhere.

Usage:
    ./collect_response_metrics.py --config /opt/blue-team-mcp/config.env --check
    ./collect_response_metrics.py --config /opt/blue-team-mcp/config.env --once
    ./collect_response_metrics.py --config /opt/blue-team-mcp/config.env
    ./collect_response_metrics.py --config /opt/blue-team-mcp/config.env --report
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import gzip
import hashlib
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

RESOURCE_URI = "metrics://prometheus/json"
DATA_DIR_VAR = "BLUETEAM_METRICS_COLLECTOR_DATA_DIR"
INTERVAL_VAR = "BLUETEAM_METRICS_COLLECTOR_INTERVAL"
TIMEOUT_VAR = "BLUETEAM_METRICS_COLLECTOR_TIMEOUT"
RETENTION_VAR = "BLUETEAM_METRICS_COLLECTOR_RETENTION_DAYS"
STATE_FILE = "state.json"
DIR_MODE = 0o700
FILE_MODE = 0o600


class ConfigError(Exception):
    """A setting is missing, malformed, or unusable. Never recovered from silently."""


class CollectionError(Exception):
    """A cycle could not complete. Recorded as a gap, never as data."""


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    interval: int
    timeout: int
    retention_days: int
    endpoint: str
    api_key: str


# configuration

def parse_dotenv(text: str) -> dict:
    """Parse ``KEY=VALUE`` lines. No interpolation, no execution, no shell syntax.

    Comments, blank lines and an optional ``export`` prefix are handled. Surrounding
    single or double quotes are stripped. Anything without ``=`` is ignored, which is
    what a shell would have failed on.
    """
    values: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export ") or line.startswith("export\t"):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not key or not key.replace("_", "").isalnum():
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
    return values


def _positive_int(env: dict, name: str, default: int) -> int:
    raw = (env.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from exc
    if value <= 0:
        raise ConfigError(f"{name} must be greater than zero, got {value}")
    return value


def resolve_settings(env: dict, *, endpoint: str | None = None,
                     api_key: str | None = None) -> Settings:
    """Validate the operator's configuration into a ``Settings`` or raise.

    The data directory is required and must be absolute. There is no fallback: a
    missing path is an operator mistake, not an invitation to pick /var/lib.
    """
    raw_dir = (env.get(DATA_DIR_VAR) or "").strip()
    if not raw_dir:
        raise ConfigError(
            f"{DATA_DIR_VAR} is empty. Set it to an absolute path the collector may "
            "write to, for example /data/monitoring/wazuh-mcp-metrics")
    data_dir = Path(raw_dir)
    if not data_dir.is_absolute():
        raise ConfigError(f"{DATA_DIR_VAR} must be an absolute path, got {raw_dir!r}")

    resolved_endpoint = (endpoint or env.get("BLUETEAM_METRICS_COLLECTOR_ENDPOINT")
                         or "").strip()
    if not resolved_endpoint:
        raise ConfigError(
            "the MCP endpoint is required: pass --endpoint or set "
            "BLUETEAM_METRICS_COLLECTOR_ENDPOINT (for example http://127.0.0.1:8000/mcp)")

    # Same variable the server reads, so there is one credential name in the system.
    # MCP_API_KEY is accepted from config.env or from this process's environment; the
    # server's MCP_API_KEY_SCOPES is not needed here, a read-only key is enough.
    resolved_key = (api_key or env.get("MCP_API_KEY")
                    or os.environ.get("MCP_API_KEY") or "").strip()
    if not resolved_key:
        raise ConfigError(
            "a read-only MCP API key is required. Set MCP_API_KEY in config.env, or "
            "export MCP_API_KEY for this process. A wazuh:read key is enough; no write "
            "scope is needed.")

    return Settings(
        data_dir=data_dir,
        interval=_positive_int(env, INTERVAL_VAR, 60),
        timeout=_positive_int(env, TIMEOUT_VAR, 10),
        retention_days=_positive_int(env, RETENTION_VAR, 14),
        endpoint=resolved_endpoint,
        api_key=resolved_key,
    )


def prepare_data_dir(path: Path, *, create: bool) -> Path:
    """Return a usable directory, or raise. Creates it only when ``create`` is true.

    The parent must already exist and be a directory: the collector creates its own
    leaf and nothing above it, so an operator typo cannot produce a tree of directories
    at unintended permissions.
    """
    if path.exists():
        if not path.is_dir():
            raise ConfigError(f"{path} exists and is not a directory")
        if not os.access(path, os.W_OK | os.X_OK):
            raise ConfigError(f"{path} is not writable by this process")
        return path
    if not create:
        raise ConfigError(f"{path} does not exist. It is created only when collection "
                          "starts, so --check does not touch the filesystem")
    parent = path.parent
    if not parent.is_dir():
        raise ConfigError(f"parent directory {parent} does not exist; create it first")
    path.mkdir(mode=DIR_MODE)
    os.chmod(path, DIR_MODE)
    return path


# storage

def record_id(record: dict) -> str:
    """Deterministic identity for one record: timestamp, process instance, kind.

    A cycle cannot repeat a timestamp, so this is unique per collection attempt and
    stable across a re-append after a crash. It is what makes the JSONL file an
    auditable source rather than a pile of lines.
    """
    material = "|".join([str(record.get("collected_at", "")),
                         str(record.get("process_instance", "")),
                         str(record.get("record_type", "snapshot"))])
    return hashlib.sha256(material.encode()).hexdigest()[:16]


def _day_ids(path: Path) -> set[str]:
    """Record identities already present in one daily file."""
    records, _problem = _read_day(path)
    return {r.get("record_id") or r["collected_at"] for r in records if "collected_at" in r}


LOCK_FILE = ".collector.lock"


@contextlib.contextmanager
def dir_lock(data_dir: Path):
    """Exclusive, non-blocking single-instance lock for one data directory.

    Yields True when this process owns the directory, False when another one does.
    ``flock`` is released by the kernel on exit, including after an exception, and the
    lock file is never written to, so acquiring it cannot alter collector state.
    """
    path = data_dir / LOCK_FILE
    fd = os.open(path, os.O_CREAT | os.O_RDWR, FILE_MODE)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        try:
            yield True
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _read_day(path: Path) -> tuple[list[dict], str | None]:
    """Read one daily file, surviving a torn tail.

    A truncated gzip member raises mid-iteration. Everything decoded before that point
    is still valid, so it is kept and the damage is reported rather than thrown away
    with the whole day.
    """
    if not path.exists():
        return [], None
    records: list[dict] = []
    try:
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except ValueError:
                    return records, f"{path.name}: unparsable line after " \
                                    f"{len(records)} record(s)"
    except (EOFError, OSError) as exc:
        return records, f"{path.name}: truncated gzip after {len(records)} " \
                        f"record(s) ({type(exc).__name__})"
    except gzip.BadGzipFile as exc:
        return records, f"{path.name}: not a gzip member after {len(records)} " \
                        f"record(s) ({exc})"
    return records, None


def _rewrite_day(path: Path, records: list[dict]) -> None:
    """Replace a daily file with the records that survived, atomically."""
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, FILE_MODE)
    with os.fdopen(fd, "wb") as handle:
        for record in records:
            handle.write(gzip.compress(
                json.dumps(record, separators=(",", ":")).encode() + b"\n"))
    os.chmod(tmp, FILE_MODE)
    os.replace(tmp, path)


def daily_path(data_dir: Path, when: datetime) -> Path:
    """One file per UTC day, so rotation is a rename-free consequence of the date."""
    return data_dir / f"response-size-{when.astimezone(timezone.utc):%Y-%m-%d}.jsonl.gz"


def _open_for_append(path: Path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, FILE_MODE)
    os.chmod(path, FILE_MODE)
    return os.fdopen(fd, "ab")


def append_record(data_dir: Path, record: dict) -> bool:
    """Append one gzip JSONL record. Returns False when that record is already stored.

    Idempotent on ``record_id``, so a retry after a crash between the append and the
    state checkpoint cannot produce a second line for the same cycle.
    """
    prepare_data_dir(data_dir, create=False)   # clear error beats a bare FileNotFoundError
    record.setdefault("record_id", record_id(record))
    when = datetime.fromisoformat(record["collected_at"])
    path = daily_path(data_dir, when)

    # A torn tail would swallow every later member, because gzip reading stops at the
    # damage. Repair the file down to what it did complete before appending.
    survivors, problem = _read_day(path)
    if problem:
        _rewrite_day(path, survivors)
        print(f"repaired {problem}; kept {len(survivors)} record(s)", file=sys.stderr)

    if record["record_id"] in {r.get("record_id") or r["collected_at"]
                               for r in survivors}:
        return False
    line = gzip.compress(json.dumps(record, separators=(",", ":")).encode() + b"\n")
    with _open_for_append(path) as handle:
        handle.write(line)
    return True


def read_records(data_dir: Path) -> tuple[list[dict], list[str]]:
    """Read every daily file in date order, returning ``(records, problems)``.

    A damaged file contributes the records it did complete and one problem line. It is
    never dropped wholesale, and the damage is never hidden.
    """
    records: list[dict] = []
    problems: list[str] = []
    for path in sorted(data_dir.glob("response-size-*.jsonl.gz")):
        day_records, problem = _read_day(path)
        records.extend(day_records)
        if problem:
            problems.append(problem)
    records.sort(key=lambda item: item["collected_at"])
    return records, problems


def prune_old_files(data_dir: Path, *, retention_days: int, now: datetime) -> list[Path]:
    """Delete whole daily files older than the retention window."""
    cutoff = (now.astimezone(timezone.utc) - timedelta(days=retention_days)).date()
    removed = []
    for path in sorted(data_dir.glob("response-size-*.jsonl.gz")):
        match = re.fullmatch(r"response-size-(\d{4}-\d{2}-\d{2})\.jsonl\.gz", path.name)
        if not match:
            continue
        day = datetime.strptime(match.group(1), "%Y-%m-%d").date()
        if day < cutoff:
            path.unlink()
            removed.append(path)
    return removed


def recover_baseline(data_dir: Path) -> dict | None:
    """The newest recorded snapshot, or None when nothing has been recorded.

    The JSONL files are the auditable source: a checkpoint is a convenience, and a
    crash between the append and the checkpoint leaves the record authoritative.
    """
    newest: dict | None = None
    for record in read_records(data_dir)[0]:
        if record.get("record_type") != "snapshot":
            continue
        if newest is None or record["collected_at"] > newest["collected_at"]:
            newest = record
    if newest is None:
        return None
    return {"last_collected_at": newest["collected_at"],
            "process_instance": newest.get("process_instance")}


def reconcile_baseline(data_dir: Path) -> tuple[dict, str]:
    """Return the baseline to use and where it came from.

    JSONL wins over the checkpoint whenever the checkpoint is missing, unreadable, or
    older than the last recorded snapshot. The source is returned so the caller can
    report a recovery instead of performing a silent reset.
    """
    recorded = recover_baseline(data_dir)
    broken = False
    try:
        state = load_state(data_dir)
    except ConfigError:
        state, broken = {}, True
    if recorded is None:
        return state, "state" if state else "empty"
    if (broken or not state.get("last_collected_at")
            or state["last_collected_at"] < recorded["last_collected_at"]):
        return recorded, "recovered"
    return state, "state"


def load_state(data_dir: Path) -> dict:
    path = data_dir / STATE_FILE
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ConfigError(f"{path} is not valid JSON; refusing to guess the baseline") from exc


def save_state(data_dir: Path, state: dict) -> None:
    """Write the aggregation baseline atomically. The API key is never part of it."""
    path = data_dir / STATE_FILE
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, FILE_MODE)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(state, handle, sort_keys=True)
    os.chmod(tmp, FILE_MODE)
    os.replace(tmp, path)


# deltas

def tool_delta(previous: dict | None, current: dict) -> dict:
    """Difference for one tool. ``previous is None`` means a fresh epoch, so take all.

    A counter that went backwards inside an epoch is impossible: it means the process
    restarted without a new instance token. Raising is the honest response.
    """
    if previous is None:
        return {"responses": current["responses"],
                "chars_in": current["chars_in_total"],
                "chars_out": current["chars_out_total"],
                "truncations": current["truncations"],
                "max_chars_in": current["max_chars_in"],
                "max_chars_out": current["max_chars_out"],
                "hist_in": list(current["hist_chars_in"]),
                "hist_out": list(current["hist_chars_out"])}

    def sub(field: str) -> int:
        value = current[field] - previous[field]
        if value < 0:
            raise CollectionError(f"{field} went backwards without a new process instance")
        return value

    return {"responses": sub("responses"),
            "chars_in": sub("chars_in_total"),
            "chars_out": sub("chars_out_total"),
            "truncations": sub("truncations"),
            "max_chars_in": max(current["max_chars_in"], previous["max_chars_in"]),
            "max_chars_out": max(current["max_chars_out"], previous["max_chars_out"]),
            "hist_in": [a - b for a, b in zip(current["hist_chars_in"],
                                              previous["hist_chars_in"])],
            "hist_out": [a - b for a, b in zip(current["hist_chars_out"],
                                              previous["hist_chars_out"])]}


def detect_gap(previous_at: str | None, current_at: str, interval: int) -> dict | None:
    """A collection later than two intervals is a gap, reported rather than hidden."""
    if previous_at is None:
        return None
    delta = (datetime.fromisoformat(current_at)
             - datetime.fromisoformat(previous_at)).total_seconds()
    if delta <= 2 * interval:
        return None
    return {"from": previous_at, "to": current_at,
            "seconds": int(delta), "missed_intervals": int(delta // interval) - 1}


# aggregation

def merge_histograms(histograms: list[list[int]]) -> list[int]:
    """Add bucket counts. Buckets are fixed, so merging is exact integer addition."""
    merged: list[int] = []
    for histogram in histograms:
        if not merged:
            merged = [0] * len(histogram)
        if len(histogram) != len(merged):
            raise ValueError("histogram lengths disagree; buckets are not comparable")
        for index, count in enumerate(histogram):
            merged[index] += int(count)
    return merged


def bucket_percentile(counts: list[int], bounds: list[int], fraction: float) -> dict:
    """Bucket-approximated percentile: the upper bound of the landing bucket.

    ``value`` is ``None`` when the percentile lands in the overflow bucket, because that
    bucket has no upper bound and any number would be invented.
    """
    total = sum(counts)
    if total <= 0:
        return {"value": None, "overflow": False}
    import math

    rank = max(1, math.ceil(fraction * total))
    seen = 0
    for index, count in enumerate(counts):
        seen += count
        if seen < rank:
            continue
        if index >= len(bounds) - 1:
            return {"value": None, "overflow": True}
        return {"value": bounds[index + 1], "overflow": False}
    return {"value": None, "overflow": False}


def aggregate(records: list[dict], *, interval: int) -> dict:
    """Seven-day per-tool totals from collected records, with coverage reported.

    Counters come from deltas within each process epoch; buckets are merged; coverage
    counts how many cycles were expected against how many arrived, and lists every gap
    and restart. A day with a gap is marked incomplete.
    """
    tools: dict[str, dict] = {}
    bounds: list[int] = []
    expected = observed = 0
    gaps: list[dict] = []
    epochs: list[str] = []
    previous: dict | None = None
    previous_at: str | None = None
    previous_instance: str | None = None
    previous_tools: dict = {}
    seen_times: set[str] = set()
    seen_ids: set[str] = set()

    for record in records:
        if record.get("record_type") == "gap":
            gaps.append(record["gap"])
            continue
        at = record["collected_at"]
        identity = record.get("record_id") or at
        if identity in seen_ids or at in seen_times:
            continue                     # duplicate snapshot, by identity or timestamp
        if previous_at is not None and at < previous_at:
            continue                     # out of order
        instance = record["process_instance"]
        if previous_at is None:
            expected = 1               # the first cycle of the window
        else:
            # Expected counts records, not intervals: a perfect run of N cycles spaced
            # one interval apart is N expected and N observed. Counting intervals made
            # `complete` unreachable.
            expected += max(1, round((datetime.fromisoformat(at)
                                      - datetime.fromisoformat(previous_at)
                                      ).total_seconds() / interval))
            gap = detect_gap(previous_at, at, interval)
            if gap:
                gaps.append(gap)
        observed += 1
        seen_times.add(at)
        seen_ids.add(identity)

        restart = instance != previous_instance
        if restart:
            epochs.append(instance)
            previous_tools = {}
        bounds = record.get("bucket_bounds") or bounds

        for tool, current in record["response_size"].items():
            entry = tools.setdefault(tool, {"responses": 0, "chars_in": 0, "chars_out": 0,
                                            "truncations": 0, "max_chars_in": 0,
                                            "max_chars_out": 0, "hist_in": [], "hist_out": []})
            delta = tool_delta(None if restart else previous_tools.get(tool), current)
            entry["responses"] += delta["responses"]
            entry["chars_in"] += delta["chars_in"]
            entry["chars_out"] += delta["chars_out"]
            entry["truncations"] += delta["truncations"]
            entry["max_chars_in"] = max(entry["max_chars_in"], delta["max_chars_in"])
            entry["max_chars_out"] = max(entry["max_chars_out"], delta["max_chars_out"])
            entry["hist_in"] = merge_histograms([entry["hist_in"], delta["hist_in"]]) \
                if entry["hist_in"] else list(delta["hist_in"])
            entry["hist_out"] = merge_histograms([entry["hist_out"], delta["hist_out"]]) \
                if entry["hist_out"] else list(delta["hist_out"])

        previous_tools = record["response_size"]
        previous_at = at
        previous_instance = instance

    for tool, entry in tools.items():
        if entry["hist_out"] and sum(entry["hist_out"]) != entry["responses"]:
            raise CollectionError(
                f"{tool}: histogram total {sum(entry['hist_out'])} does not reconcile "
                f"with {entry['responses']} responses")
        median = bucket_percentile(entry["hist_out"], bounds, 0.5)
        p95 = bucket_percentile(entry["hist_out"], bounds, 0.95)
        entry["approx_median_chars_out"] = median["value"]
        entry["approx_p95_chars_out"] = p95["value"]
        entry["p95_overflow"] = p95["overflow"]
        entry["truncation_rate"] = (round(entry["truncations"] / entry["responses"], 4)
                                    if entry["responses"] else None)

    ranked_total = sorted(tools, key=lambda t: tools[t]["chars_out"], reverse=True)
    ranked_typical = sorted(tools, key=lambda t: (tools[t]["approx_median_chars_out"] or 0),
                            reverse=True)
    return {
        "unit": "characters",
        "not_tokens": "no tokenizer is used; these are character counts",
        "bucket_bounds": bounds,
        "percentiles": "bucket-approximated (upper bound of the landing bucket)",
        "coverage": {
            "expected_cycles": expected,
            "observed_cycles": observed,
            "complete": not gaps and expected == observed,
            "gaps": gaps,
            "process_epochs": epochs,
            "restarts": max(0, len(epochs) - 1),
        },
        "by_tool": tools,
        "rank_by_total_chars_out": ranked_total,
        "rank_by_approx_median_chars_out": ranked_typical,
    }


# collection

def fetch_snapshot(settings: Settings) -> dict:
    """Read ``metrics://prometheus/json`` over the authenticated MCP transport.

    A ``wazuh:read`` key is sufficient: the server's middleware only applies a write
    scope to ``tools/call``, never to ``resources/read``.
    """
    import asyncio

    import httpx
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    async def _read() -> dict:
        # streamable_http_client takes a pre-configured client rather than headers, so
        # the bearer token rides on this client and never touches an argument list.
        headers = {"Authorization": f"Bearer {settings.api_key}"}
        async with httpx.AsyncClient(headers=headers, timeout=settings.timeout) as client:
            async with streamable_http_client(settings.endpoint,
                                              http_client=client) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await session.read_resource(RESOURCE_URI)
                    # ReadResourceResult carries .contents; the entry holds the text.
                    contents = getattr(result, "contents", None)
                    if not contents:
                        raise CollectionError("the resource returned no content")
                    return json.loads(contents[0].text)

    async def _bounded() -> dict:
        # The transport's own timeout does not bound the wait for a first response: a
        # listener that accepts and stays silent blocked for 300 s in testing. The
        # collection cycle needs a hard ceiling, so the whole exchange is wrapped.
        return await asyncio.wait_for(_read(), timeout=settings.timeout)

    try:
        payload = asyncio.run(_bounded())
    except CollectionError:
        raise
    except BaseException as exc:                  # noqa: BLE001 - reported as a gap
        # anyio raises an ExceptionGroup, whose name alone tells an operator nothing.
        # The leaf is what distinguishes a 401 from a refused connection.
        root = exc
        while isinstance(root, BaseExceptionGroup) and root.exceptions:
            root = root.exceptions[0]
        if isinstance(root, (TimeoutError, asyncio.TimeoutError)):
            raise CollectionError(
                f"timed out after {settings.timeout}s waiting for the endpoint") from exc
        raise CollectionError(
            f"collection failed: {type(root).__name__}") from exc
    if "response_size" not in payload:
        raise CollectionError("the resource body has no response_size section")
    return payload["response_size"]


def collect_once(settings: Settings, *, now: datetime | None = None,
                 snapshot: dict | None = None) -> dict:
    """One cycle: fetch, record, advance state. Returns the record written."""
    now = now or datetime.now(timezone.utc)
    data_dir = prepare_data_dir(settings.data_dir, create=True)
    state, source = reconcile_baseline(data_dir)
    if source == "recovered":
        # Never a silent reset: the record outranks the checkpoint and says so.
        print(f"baseline recovered from the recorded JSONL: "
              f"{state.get('last_collected_at')}", file=sys.stderr)
    last = state.get("last_collected_at")
    if last and now.astimezone(timezone.utc).isoformat() < last:
        # A clock step backwards would make the next delta negative and silently
        # mis-state the totals, so it is refused rather than recorded.
        raise CollectionError(
            f"collection timestamp {now.isoformat()} is earlier than the recorded "
            f"baseline {last}; check the host clock before collecting again")

    record = {"record_type": "snapshot", "collected_at": now.isoformat()}
    try:
        payload = snapshot if snapshot is not None else fetch_snapshot(settings)
    except CollectionError:
        append_record(data_dir, {"record_type": "gap", "collected_at": now.isoformat(),
                                 "gap": {"from": state.get("last_collected_at"),
                                         "to": now.isoformat(), "reason": "collection_failed"}})
        raise

    record.update({"process_instance": payload["process_instance"],
                   "process_started_at": payload["process_started_at"],
                   "bucket_bounds": payload["bucket_bounds"],
                   "response_size": payload["by_tool"]})

    gap = detect_gap(state.get("last_collected_at"), record["collected_at"], settings.interval)
    if gap:
        append_record(data_dir, {"record_type": "gap",
                                 "collected_at": record["collected_at"], "gap": gap})
    append_record(data_dir, record)
    save_state(data_dir, {"last_collected_at": record["collected_at"],
                          "process_instance": record["process_instance"]})
    prune_old_files(data_dir, retention_days=settings.retention_days, now=now)
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Collect blue_team_mcp response-size metrics into daily gzip JSONL.")
    parser.add_argument("--config", required=True, type=Path,
                        help="path to the operator's config.env. Parsed, never sourced.")
    parser.add_argument("--endpoint", default=None,
                        help="MCP endpoint; overrides BLUETEAM_METRICS_COLLECTOR_ENDPOINT")
    parser.add_argument("--check", action="store_true",
                        help="validate configuration and exit without touching the filesystem")
    parser.add_argument("--once", action="store_true", help="collect one cycle and exit")
    parser.add_argument("--report", action="store_true",
                        help="aggregate the recorded files and print the report")
    args = parser.parse_args(argv)

    try:
        if not args.config.is_absolute():
            raise ConfigError(f"--config must be an absolute path, got {args.config}")
        if not args.config.is_file():
            raise ConfigError(f"config file not found: {args.config}")
        settings = resolve_settings(parse_dotenv(args.config.read_text(encoding="utf-8")),
                                    endpoint=args.endpoint)
        if args.check:
            # Validation only: an existing path must be usable, a missing one is fine
            # because collection has not been asked for yet.
            if settings.data_dir.exists():
                prepare_data_dir(settings.data_dir, create=False)
            print(json.dumps({"data_dir": str(settings.data_dir),
                              "exists": settings.data_dir.exists(),
                              "interval": settings.interval,
                              "timeout": settings.timeout,
                              "retention_days": settings.retention_days,
                              "endpoint": settings.endpoint,
                              "api_key": "configured (not printed)"}, indent=2))
            return 0
        if args.report:
            data_dir = prepare_data_dir(settings.data_dir, create=False)
            records, problems = read_records(data_dir)
            report = aggregate(records, interval=settings.interval)
            # Damage is part of the report, not a footnote: a number derived from a
            # torn file is not the same number.
            report["integrity"] = {"complete": not problems, "problems": problems}
            print(json.dumps(report, indent=2))
            return 0
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2

    data_dir = prepare_data_dir(settings.data_dir, create=True)
    with dir_lock(data_dir) as owned:
        if not owned:
            # Overlap is expected when a cycle runs long; cron should not see an error.
            print(json.dumps({"status": "skipped",
                              "reason": "another collector instance holds the lock",
                              "data_dir": str(data_dir)}))
            return 0
        while True:
            try:
                collect_once(settings)
            except (ConfigError, CollectionError) as exc:
                print(f"collection cycle failed: {exc}", file=sys.stderr)
                if args.once:
                    return 1
            if args.once:
                return 0
            time.sleep(settings.interval)


if __name__ == "__main__":
    raise SystemExit(main())
