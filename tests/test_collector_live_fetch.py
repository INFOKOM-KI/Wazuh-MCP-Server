#!/usr/bin/env python3
"""The collector's successful fetch path, against a real MCP HTTP server on loopback.

Nothing here is inferred from tool annotations. A genuine `uvicorn` instance of this
server is started on an ephemeral loopback port with a read-only key, and the collector
speaks MCP to it: initialize, streamable HTTP, resources/read. No Wazuh is contacted,
because the resource is served from in-process counters.

Synthetic response-size data only.
"""
from __future__ import annotations
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import importlib.util
import json
import secrets
import socket
import subprocess
import sys
import time

import gzip
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "collect_response_metrics_live", ROOT / "scripts" / "collect_response_metrics.py")
collector = importlib.util.module_from_spec(_spec)
sys.modules["collect_response_metrics_live"] = collector
_spec.loader.exec_module(collector)

BOOTSTRAP = """
import sys, time
port = int(sys.argv[1])
import mcp_server
from mcp_server import mcp
from mcp_server.tools import register_all_tools
from mcp_server.core.server_auth import auth_manager, serve_authenticated
from mcp_server.core import metrics
register_all_tools()
# synthetic response-size data so the resource has something to report
metrics.record_response_size("blueteam_synthetic_live", 4200, 1800, True)
metrics.record_response_size("blueteam_synthetic_live", 900, 900, False)
print(f"READY auth={auth_manager.configured}", flush=True)
serve_authenticated(mcp, "127.0.0.1", port, log_level="error")
"""


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_for_port(port: int, timeout: float = 90.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as sock:
            sock.settimeout(0.3)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.2)
    return False


@pytest.fixture(scope="module")
def live_server():
    """A real server process on loopback with a read-only key."""
    port = _free_port()
    key = "btm_" + secrets.token_urlsafe(32)
    env = dict(os.environ)
    env.update({
        "PYTHONPATH": str(ROOT),
        "WAZUH_INDEXER_URL": "https://indexer:9200",
        "WAZUH_INDEXER_USER": "admin",
        "WAZUH_INDEXER_PASSWORD": "test-indexer-pass",
        "MCP_API_KEY": key,
        "MCP_API_KEY_SCOPES": "wazuh:read",          # read-only on purpose
        "BLUETEAM_RERANK_ENABLED": "false",
    })
    proc = subprocess.Popen([sys.executable, "-c", BOOTSTRAP, str(port)],
                            cwd=str(ROOT), env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        if not _wait_for_port(port):
            tail = proc.stdout.read()[-2000:] if proc.stdout else ""
            pytest.fail(f"the synthetic MCP server did not start on {port}:\n{tail}")
        yield {"url": f"http://127.0.0.1:{port}/mcp", "key": key, "port": port}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()


def _settings(live_server, tmp_path, *, key=None, timeout=10, name="metrics"):
    return collector.resolve_settings({
        "BLUETEAM_METRICS_COLLECTOR_DATA_DIR": str(tmp_path / name),
        "BLUETEAM_METRICS_COLLECTOR_ENDPOINT": live_server["url"],
        "BLUETEAM_METRICS_COLLECTOR_TIMEOUT": str(timeout),
        "MCP_API_KEY": live_server["key"] if key is None else key,
    })


# successful path

def test_a_read_only_key_reads_the_resource_over_streamable_http(live_server, tmp_path):
    """initialize + streamable HTTP + resources/read, all real."""
    snapshot = collector.fetch_snapshot(_settings(live_server, tmp_path))

    assert snapshot["unit"] == "characters"
    assert len(snapshot["bucket_bounds"]) == 14
    assert snapshot["process_instance"]
    assert isinstance(snapshot["process_started_at"], float)
    assert "blueteam_synthetic_live" in snapshot["by_tool"]


def test_the_retrieved_snapshot_is_persisted_and_reported(live_server, tmp_path):
    settings = _settings(live_server, tmp_path)
    collector.collect_once(settings)

    records, _problems = collector.read_records(settings.data_dir)
    assert [r["record_type"] for r in records] == ["snapshot"]
    assert records[0]["process_instance"] == collector.fetch_snapshot(settings)["process_instance"]

    report = collector.aggregate(records, interval=settings.interval)
    entry = report["by_tool"]["blueteam_synthetic_live"]
    assert entry["responses"] == 2
    assert sum(entry["hist_out"]) == 2
    assert entry["truncations"] == 1


def test_a_read_only_key_is_enough_and_no_write_scope_is_requested(live_server, tmp_path):
    """The server was started with MCP_API_KEY_SCOPES=wazuh:read only."""
    settings = _settings(live_server, tmp_path)

    assert collector.fetch_snapshot(settings)["by_tool"], "a read key must be sufficient"


# rejection paths

def test_a_wrong_key_is_rejected(live_server, tmp_path):
    settings = _settings(live_server, tmp_path, key="btm_not_the_configured_key")

    with pytest.raises(collector.CollectionError, match="HTTPStatusError"):
        collector.fetch_snapshot(settings)


def test_no_key_is_rejected_by_the_server(live_server, tmp_path):
    """The collector refuses to build this Settings, so the wire path is tested directly."""
    settings = collector.Settings(
        data_dir=tmp_path / "metrics", interval=60, timeout=10, retention_days=14,
        endpoint=live_server["url"], api_key="")

    with pytest.raises(collector.CollectionError):
        collector.fetch_snapshot(settings)


def test_an_unreachable_endpoint_fails_with_a_named_reason(tmp_path):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        dead_port = sock.getsockname()[1]
    settings = collector.resolve_settings({
        "BLUETEAM_METRICS_COLLECTOR_DATA_DIR": str(tmp_path / "m"),
        "BLUETEAM_METRICS_COLLECTOR_ENDPOINT": f"http://127.0.0.1:{dead_port}/mcp",
        "BLUETEAM_METRICS_COLLECTOR_TIMEOUT": "2",
        "MCP_API_KEY": "btm_whatever"})

    with pytest.raises(collector.CollectionError, match="collection failed: "):
        collector.fetch_snapshot(settings)


def test_a_silent_endpoint_times_out(tmp_path):
    """A listener that accepts and never answers must surface as a timeout, not a hang."""
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    settings = collector.resolve_settings({
        "BLUETEAM_METRICS_COLLECTOR_DATA_DIR": str(tmp_path / "m"),
        "BLUETEAM_METRICS_COLLECTOR_ENDPOINT": f"http://127.0.0.1:{port}/mcp",
        "BLUETEAM_METRICS_COLLECTOR_TIMEOUT": "1",
        "MCP_API_KEY": "btm_whatever"})

    try:
        started = time.time()
        with pytest.raises(collector.CollectionError):
            collector.fetch_snapshot(settings)
        assert time.time() - started < 30, "the timeout must bound the wait"
    finally:
        listener.close()


def test_a_failed_cycle_records_a_gap_rather_than_data(live_server, tmp_path):
    settings = _settings(live_server, tmp_path, key="btm_wrong")

    with pytest.raises(collector.CollectionError):
        collector.collect_once(settings)

    records, _problems = collector.read_records(settings.data_dir)
    assert records[0]["record_type"] == "gap"
    assert records[0]["gap"]["reason"] == "collection_failed"


# credential safety

def test_the_key_never_reaches_stored_files_or_the_report(live_server, tmp_path):
    settings = _settings(live_server, tmp_path)
    collector.collect_once(settings)

    key = live_server["key"]
    for path in settings.data_dir.iterdir():
        raw = path.read_bytes()
        if path.suffix == ".gz":
            raw = gzip.decompress(raw)
        assert key.encode() not in raw, f"{path.name} contains the API key"

    report = json.dumps(collector.aggregate(collector.read_records(settings.data_dir)[0],
                                            interval=settings.interval))
    assert key not in report


def test_the_resolved_settings_never_print_the_key(live_server, tmp_path, capsys):
    config = tmp_path / "config.env"
    config.write_text(
        f"BLUETEAM_METRICS_COLLECTOR_DATA_DIR={tmp_path / 'metrics'}\n"
        f"BLUETEAM_METRICS_COLLECTOR_ENDPOINT={live_server['url']}\n"
        f"MCP_API_KEY={live_server['key']}\n", encoding="utf-8")

    assert collector.main(["--config", str(config), "--check"]) == 0

    out = capsys.readouterr().out
    assert live_server["key"] not in out
    assert "configured (not printed)" in out
