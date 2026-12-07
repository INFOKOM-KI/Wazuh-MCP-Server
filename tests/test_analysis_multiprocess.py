#!/usr/bin/env python3
"""Two processes writing the same revision family at the same time.

The one-head rule is enforced by the writer's transaction plus the database triggers,
so the interesting case is two interpreters sharing one file. Each commits a different
payload and different parameters. Whatever interleaving SQLite gives them, the result
must be one head, a valid chain, and no lost or one-sided revision.
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import json
import pathlib
import sqlite3
import subprocess
import sys

import pytest

from mcp_server.core.config import config

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SUBJECT = "srcip:203.0.113.5"

_WORKER = r'''
import asyncio, json, os, sys
os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

from pydantic import BaseModel, ConfigDict
from mcp_server.core import memory_engine, server_auth
from mcp_server.core.config import config
from mcp_server.core.server_auth import READ_SCOPE, CallerIdentity

config.memory.enabled = True
config.memory.db_path = sys.argv[1]
config.memory.memo_enabled = True
config.memory.data_namespace = "test-namespace"
config.memory.tenant_id = "default"
config.memory.memo_ttl_seconds = 300
config.memory.memo_db_busy_ms = 30000

server_auth.set_transport(server_auth.HTTP_TRANSPORT)
server_auth.set_caller(CallerIdentity("principal-a", frozenset({READ_SCOPE}),
                                      authenticated=True))

worker = sys.argv[2]
LOCATORS = [{"source": "wazuh-indexer", "data_namespace": "test-namespace",
             "index_name": "wazuh-alerts-2026.11.29", "doc_id": "doc-" + worker,
             "doc_timestamp": "2026-11-29T10:00:00Z", "doc_sha256": worker * 64}]


class In(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    value: str = "x"


async def main():
    policy = memory_engine.MemoPolicy("conc_probe")
    started = await memory_engine.begin(policy, In(value="params-" + worker))
    if started.capture is None:
        return {"ok": False, "stage": "begin", "status": started.status}
    payload = {"worker": worker}
    memory_engine.set_outcome(memory_engine.ToolOutcome(
        completeness="complete", cacheable=True, payload=payload,
        evidence_locators=LOCATORS,
        analysis=memory_engine.AnalysisScope(
            analysis_type="triage", claim_class="enrichment",
            subject=sys.argv[3], verdict="suspicious", summary="worker " + worker)))
    try:
        result = await memory_engine.commit(started.capture, json.dumps(payload))
    finally:
        memory_engine.reset_outcome(started.capture.outcome_token)
    analysis = result.get("analysis") or {}
    return {"ok": analysis.get("status") == "ok",
            "store": result.get("status"),
            "analysis": analysis.get("status"),
            "error": analysis.get("error")}


try:
    print(json.dumps(asyncio.run(main())))
except Exception as exc:
    print(json.dumps({"ok": False, "stage": "exception",
                      "error": type(exc).__name__, "detail": str(exc)}))
'''


@pytest.fixture
def db_path(tmp_path):
    saved = {field: getattr(config.memory, field) for field in
             ("enabled", "db_path", "memo_enabled", "data_namespace")}
    config.memory.enabled = False
    config.memory.memo_enabled = False
    yield str(tmp_path / "shared.db")
    for field, value in saved.items():
        setattr(config.memory, field, value)


def _run(workers):
    processes = [
        subprocess.Popen([sys.executable, "-c", _WORKER, _db, worker, SUBJECT],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         cwd=str(REPO_ROOT))
        for worker, _db in workers
    ]
    results = []
    for process in processes:
        stdout, stderr = process.communicate(timeout=240)
        line = [row for row in stdout.strip().splitlines() if row.startswith("{")]
        assert line, f"worker produced no result; stderr={stderr[-800:]}"
        results.append(json.loads(line[-1]))
    return results


def _family_rows(path):
    with sqlite3.connect(path) as conn:
        return conn.execute(
            "SELECT analysis_id, revision_of, superseded_by, created_gen "
            "FROM analysis ORDER BY created_gen").fetchall()


def test_two_processes_keep_one_head_in_one_family(db_path):
    results = _run([("a", db_path), ("b", db_path)])

    failures = [r for r in results if not r["ok"]]
    assert all(r.get("analysis") == "error" and r.get("error") == "MemoryStoreError"
               for r in failures), f"unexpected failure shape: {failures}"

    rows = _family_rows(db_path)
    committed = [r for r in results if r["ok"]]
    assert len(rows) == len(committed), (
        f"{len(committed)} writers reported success but {len(rows)} rows exist")

    heads = [row for row in rows if row[2] == ""]
    assert len(heads) == 1, f"expected one head, got {len(heads)}: {rows}"

    by_id = {row[0]: row for row in rows}
    for analysis_id, revision_of, superseded_by, _gen in rows:
        if revision_of:
            assert revision_of in by_id, "revision_of points at a missing row"
            assert by_id[revision_of][2] == analysis_id, "one-sided revision link"
        if superseded_by:
            assert superseded_by in by_id, "superseded_by points at a missing row"
            assert by_id[superseded_by][1] == analysis_id, "one-sided revision link"

    # A chain, not a fork: walking back from the head visits every committed row.
    seen, cursor = [], heads[0]
    while cursor is not None:
        seen.append(cursor[0])
        cursor = by_id[cursor[1]] if cursor[1] else None
    assert sorted(seen) == sorted(by_id), "a committed analysis is disconnected from the chain"
