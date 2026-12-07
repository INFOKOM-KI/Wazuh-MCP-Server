#!/usr/bin/env python3
"""Result memory across separate processes sharing one SQLite file.

Threads in one interpreter do not exercise the interesting case: two processes each
running their own schema initialisation, their own generation allocation, and their
own capture transaction against the same file. Every guarantee checked here is one
that a single-process test cannot reach: unique generations, one snapshot per
generation, one pointer, and a valid graph under real lock contention.
"""
from __future__ import annotations
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import json
import pathlib
import sqlite3
import subprocess
import sys

import pytest

from mcp_server.core import memory_store
from mcp_server.core.config import config

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKERS = 4
CAPTURES_PER_WORKER = 3

_WORKER = r'''
import json, os, sys
os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

from mcp_server.core.config import config
config.memory.enabled = True
config.memory.db_path = sys.argv[1]
config.memory.memo_enabled = True
config.memory.data_namespace = "test-namespace"
config.memory.tenant_id = "default"
config.memory.memo_ttl_seconds = 300
config.memory.memo_db_busy_ms = 20000

from mcp_server.core import memory_store
from mcp_server.core import memory_engine as engine

index = int(sys.argv[2])
partition = engine.security_partition("principal-hash", "default", "test-namespace", "read")
policy = engine.policy_fingerprint(policy="full", layer_flags=[True] * 6,
                                   reveal_identities=False, salt_hash="salt",
                                   owned_domains_hash="owned")
gens, refs = [], []
try:
    for n in range(3):
        gen = memory_store.allocate_capture_gen()
        gens.append(gen)
        manifest_hash, manifest_state = engine.evidence_manifest([])
        out = engine.record(capture_gen=gen, memo_key="key-" + "9" * 60,
                            security_partition=partition, policy_fingerprint=policy,
                            tool_name="probe", payload={"worker": index, "n": n},
                            evidence_manifest_hash=manifest_hash,
                            manifest_state=manifest_state)
        refs.append(out["memref"])
    print(json.dumps({"ok": True, "gens": gens, "refs": refs}))
except Exception as exc:
    print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}",
                      "gens": gens, "refs": refs}))
'''


@pytest.fixture
def db_path(tmp_path):
    saved = {field: getattr(config.memory, field) for field in
             ("enabled", "db_path", "memo_enabled", "data_namespace", "tenant_id")}
    config.memory.enabled = False
    config.memory.memo_enabled = False
    yield str(tmp_path / "shared.db")
    for field, value in saved.items():
        setattr(config.memory, field, value)


def _run_workers(path: str) -> list[dict]:
    processes = [
        subprocess.Popen([sys.executable, "-c", _WORKER, path, str(index)],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         cwd=str(REPO_ROOT))
        for index in range(WORKERS)
    ]
    results = []
    for process in processes:
        stdout, stderr = process.communicate(timeout=180)
        line = [row for row in stdout.strip().splitlines() if row.startswith("{")]
        assert line, f"worker produced no result; stderr={stderr[-800:]}"
        results.append(json.loads(line[-1]))
    return results


def _graph_is_valid(path: str) -> None:
    with sqlite3.connect(path) as conn:
        rows = conn.execute(
            "SELECT memref, created_gen, superseded_by FROM memory_ref").fetchall()
    by_memref = {memref: (gen, superseded) for memref, gen, superseded in rows}

    heads = [memref for memref, (_, superseded) in by_memref.items() if not superseded]
    assert len(heads) == 1, f"expected one head, got {len(heads)}"

    for memref, (gen, superseded) in by_memref.items():
        assert superseded != memref, "self-reference"
        if not superseded:
            continue
        target_gen, _ = by_memref[superseded]
        assert target_gen > gen, "edge points backwards"
        seen, cursor = set(), memref
        while by_memref[cursor][1]:
            assert cursor not in seen, "cycle"
            seen.add(cursor)
            cursor = by_memref[cursor][1]


def test_processes_share_one_database_without_corruption(db_path):
    results = _run_workers(db_path)

    failures = [result for result in results if not result["ok"]]
    assert not failures, f"workers reported errors: {failures}"

    generations = [gen for result in results for gen in result["gens"]]
    refs = [ref for result in results for ref in result["refs"]]
    assert len(generations) == WORKERS * CAPTURES_PER_WORKER
    assert len(set(generations)) == len(generations), "a generation was allocated twice"
    assert len(set(refs)) == len(refs), "a snapshot reference was reused"

    with sqlite3.connect(db_path) as conn:
        snapshots = conn.execute("SELECT COUNT(*) FROM memory_ref").fetchone()[0]
        payloads = conn.execute("SELECT COUNT(*) FROM payload").fetchone()[0]
        memos = conn.execute("SELECT COUNT(*) FROM memo").fetchone()[0]
        duplicated = conn.execute(
            "SELECT created_gen, COUNT(*) FROM memory_ref "
            "GROUP BY created_gen HAVING COUNT(*) > 1").fetchall()

    assert snapshots == WORKERS * CAPTURES_PER_WORKER, "a capture was lost or repeated"
    assert payloads == WORKERS * CAPTURES_PER_WORKER
    assert memos == 1, "one memo_key must keep one head row"
    assert duplicated == [], "a generation owns more than one snapshot"

    _graph_is_valid(db_path)
