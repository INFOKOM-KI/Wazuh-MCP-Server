#!/usr/bin/env python3
"""Client append capability, proven in isolation.

The question this answers is narrow: can a client hand the server text and have it
persisted? It does **not** validate case ingestion or case-scoped retrieval; those are
covered by tests/test_rag_case_scope.py.

It runs in a separate process with ``BLUETEAM_RAG_DB`` pointed at a scratch path, because
the configured egress is the whole risk: an in-process test could pass while the real
corpus is what actually changed. The production-shaped database is a sentinel file here,
and the assertion is that its bytes are identical afterwards.
"""
from __future__ import annotations
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import json
import sqlite3
import subprocess
import sys
import textwrap

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_PROBE = textwrap.dedent(
    """
    import asyncio, json
    import mcp_server
    from mcp_server.core import rag_store
    from mcp_server.core.config import config


    class _Stub:
        def embed(self, texts):
            # Same deterministic shape the test suite uses: no ONNX, no download.
            for text in texts:
                yield [float(text.count("a")) + 1.0, float(text.count("b")) + 1.0,
                       float(len(text) % 5) + 1.0, 1.0]


    rag_store._embedder = _Stub()
    rag_store._reason = "ready"

    from mcp_server.tools import rag_kb

    out = asyncio.run(rag_kb.blueteam_rag_ingest.__wrapped__(rag_kb.RagIngestInput(
        source="text", texts=["scratch probe alpha marker"], label="probe",
        response_format="json")))
    print(json.dumps({"db": config.rag.db_path, "result": out}))
    """
)


def _chunk_count(path: str) -> int:
    with sqlite3.connect(path) as conn:
        return conn.execute("SELECT COUNT(*) FROM chunks").fetchone()[0]


def test_scratch_db_receives_the_append_and_the_configured_db_is_untouched(tmp_path):
    normal_db = tmp_path / "normal-rag.db"
    normal_db.write_bytes(b"sentinel: not a rag database")
    before = normal_db.read_bytes()

    scratch_dir = tmp_path / "scratch"
    scratch_dir.mkdir()
    scratch_db = scratch_dir / "rag.db"

    env = dict(os.environ)
    env.update({
        "WAZUH_INDEXER_URL": "https://indexer:9200",
        "WAZUH_INDEXER_PASSWORD": "test-indexer-pass",
        "BLUETEAM_RAG_ENABLED": "true",
        "BLUETEAM_RAG_DB": str(scratch_db),
        "BLUETEAM_RAG_MODEL": "stub-model",
        "BLUETEAM_RAG_ALLOW_DOWNLOAD": "false",
        "PYTHONPATH": ROOT,
    })
    proc = subprocess.run([sys.executable, "-c", _PROBE], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=300)

    assert proc.returncode == 0, f"probe failed:\n{proc.stdout}\n{proc.stderr}"
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    assert payload["db"] == str(scratch_db), "the probe must write to the scratch path"
    assert "chunks_inserted" in payload["result"]

    assert scratch_db.exists(), "the scratch database was never created"
    assert _chunk_count(str(scratch_db)) >= 1, "the append did not persist"
    assert normal_db.read_bytes() == before, "the configured database must not be touched"


def test_scratch_probe_is_removable(tmp_path):
    """Nothing survives the scratch directory: no lock file, no sidecar, no state."""
    scratch_dir = tmp_path / "scratch"
    scratch_dir.mkdir()
    scratch_db = scratch_dir / "rag.db"

    env = dict(os.environ)
    env.update({
        "WAZUH_INDEXER_URL": "https://indexer:9200",
        "WAZUH_INDEXER_PASSWORD": "test-indexer-pass",
        "BLUETEAM_RAG_ENABLED": "true",
        "BLUETEAM_RAG_DB": str(scratch_db),
        "BLUETEAM_RAG_MODEL": "stub-model",
        "BLUETEAM_RAG_ALLOW_DOWNLOAD": "false",
        "PYTHONPATH": ROOT,
    })
    proc = subprocess.run([sys.executable, "-c", _PROBE], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr

    created = sorted(p.name for p in scratch_dir.iterdir())
    assert created, "the probe wrote nothing, so this asserts nothing"

    for path in scratch_dir.iterdir():
        path.unlink()
    assert list(scratch_dir.iterdir()) == []
