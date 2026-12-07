#!/usr/bin/env python3
"""blueteam_memory_fetch: a reference is not a credential.

The reference identifies a snapshot; it does not authorize reading it. Every call
re-derives the caller's allowed partitions and refuses anything else with the same
``not_found`` a nonexistent reference gets, so the endpoint is not an existence
oracle. It also never returns unredacted evidence: it reads the sanitized payload
that was stored and nothing else.
"""
from __future__ import annotations
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json

import pytest

from mcp_server.core import memory_engine, memory_store, server_auth
from mcp_server.core.audit import _AUDIT_QUEUE
from mcp_server.core.config import config
from mcp_server.core.server_auth import READ_SCOPE, CallerIdentity
from mcp_server.tools.memory import MemoryFetchInput, blueteam_memory_fetch

KEY = "fetch-key-" + "7" * 50


@pytest.fixture
def memo_db(tmp_path):
    saved = {field: getattr(config.memory, field) for field in
             ("enabled", "db_path", "memo_enabled", "data_namespace", "tenant_id",
              "memo_ttl_seconds", "memo_db_busy_ms")}
    config.memory.enabled = True
    config.memory.db_path = str(tmp_path / "memory.db")
    config.memory.memo_enabled = True
    config.memory.data_namespace = "test-namespace"
    config.memory.tenant_id = "default"
    config.memory.memo_ttl_seconds = 300
    config.memory.memo_db_busy_ms = 5000
    yield config.memory.db_path
    for field, value in saved.items():
        setattr(config.memory, field, value)


@pytest.fixture
def caller():
    transport = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    token = server_auth.set_caller(
        CallerIdentity("principal-a", frozenset({READ_SCOPE}), authenticated=True))
    yield
    server_auth.reset_caller(token)
    server_auth.reset_transport(transport)


def _store(identity_name="principal-a", ttl=300) -> str:
    partition = memory_engine.security_partition(
        identity_name, "default", "test-namespace", "read")
    policy = memory_engine.live_policy_fingerprint()
    manifest_hash, manifest_state = memory_engine.evidence_manifest([])
    result = memory_engine.record(
        capture_gen=memory_store.allocate_capture_gen(), memo_key=KEY,
        security_partition=partition, policy_fingerprint=policy, tool_name="probe",
        payload={"value": "alpha"}, evidence_manifest_hash=manifest_hash,
        manifest_state=manifest_state, ttl_seconds=ttl)
    assert result["status"] == "ok"
    return result["memref"]


def _call(memref, mode="summary", response_format="json"):
    return asyncio.run(blueteam_memory_fetch(
        MemoryFetchInput(memref=memref, mode=mode, response_format=response_format)))


def test_summary_returns_metadata_without_the_body(memo_db, caller):
    memref = _store()

    payload = json.loads(_call(memref, mode="summary"))

    assert payload["status"] == "ok"
    assert payload["_memory"]["memref"] == memref
    assert payload["_memory"]["replay"] is True
    assert "payload" not in payload
    assert payload["bytes"] > 0


def test_full_returns_the_stored_body(memo_db, caller):
    memref = _store()

    payload = json.loads(_call(memref, mode="full"))

    assert payload["payload"] == {"value": "alpha"}


def test_markdown_rendering_carries_the_same_metadata(memo_db, caller):
    memref = _store()

    text = _call(memref, mode="summary", response_format="markdown")

    assert memref in text and "bytes stored" in text


def test_another_principal_gets_not_found(memo_db, caller):
    memref = _store(identity_name="principal-b")

    payload = json.loads(_call(memref))

    assert payload["status"] == "not_found"


def test_a_different_namespace_gets_not_found(memo_db, caller):
    memref = _store()
    config.memory.data_namespace = "another-cluster"

    assert json.loads(_call(memref))["status"] == "not_found"


def test_an_unknown_reference_gets_not_found(memo_db, caller):
    assert json.loads(_call("mem:" + "a" * 26))["status"] == "not_found"


def test_an_expired_reference_says_so(memo_db, caller):
    memref = _store(ttl=0)

    payload = json.loads(_call(memref))

    assert payload["status"] == "expired"
    assert payload["captured_at"]


def test_disabled_memory_answers_without_a_store(memo_db, caller):
    memref = _store()
    config.memory.memo_enabled = False

    assert json.loads(_call(memref))["status"] == "disabled"


def test_no_caller_means_no_answer(memo_db, monkeypatch):
    memref = _store()
    monkeypatch.setattr(server_auth, "_STDIO_PRINCIPAL", "")
    assert server_auth.memory_identity() is None, "without a caller the engine must refuse"

    payload = json.loads(_call(memref))
    assert payload["status"] == "unauthenticated"


def test_the_input_model_rejects_a_forensic_token():
    with pytest.raises(Exception):
        MemoryFetchInput(memref="mem:" + "a" * 26, forensic_token="secret")


def test_a_fetch_is_audited_without_the_body(memo_db, caller, monkeypatch):
    from mcp_server.core import audit

    class _Sink:
        def __init__(self):
            self.entries = []

        def put(self, item):
            self.entries.append(item)

    sink = _Sink()
    monkeypatch.setattr(audit, "BLUETEAM_AUDIT_LOG", "audit.jsonl")
    monkeypatch.setattr(audit, "_ensure_audit_worker", lambda: None)
    monkeypatch.setattr(audit, "_AUDIT_QUEUE", sink)
    memref = _store()

    _call(memref, mode="full")

    fetch_entries = [e for e in sink.entries if e.get("tool") == "blueteam_memory_fetch"]
    assert fetch_entries, "the fetch must be audited"
    assert memref in json.dumps(fetch_entries[0])
    assert "alpha" not in json.dumps(fetch_entries[0])
