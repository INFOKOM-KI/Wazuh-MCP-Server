#!/usr/bin/env python3
"""Privileged detection runs before the secret is stripped.

``clean_params`` removes ``forensic_token``; detecting privileged modes afterwards
could never see one, which made the check dead code. These tests go through
``begin()``, the path that actually gates capture, not the helper in isolation.
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json
import sqlite3
from collections.abc import Mapping
from typing import Optional

import pytest
from pydantic import BaseModel, ConfigDict

from mcp_server import mcp
from mcp_server.core import audit, memory_engine, memory_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.server_auth import READ_SCOPE, CallerIdentity

NONCE = "zq7-forensic-nonce-4b91"
ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}


@pytest.fixture
def memo_db(tmp_path):
    saved = {field: getattr(config.memory, field) for field in
             ("enabled", "db_path", "memo_enabled", "data_namespace", "tenant_id",
              "memo_ttl_seconds", "analysis_ttl_seconds", "memo_db_busy_ms")}
    config.memory.enabled = True
    config.memory.db_path = str(tmp_path / "memory.db")
    config.memory.memo_enabled = True
    config.memory.data_namespace = "test-namespace"
    config.memory.tenant_id = "default"
    config.memory.memo_ttl_seconds = 300
    config.memory.analysis_ttl_seconds = 7776000
    config.memory.memo_db_busy_ms = 5000
    yield config.memory.db_path
    for field, value in saved.items():
        setattr(config.memory, field, value)


@pytest.fixture(autouse=True)
def _context():
    transport = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    caller = server_auth.set_caller(
        CallerIdentity("principal-a", frozenset({READ_SCOPE}), authenticated=True))
    yield
    server_auth.reset_caller(caller)
    server_auth.reset_transport(transport)


@pytest.fixture
def entries(monkeypatch):
    class _Sink:
        def __init__(self):
            self.items = []

        def put(self, item):
            self.items.append(item)

    sink = _Sink()
    monkeypatch.setattr(audit, "BLUETEAM_AUDIT_LOG", "audit.jsonl")
    monkeypatch.setattr(audit, "_ensure_audit_worker", lambda: None)
    monkeypatch.setattr(audit, "_AUDIT_QUEUE", sink)
    return sink


class _Params(BaseModel):
    """A tool input carrying every privileged field, as the real models do."""
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    query: str = "q"
    refresh: bool = False
    response_format: str = "json"
    forensic_token: Optional[str] = None
    bypass_redaction: bool = False
    bypass_character_limit: bool = False
    forensic_full_output: bool = False
    redaction_policy: Optional[str] = None
    reveal_owned: bool = False
    reveal_identities: bool = False


def _params(**overrides):
    return _Params(**overrides)


def _begin(**overrides):
    return asyncio.run(memory_engine.begin(memory_engine.MemoPolicy("probe"),
                                           _params(**overrides)))


def test_a_forensic_token_makes_the_request_ineligible(memo_db, entries):
    before = memory_store.result_memory_stats()["capture_gen"]

    result = _begin(forensic_token=NONCE)

    assert result.status == "ineligible"
    assert result.detail["reason"] == "forensic_token"
    assert result.capture is None and result.replay is None
    assert memory_store.result_memory_stats()["capture_gen"] == before, (
        "a privileged request must not consume a generation")


def test_bypass_character_limit_is_privileged(memo_db, entries):
    before = memory_store.result_memory_stats()["capture_gen"]

    result = _begin(bypass_character_limit=True)

    assert result.status == "ineligible"
    assert result.detail["reason"] == "bypass_character_limit"
    assert result.capture is None
    assert memory_store.result_memory_stats()["capture_gen"] == before


@pytest.mark.parametrize("overrides,reason", [
    ({"redaction_policy": "raw"}, "redaction_policy=raw"),
    ({"reveal_owned": True}, "reveal_owned"),
    ({"reveal_identities": True}, "reveal_identities"),
    ({"bypass_redaction": True}, "bypass_redaction"),
    ({"forensic_full_output": True}, "forensic_full_output"),
])
def test_existing_reveal_modes_still_ineligible(memo_db, entries, overrides, reason):
    result = _begin(**overrides)

    assert result.status == "ineligible"
    assert result.detail["reason"] == reason


def test_the_token_never_reaches_the_audit_trail(memo_db, entries):
    _begin(forensic_token=NONCE)

    assert NONCE not in json.dumps(entries.items)


def test_the_token_never_reaches_the_store(memo_db, entries):
    memory_store.result_memory_stats()      # create the schema before inspecting it
    _begin(forensic_token=NONCE)

    with sqlite3.connect(config.memory.db_path) as conn:
        for table in ("payload", "memo", "memory_ref", "analysis", "evidence_ref"):
            rows = conn.execute(f"SELECT * FROM {table}").fetchall()
            assert NONCE not in json.dumps(rows, default=str), f"{table} holds the token"


def test_detection_reads_the_original_mapping_and_keys_do_not(memo_db):
    original = memory_engine._param_mapping(_params(forensic_token=NONCE, query="q"))
    cleaned = memory_engine.clean_params(_params(forensic_token=NONCE, query="q"))

    assert "forensic_token" in original, "detection needs the raw value"
    assert "forensic_token" not in cleaned, "the key and audit paths must not"
    assert memory_engine.privileged_reason(original) == "forensic_token"
    assert memory_engine.privileged_reason(cleaned) is None


# Extraction failures and nested privileges

class _BrokenModel(BaseModel):
    """A model whose serialization fails, standing in for a type pydantic cannot dump."""
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    value: str = "alpha"

    def model_dump(self, *args, **kwargs):
        raise ValueError("cannot serialize")


def test_an_extraction_failure_is_ineligible(memo_db, entries, monkeypatch):
    looked_up = {"called": False}

    def _lookup(*_args, **_kwargs):
        looked_up["called"] = True
        return None, None

    monkeypatch.setattr(memory_engine, "_lookup_sync", _lookup)
    before = memory_store.result_memory_stats()["capture_gen"]

    result = asyncio.run(memory_engine.begin(memory_engine.MemoPolicy("probe"),
                                             _BrokenModel()))

    assert result.status == "ineligible"
    assert result.detail["reason"] == "parameter_extraction_failed"
    assert result.capture is None and result.replay is None
    assert memory_store.result_memory_stats()["capture_gen"] == before
    assert looked_up["called"] is False, "no replay lookup on an unknown request"


def test_the_tool_still_runs_when_extraction_fails(memo_db, entries):
    from mcp_server.core.tool_decorator import blueteam_tool

    @blueteam_tool(name="test_broken_model", annotations=ANNOTATIONS, memo=True)
    async def tool(params: _BrokenModel) -> str:
        return "ran"

    try:
        assert asyncio.run(tool(_BrokenModel())) == "ran"
    finally:
        mcp._tool_manager.remove_tool("test_broken_model")

    assert memory_store.result_memory_stats()["snapshots"] == 0
    mine = [entry for entry in entries.items if entry.get("tool") == "test_broken_model"]
    assert len(mine) == 1, "the audit entry survives a dump that raises"
    assert NONCE not in json.dumps(mine)


def test_an_unsupported_parameter_type_fails_closed(memo_db, entries):
    result = asyncio.run(memory_engine.begin(memory_engine.MemoPolicy("probe"),
                                             object()))

    assert result.status == "ineligible"
    assert result.detail["reason"] == "parameter_extraction_failed"


def test_a_nested_forensic_token_is_privileged(memo_db, entries):
    params = {"query": "q", "options": {"forensic_token": NONCE}}
    before = memory_store.result_memory_stats()["capture_gen"]

    assert memory_engine.privileged_reason(params) == "forensic_token"
    result = asyncio.run(memory_engine.begin(memory_engine.MemoPolicy("probe"), params))

    assert result.status == "ineligible"
    assert result.detail["reason"] == "forensic_token"
    assert memory_store.result_memory_stats()["capture_gen"] == before


def test_a_nested_token_in_a_list_is_privileged_and_filtered(memo_db, entries):
    params = {"layers": [{"name": "a"}, {"options": {"forensic_token": NONCE}}]}

    assert memory_engine.privileged_reason(params) == "forensic_token"
    cleaned = memory_engine.clean_params(params)
    assert NONCE not in json.dumps(cleaned)
    assert cleaned["layers"][0] == {"name": "a"}, "non-secret siblings survive"


def test_a_nested_nonce_never_reaches_the_fingerprint_or_audit(memo_db, entries):
    params = {"filters": {"forensic_token": NONCE, "rule_ids": ["5710"]}}

    cleaned = memory_engine.clean_params(params)
    assert NONCE not in memory_engine.canonical_json(cleaned)
    asyncio.run(memory_engine.begin(memory_engine.MemoPolicy("probe"), params))
    assert NONCE not in json.dumps(entries.items)


def test_non_secret_nested_values_keep_their_shape(memo_db):
    params = {"filters": {"rule_ids": ["5710", "5711"], "srcips": ["10.0.0.1"]},
              "packages": [{"name": "openssl", "version": "3.0.1"}]}

    cleaned = memory_engine.clean_params(params)

    assert cleaned["filters"] == {"rule_ids": ["5710", "5711"], "srcips": ["10.0.0.1"]}
    assert cleaned["packages"] == [{"name": "openssl", "version": "3.0.1"}]
    assert params["filters"]["rule_ids"] == ["5710", "5711"], "the input is not mutated"


def test_a_nested_generic_key_is_filtered_by_policy(memo_db):
    """``key`` is a secret key name everywhere, per the one-policy rule."""
    cleaned = memory_engine.clean_params({"options": {"key": NONCE, "label": "x"}})

    assert cleaned["options"] == {"label": "x"}


class _ExplodingMapping(Mapping):
    """A Mapping that raises during conversion, as a lazy view might."""
    def __getitem__(self, key):
        raise RuntimeError("cannot read")

    def __iter__(self):
        raise RuntimeError("cannot read")

    def __len__(self):
        return 0


class _BadMappingModel(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    value: str = "alpha"

    def model_dump(self, *args, **kwargs):
        return _ExplodingMapping()


def test_a_mapping_conversion_failure_is_a_failed_extraction(memo_db, entries, monkeypatch):
    looked_up = {"called": False}

    def _lookup(*_args, **_kwargs):
        looked_up["called"] = True
        return None, None

    monkeypatch.setattr(memory_engine, "_lookup_sync", _lookup)
    before = memory_store.result_memory_stats()["capture_gen"]

    assert memory_engine._param_mapping(_BadMappingModel()) is memory_engine._EXTRACTION_FAILED
    result = asyncio.run(memory_engine.begin(memory_engine.MemoPolicy("probe"),
                                             _BadMappingModel()))

    assert result.status == "ineligible"
    assert result.detail["reason"] == "parameter_extraction_failed"
    assert result.capture is None and result.replay is None
    assert memory_store.result_memory_stats()["capture_gen"] == before
    assert looked_up["called"] is False


def test_the_tool_runs_when_mapping_conversion_fails(memo_db, entries):
    from mcp_server.core.tool_decorator import blueteam_tool

    @blueteam_tool(name="test_bad_mapping_model", annotations=ANNOTATIONS, memo=True)
    async def tool(params: _BadMappingModel) -> str:
        return "ran"

    try:
        assert asyncio.run(tool(_BadMappingModel())) == "ran"
    finally:
        mcp._tool_manager.remove_tool("test_bad_mapping_model")

    assert memory_store.result_memory_stats()["snapshots"] == 0
    mine = [entry for entry in entries.items if entry.get("tool") == "test_bad_mapping_model"]
    assert len(mine) == 1, "auditing stays enabled and still records the call"
    assert NONCE not in json.dumps(mine)


def test_the_audit_extractor_never_raises_or_leaks(memo_db):
    from mcp_server.core.tool_decorator import _make_params_dict

    assert _make_params_dict(_BrokenModel()) == {}, "a raising dump yields no params"
    assert _make_params_dict(_BadMappingModel()) == {}, "a raising conversion yields none"
    assert _make_params_dict(object()) == {}, "an unsupported type yields none"
    assert _make_params_dict(None) == {}
    assert _make_params_dict({"value": "alpha"}) == {"value": "alpha"}
