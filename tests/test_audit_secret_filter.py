#!/usr/bin/env python3
"""Secret parameters are filtered at the audit boundary, from one definition.

``forensic_token`` unlocks raw output, identity reveal and full-output paging.
Both audit call sites filtered only ``api_key`` and ``key``, so the token of an
operator running ``three_sum_correlation`` reached the JSONL trail. These tests
pin the shared filter and prove a unique nonce never lands in an audit record,
in a written audit file, or in captured logs, while ordinary parameters stay
auditable.

Nothing here touches Wazuh, a threat-intelligence provider, or a credential.
Scope is secret filtering only: no audit refactor rides along.

Isolation: importing ``mcp_server`` runs ``init_config()``, which hard-fails
without an Indexer URL, and ``conftest`` imports the package for every test. A
session fixture here supplies the two variables with ``setdefault`` and restores
whatever was there before it, so a bare run of this file works and the process
environment is left as it was found. Each test also drains its own audit queue.
"""
import ast
import asyncio
import json
import os
import pathlib
import queue
import uuid
from types import SimpleNamespace

import pytest
from pydantic import BaseModel, ConfigDict

_PROBE_NAME = "blueteam_audit_secret_probe"
_PROBE_ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
                      "idempotentHint": True, "openWorldHint": False}
_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class _ProbeInput(BaseModel):
    """Mirror of a real tool input that carries operator secrets."""
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    query: str = "probe"
    api_key: str = ""
    key: str = ""
    forensic_token: str = ""


class _EntrySink:
    """Stand-in for the audit queue so a test can read the entry itself."""

    def __init__(self) -> None:
        self.entries: list[dict] = []

    def put(self, item) -> None:
        self.entries.append(item)


@pytest.fixture(autouse=True, scope="session")
def _indexer_env():
    """Supply the Indexer env that ``init_config()`` requires, then put it back.

    ``conftest._external_egress_on`` imports ``mcp_server`` for every test, and
    that import hard-fails without an Indexer URL, so the value must be present
    before any function-scoped fixture runs. Saving and restoring the two
    variables keeps a bare ``pytest tests/test_audit_secret_filter.py`` working
    without leaving anything behind in the process environment.
    """
    keys = ("WAZUH_INDEXER_URL", "WAZUH_INDEXER_PASSWORD")
    saved = {k: os.environ.get(k) for k in keys}
    os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
    os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")
    try:
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


@pytest.fixture
def modules():
    """The server singletons under test, imported at the point of use."""
    import mcp_server
    from mcp_server.core import audit, tool_decorator
    return SimpleNamespace(mcp=mcp_server.mcp, audit=audit,
                           tool_decorator=tool_decorator)


@pytest.fixture
def probe(modules):
    """Register a probe tool through the real decorator, then unregister it.

    Registration happens here, not at import, so the tool registry other tests
    assert over is unchanged by this module.
    """
    @modules.tool_decorator.blueteam_tool(
        name=_PROBE_NAME, annotations=_PROBE_ANNOTATIONS, audit=True)
    async def _probe(params: _ProbeInput) -> str:
        return "ok"

    try:
        yield _probe
    finally:
        modules.mcp._tool_manager.remove_tool(_PROBE_NAME)


@pytest.fixture
def entries(modules, monkeypatch):
    """Capture audit entries in place of the writer thread."""
    sink = _EntrySink()
    monkeypatch.setattr(modules.audit, "BLUETEAM_AUDIT_LOG", "audit.jsonl")
    monkeypatch.setattr(modules.audit, "_ensure_audit_worker", lambda: None)
    monkeypatch.setattr(modules.audit, "_AUDIT_QUEUE", sink)
    return sink


def _probe_params(nonce: str) -> _ProbeInput:
    return _ProbeInput(query="benign-query", api_key=f"ak-{nonce}",
                       key=f"k-{nonce}", forensic_token=nonce)


# One definition, both paths

def test_both_call_sites_share_one_definition(modules):
    assert modules.tool_decorator.SECRET_PARAM_KEYS is modules.audit.SECRET_PARAM_KEYS
    assert set(modules.audit.SECRET_PARAM_KEYS) == {"api_key", "key", "forensic_token"}


def test_audit_writer_filters_the_three_secret_keys(entries, modules):
    nonce = uuid.uuid4().hex
    modules.audit._audit_log("blueteam_example", {"query": "benign-query",
                                                 "api_key": nonce, "key": nonce,
                                                 "forensic_token": nonce})

    assert len(entries.entries) == 1
    params = entries.entries[0]["params"]
    assert params == {"query": "benign-query"}
    assert nonce not in json.dumps(entries.entries[0])


# The decorator path, which is the one that leaked

def test_decorator_never_records_a_secret(probe, entries):
    nonce = uuid.uuid4().hex
    assert asyncio.run(probe(_probe_params(nonce))) == "ok"

    assert len(entries.entries) == 1
    entry = entries.entries[0]
    assert entry["tool"] == _PROBE_NAME
    assert entry["params"] == {"query": "benign-query"}
    assert nonce not in json.dumps(entry)
    # The filter is not over-broad: the benign parameter survives.
    assert entry["params"]["query"] == "benign-query"


def test_nonce_absent_from_the_written_audit_file(probe, modules, monkeypatch, tmp_path):
    """Own queue on purpose: flush_audit_log() drains a module global, and a
    shared drain would consume entries other tests queued."""
    nonce = uuid.uuid4().hex
    target = tmp_path / "audit.jsonl"
    monkeypatch.setattr(modules.audit, "BLUETEAM_AUDIT_LOG", str(target))
    monkeypatch.setattr(modules.audit, "_ensure_audit_worker", lambda: None)
    monkeypatch.setattr(modules.audit, "_AUDIT_QUEUE", queue.Queue())

    asyncio.run(probe(_probe_params(nonce)))
    modules.audit.flush_audit_log()

    written = target.read_text(encoding="utf-8")
    assert nonce not in written
    assert "benign-query" in written
    # Nothing else in the directory carries the secret either: a future writer
    # that copied audit params into a store would be caught here.
    for path in tmp_path.iterdir():
        assert nonce not in path.read_text(encoding="utf-8", errors="replace")


def test_nonce_absent_from_captured_logs(probe, entries, caplog):
    nonce = uuid.uuid4().hex
    with caplog.at_level("DEBUG"):
        asyncio.run(probe(_probe_params(nonce)))

    assert entries.entries, "the call must have produced an audit entry"
    assert nonce not in caplog.text


# Why the defect mattered: the tool that carried a real token

def test_the_tool_this_affects_declares_a_forensic_token():
    """``three_sum_correlation`` takes the token and is @blueteam_tool-decorated,
    so the decorator audit path applied to it. Parsed, not imported: the module
    pulls the correlation stack and this test must stay dependency-light."""
    tree = ast.parse((_REPO_ROOT / "mcp_server" / "tools" / "correlation.py")
                     .read_text(encoding="utf-8"))

    model_fields = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "ThreeSumCorrelationInput":
            for stmt in node.body:
                if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    model_fields.add(stmt.target.id)
    assert "forensic_token" in model_fields

    decorated = False
    for node in ast.walk(tree):
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "three_sum_correlation":
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and getattr(dec.func, "id", "") == "blueteam_tool":
                    decorated = True
    assert decorated, "the leak was reachable because this tool used @blueteam_tool"
