#!/usr/bin/env python3
"""Who may touch a memory partition.

An HTTP caller without a valid key is bound as an anonymous identity for logging and
refused for memory. It must not read a snapshot, must not write one, and must not
share a partition with any other anonymous caller. stdio is different: it uses an
operator-declared principal, and only when that label is configured.
"""
from __future__ import annotations
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
from types import SimpleNamespace

import pytest

from mcp_server.core import memory_engine, memory_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.server_auth import (APIKey, CallerIdentity, READ_SCOPE,
                                         APIAuthMiddleware)


class _ProbeInput:
    """Only what the engine reads from a request: no parameters at all."""


@pytest.fixture(autouse=True)
def _restore_context():
    """Leave the transport and caller bindings exactly as found, whatever a test set."""
    saved_transport = server_auth.current_transport()
    saved_caller = server_auth.current_caller()
    yield
    # Assign, do not set-then-reset: resetting the token of a fresh set restores the
    # value this teardown is trying to replace.
    server_auth.set_transport(saved_transport)
    server_auth.set_caller(saved_caller)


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


def _dispatch_with(monkeypatch, key):
    """Run the middleware and report what the downstream saw."""
    seen = {}

    class _Request:
        method = "GET"
        headers = {}
        client = SimpleNamespace(host="127.0.0.1")

    async def call_next(_request):
        seen["caller"] = server_auth.current_caller()
        seen["identity"] = server_auth.memory_identity()
        return "ok"

    if key is None:
        monkeypatch.setattr(server_auth.auth_manager, "_configured", False)
        monkeypatch.setattr(server_auth.auth_manager, "authenticate", lambda _h: None)
    else:
        monkeypatch.setattr(server_auth.auth_manager, "_configured", True)
        monkeypatch.setattr(server_auth.auth_manager, "authenticate", lambda _h: key)

    asyncio.run(APIAuthMiddleware(app=lambda *a, **k: None).dispatch(_Request(), call_next))
    return seen


def test_an_anonymous_http_caller_has_no_memory_identity(memo_db, monkeypatch):
    seen = _dispatch_with(monkeypatch, None)

    assert seen["caller"] is not None, "the request still gets a log identity"
    assert seen["caller"].authenticated is False
    assert seen["identity"] is None, "anonymous callers must not reach memory"


def test_an_authenticated_http_caller_gets_a_partitioned_identity(memo_db, monkeypatch):
    key = APIKey(key_hash=b"\x11" * 32, scopes=frozenset({READ_SCOPE}))
    seen = _dispatch_with(monkeypatch, key)

    identity = seen["identity"]
    assert identity is not None and identity.authenticated is True
    assert identity.principal_hash == key.key_hash.hex()
    assert identity.scopes == frozenset({READ_SCOPE})


def test_stdio_without_a_principal_is_refused(memo_db, monkeypatch):
    monkeypatch.setattr(server_auth, "_STDIO_PRINCIPAL", "")
    token = server_auth.set_transport(server_auth.STDIO_TRANSPORT)
    try:
        assert server_auth.memory_identity() is None
    finally:
        server_auth.reset_transport(token)


def test_stdio_with_a_principal_is_allowed(memo_db, monkeypatch):
    monkeypatch.setattr(server_auth, "_STDIO_PRINCIPAL", "analyst-box")
    token = server_auth.set_transport(server_auth.STDIO_TRANSPORT)
    try:
        identity = server_auth.memory_identity()
    finally:
        server_auth.reset_transport(token)

    assert identity is not None
    assert identity.authenticated is False, "a label is not API-key authentication"
    assert identity.scopes == frozenset({READ_SCOPE})


# The engine boundary, not just the identity helper

def test_begin_refuses_an_unauthenticated_caller(memo_db):
    transport = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    server_auth.set_caller(CallerIdentity("anonymous", frozenset({READ_SCOPE}),
                                          authenticated=False))
    try:
        started = asyncio.run(memory_engine.begin(memory_engine.MemoPolicy("probe"),
                                                  _ProbeInput()))
    finally:
        server_auth.reset_transport(transport)

    assert started.status == "unauthenticated"
    assert started.capture is None and started.replay is None
    assert memory_store.result_memory_stats()["snapshots"] == 0


def test_an_auth_failure_is_not_a_cache_miss(memo_db):
    """A miss allocates a generation and stores on commit. A refusal must do
    neither, so the two are distinguishable in the result and in the store."""
    server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    server_auth.set_caller(CallerIdentity("anonymous", frozenset({READ_SCOPE}),
                                          authenticated=False))
    before = memory_store.result_memory_stats()

    started = asyncio.run(memory_engine.begin(memory_engine.MemoPolicy("probe"),
                                              _ProbeInput()))
    after = memory_store.result_memory_stats()

    assert started.status != "ok"
    assert after == before, "a refused caller must not consume a capture generation"


def test_fetch_refuses_an_unauthenticated_caller(memo_db):
    server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    server_auth.set_caller(CallerIdentity("anonymous", frozenset({READ_SCOPE}),
                                          authenticated=False))

    result = asyncio.run(memory_engine.fetch("mem:" + "a" * 26))

    assert result["status"] == "unauthenticated"


def test_two_anonymous_callers_share_no_partition(memo_db, monkeypatch):
    """Refusal is the whole answer: there is no anonymous partition to share."""
    identifiers = []
    for _ in range(2):
        seen = _dispatch_with(monkeypatch, None)
        identifiers.append(seen["identity"])

    assert identifiers == [None, None]
