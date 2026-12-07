#!/usr/bin/env python3
"""The transport decides which identity source applies, and it is bound explicitly.

An absent caller identity is not evidence that the request is stdio. Each case here
drives the engine through ``begin()`` and ``fetch()``, not only through the identity
helper, because those are the two places a snapshot can be read.
"""
from __future__ import annotations
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import hashlib
from types import SimpleNamespace

import pytest

from mcp_server.core import memory_engine, memory_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.server_auth import APIKey, READ_SCOPE, APIAuthMiddleware

STDIO_LABEL = "analyst-workstation"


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


@pytest.fixture(autouse=True)
def _clean_context():
    saved_transport = server_auth.current_transport()
    saved_caller = server_auth.current_caller()
    yield
    # Assign, do not set-then-reset: resetting the token of a fresh set restores the
    # value this teardown is trying to replace.
    server_auth.set_transport(saved_transport)
    server_auth.set_caller(saved_caller)


def _store_for(principal_hash: str) -> str:
    partition = memory_engine.security_partition(principal_hash, "default",
                                                 "test-namespace", "read")
    manifest_hash, state = memory_engine.evidence_manifest([])
    result = memory_engine.record(
        capture_gen=memory_store.allocate_capture_gen(), memo_key="key-" + principal_hash[:24],
        security_partition=partition,
        policy_fingerprint=memory_engine.live_policy_fingerprint(),
        tool_name="probe", payload={"v": 1}, evidence_manifest_hash=manifest_hash,
        manifest_state=state, ttl_seconds=300)
    assert result["status"] == "ok"
    return result["memref"]


async def _begin_status() -> str:
    started = await memory_engine.begin(memory_engine.MemoPolicy("probe"), {})
    return started.status


async def _fetch_status(memref: str) -> str:
    return (await memory_engine.fetch(memref))["status"]


def _through_http(monkeypatch, key, action):
    """Run ``action`` inside the HTTP middleware, which binds transport and caller."""
    seen = {}

    class _Request:
        method = "GET"
        headers = {}
        client = SimpleNamespace(host="127.0.0.1")

    async def call_next(_request):
        seen["result"] = await action()
        return "ok"

    if key is None:
        monkeypatch.setattr(server_auth.auth_manager, "_configured", False)
        monkeypatch.setattr(server_auth.auth_manager, "authenticate", lambda _h: None)
    else:
        monkeypatch.setattr(server_auth.auth_manager, "_configured", True)
        monkeypatch.setattr(server_auth.auth_manager, "authenticate", lambda _h: key)

    asyncio.run(APIAuthMiddleware(app=lambda *a, **k: None).dispatch(_Request(), call_next))
    return seen["result"]


# Authenticated HTTP with a valid API key

def test_http_with_a_valid_key_may_read_and_fetch(memo_db, monkeypatch):
    key = APIKey(key_hash=b"\x22" * 32, scopes=frozenset({READ_SCOPE}))
    memref = _store_for(key.key_hash.hex())

    assert _through_http(monkeypatch, key, _begin_status) == "ok"
    assert _through_http(monkeypatch, key, lambda: _fetch_status(memref)) == "ok"
    assert server_auth.current_transport() is None, "the binding must be reset"


# Anonymous HTTP while a stdio principal is configured

def test_anonymous_http_cannot_borrow_the_stdio_principal(memo_db, monkeypatch):
    monkeypatch.setattr(server_auth, "_STDIO_PRINCIPAL", STDIO_LABEL)
    stdio_hash = hashlib.sha256(STDIO_LABEL.encode()).hexdigest()
    memref = _store_for(stdio_hash)

    assert _through_http(monkeypatch, None, _begin_status) == "unauthenticated"
    assert _through_http(monkeypatch, None, lambda: _fetch_status(memref)) == "unauthenticated"


# HTTP transport with no caller identity binding at all

def test_http_without_a_caller_binding_is_refused(memo_db, monkeypatch):
    monkeypatch.setattr(server_auth, "_STDIO_PRINCIPAL", STDIO_LABEL)
    token = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    try:
        assert asyncio.run(_begin_status()) == "unauthenticated"
        assert asyncio.run(_fetch_status("mem:" + "a" * 26)) == "unauthenticated"
    finally:
        server_auth.reset_transport(token)


# Stdio with an explicit principal

def test_stdio_with_a_principal_may_read_and_fetch(memo_db, monkeypatch):
    monkeypatch.setattr(server_auth, "_STDIO_PRINCIPAL", STDIO_LABEL)
    stdio_hash = hashlib.sha256(STDIO_LABEL.encode()).hexdigest()
    memref = _store_for(stdio_hash)
    token = server_auth.set_transport(server_auth.STDIO_TRANSPORT)
    try:
        assert asyncio.run(_begin_status()) == "ok"
        assert asyncio.run(_fetch_status(memref)) == "ok"
    finally:
        server_auth.reset_transport(token)


# Stdio without an explicit principal

def test_stdio_without_a_principal_is_refused(memo_db, monkeypatch):
    monkeypatch.setattr(server_auth, "_STDIO_PRINCIPAL", "")
    token = server_auth.set_transport(server_auth.STDIO_TRANSPORT)
    try:
        assert asyncio.run(_begin_status()) == "unauthenticated"
        assert asyncio.run(_fetch_status("mem:" + "b" * 26)) == "unauthenticated"
    finally:
        server_auth.reset_transport(token)


# A transport that was never bound, or bound to something unknown

@pytest.mark.parametrize("transport", [None, "unknown", "grpc"])
def test_an_unbound_or_unknown_transport_is_refused(memo_db, monkeypatch, transport):
    monkeypatch.setattr(server_auth, "_STDIO_PRINCIPAL", STDIO_LABEL)
    token = server_auth.set_transport(transport)
    try:
        assert asyncio.run(_begin_status()) == "unauthenticated"
        assert asyncio.run(_fetch_status("mem:" + "c" * 26)) == "unauthenticated"
    finally:
        server_auth.reset_transport(token)
