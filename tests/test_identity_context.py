#!/usr/bin/env python3
"""Caller identity: set by the transport, never by a tool parameter.

The memory partition is derived from this structure. If it could be influenced by a
request field, a caller could name someone else's partition, so the test also pins
that ``memory_identity()`` takes no arguments at all.
"""
from __future__ import annotations
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import hashlib
import inspect
from types import SimpleNamespace

import pytest

from mcp_server.core import server_auth
from mcp_server.core.server_auth import (READ_SCOPE, CallerIdentity,
                                         APIAuthMiddleware)


@pytest.fixture(autouse=True)
def _no_ambient_identity(monkeypatch):
    monkeypatch.setattr(server_auth, "_STDIO_PRINCIPAL", "")
    yield
    current = server_auth.current_caller()
    if current is not None:
        # Leave the ContextVar as the tests found it.
        token = server_auth.set_caller(None)
        server_auth.reset_caller(token)


def test_without_a_transport_identity_there_is_none():
    assert server_auth.memory_identity() is None


def test_an_operator_declared_stdio_principal_is_hashed(monkeypatch):
    monkeypatch.setattr(server_auth, "_STDIO_PRINCIPAL", "analyst-workstation")
    transport = server_auth.set_transport(server_auth.STDIO_TRANSPORT)

    try:
        identity = server_auth.memory_identity()
    finally:
        server_auth.reset_transport(transport)

    assert identity is not None
    assert identity.principal_hash == hashlib.sha256(b"analyst-workstation").hexdigest()
    assert identity.scopes == frozenset({READ_SCOPE})
    assert identity.authenticated is False


def test_set_and_reset_restore_the_previous_value():
    transport = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    outer = server_auth.set_caller(CallerIdentity("outer", authenticated=True))
    inner = server_auth.set_caller(CallerIdentity("inner", authenticated=True))
    assert server_auth.current_caller().principal_hash == "inner"

    server_auth.reset_caller(inner)
    assert server_auth.current_caller().principal_hash == "outer"

    server_auth.reset_caller(outer)
    server_auth.reset_transport(transport)
    assert server_auth.current_caller() is None


def test_the_middleware_binds_the_identity_and_clears_it():
    seen = {}

    class _Request:
        method = "GET"
        headers = {}
        client = SimpleNamespace(host="127.0.0.1")

    async def call_next(_request):
        seen["identity"] = server_auth.current_caller()
        seen["memory_identity"] = server_auth.memory_identity()
        return "response"

    middleware = APIAuthMiddleware(app=lambda *a, **k: None)
    result = asyncio.run(middleware.dispatch(_Request(), call_next))

    assert result == "response"
    # No MCP_API_KEY is configured in tests, so the identity is the anonymous one.
    assert seen["identity"] is not None
    assert seen["identity"].principal_hash == "anonymous"
    assert seen["identity"].authenticated is False
    # Bound for logging, refused for memory: an anonymous caller has no partition.
    assert seen["memory_identity"] is None
    assert server_auth.current_caller() is None, "the middleware must not leak identity"


def test_the_identity_cannot_be_passed_in():
    signature = inspect.signature(server_auth.memory_identity)
    assert list(signature.parameters) == [], "identity must come from the transport"
