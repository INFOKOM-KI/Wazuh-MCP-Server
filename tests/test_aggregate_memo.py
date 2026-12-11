#!/usr/bin/env python3
"""`blueteam_threat_intel_aggregate` as the first Result Memory producer.

The tool is the first thing in the server that captures a tool result, so these tests
pin the whole contract around it: what is stored, what is not, what a replay says about
its own age, and which security controls still apply when a stored result is served.

Every provider is faked. Nothing here touches the network, an API key, or a quota; the
per-provider gates themselves are covered by that module's own tests.

Run: pytest tests/test_aggregate_memo.py -q
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json

import pytest

from mcp_server.core import memory_engine, memory_store, server_auth
from mcp_server.core.config import config
from mcp_server.core.server_auth import READ_SCOPE, CallerIdentity
from mcp_server.tools import threat_intel_aggregate as agg

TOOL = "blueteam_threat_intel_aggregate"
PROVIDER_FUNCS = ("_crowdsec_provider", "_threatfox_provider", "_otx_provider",
                  "_greynoise_provider", "_abuseipdb_provider", "_virustotal_provider",
                  "_netapi_provider")


@pytest.fixture
def memo_db(tmp_path):
    saved = {field: getattr(config.memory, field) for field in
             ("enabled", "db_path", "memo_enabled", "data_namespace", "tenant_id",
              "memo_ttl_seconds", "memo_db_busy_ms", "memo_max_rows")}
    db = tmp_path / "memory.db"
    config.memory.enabled = True
    config.memory.db_path = str(db)
    config.memory.memo_enabled = True
    config.memory.data_namespace = "test-namespace"
    config.memory.tenant_id = "default"
    config.memory.memo_ttl_seconds = 300
    config.memory.memo_db_busy_ms = 5000
    config.memory.memo_max_rows = 2000
    yield db
    for field, value in saved.items():
        setattr(config.memory, field, value)


@pytest.fixture
def as_caller():
    transport = server_auth.set_transport(server_auth.HTTP_TRANSPORT)
    token = server_auth.set_caller(
        CallerIdentity("principal-a", frozenset({READ_SCOPE}), authenticated=True))

    def switch(principal="principal-a"):
        server_auth.set_caller(
            CallerIdentity(principal, frozenset({READ_SCOPE}), authenticated=True))

    yield switch
    server_auth.reset_caller(token)
    server_auth.reset_transport(transport)


@pytest.fixture
def providers(monkeypatch):
    """Install six canned providers and report whether they were called."""
    calls: list[str] = []

    def install(*, fail=(), skip=()):
        calls.clear()

        def fake(name):
            provider = name.strip("_").replace("_provider", "")

            async def provider_call(*args, **kwargs):
                calls.append(provider)
                if provider in skip:
                    return agg.TIProviderResult(provider=provider,
                                                error="not configured",
                                                error_kind="not_configured")
                if provider in fail:
                    return agg.TIProviderResult(provider=provider,
                                                error="upstream boom",
                                                error_kind="upstream_error")
                return agg.TIProviderResult(provider=provider, indicator="8.8.8.8",
                                            indicator_type="IPv4", risk_level="low",
                                            reputation_score=5, is_malicious=False)
            return provider_call

        for name in PROVIDER_FUNCS:
            monkeypatch.setattr(agg, name, fake(name))
        return calls

    return install


def _call(**kwargs):
    return asyncio.run(agg.blueteam_threat_intel_aggregate(
        agg.ThreatIntelAggregateInput(indicator="8.8.8.8", **kwargs)))


def _meta(markdown: str) -> dict:
    """The replay block render_replay puts above a markdown body."""
    head, sep, body = markdown.partition("\n---\n")
    assert sep == "\n---\n", "not a markdown replay: no metadata block"
    assert body, "the replayed body is missing"
    return json.loads(head)


def _fresh_body(markdown: str) -> str:
    head, sep, body = markdown.partition("\n---\n")
    return body if sep else markdown


# Capture and replay

def test_a_complete_result_is_captured_and_replayed(memo_db, as_caller, providers):
    calls = providers()

    first = _call()
    assert len(calls) == len(PROVIDER_FUNCS), "fixture: every provider should have been queried"

    second = _call()

    assert len(calls) == len(PROVIDER_FUNCS), "the replay still queried the providers"
    meta = _meta(second)
    assert meta["replay"] is True
    assert meta["age_seconds"] >= 0
    assert _fresh_body(second) == first, "the replayed body is not the captured body"


def test_a_replay_states_when_the_snapshot_was_captured(memo_db, as_caller, providers):
    providers()
    _call()
    meta = _meta(_call())

    assert meta["captured_at"] == meta["stored_at"]
    assert meta["captured_at"].endswith("Z")
    # The provider freshness fields inside the body describe capture time; the replay
    # block is the statement of age, and it must carry both halves.
    assert isinstance(meta["age_seconds"], int)
    assert meta["memref"].startswith("mem:")


def test_a_json_result_replays_with_the_marker_merged(memo_db, as_caller, providers):
    providers()
    _call(response_format="json")
    replayed = json.loads(_call(response_format="json"))

    assert replayed["_replay"]["replay"] is True
    assert replayed["indicator"] == "8.8.8.8"
    assert replayed["_replay"]["captured_at"] == replayed["_replay"]["stored_at"]


def test_refresh_bypasses_the_replay_and_re_queries(memo_db, as_caller, providers):
    calls = providers()
    _call()
    assert len(calls) == len(PROVIDER_FUNCS)

    refreshed = _call(refresh=True)

    assert len(calls) == 2 * len(PROVIDER_FUNCS), "refresh=true was served from the snapshot"
    assert not refreshed.lstrip().startswith("{"), "refresh returned a replay block"


# What must never be stored

def test_a_result_with_a_failed_provider_is_not_captured(memo_db, as_caller, providers):
    calls = providers(fail={"abuseipdb"})

    _call()
    _call()

    assert len(calls) == 2 * len(PROVIDER_FUNCS), "a partial answer was stored and replayed as complete"
    assert memory_store.result_memory_stats()["snapshots"] == 0


def test_a_result_with_no_answered_provider_is_not_captured(memo_db, as_caller, providers):
    calls = providers(skip={"crowdsec", "threatfox", "otx", "greynoise", "abuseipdb",
                             "virustotal", "netapi"})

    _call()
    _call()

    assert len(calls) == 2 * len(PROVIDER_FUNCS), "an answer with no provider response was captured"
    assert memory_store.result_memory_stats()["snapshots"] == 0


def test_the_capture_is_bound_to_the_calling_principal(memo_db, as_caller, providers):
    calls = providers()
    _call()
    as_caller("principal-b")

    _call()

    assert len(calls) == 2 * len(PROVIDER_FUNCS), "one principal's snapshot was served to another"


# Aging and capacity

def test_an_expired_snapshot_is_not_replayed(memo_db, as_caller, providers):
    """A snapshot row is immutable except for supersession, so aging it in place is not
    possible by design. A zero TTL writes the row already expired, which is the state
    an unreachable-until-pruned snapshot is in.
    """
    config.memory.memo_ttl_seconds = 0
    calls = providers()
    _call()
    assert memory_store.result_memory_stats()["snapshots"] == 1, "fixture: nothing stored"

    _call()

    assert len(calls) == 2 * len(PROVIDER_FUNCS), "an expired snapshot was served"


def test_a_capacity_refusal_leaves_the_response_unchanged(memo_db, as_caller, providers):
    config.memory.memo_max_rows = 1
    calls = providers()
    _call()  # occupies the only slot

    second = asyncio.run(
        agg.blueteam_threat_intel_aggregate(
            agg.ThreatIntelAggregateInput(indicator="1.1.1.1")))

    assert len(calls) == 2 * len(PROVIDER_FUNCS), "fixture: the second indicator should have run live"
    assert second.lstrip().startswith("# Threat Intel Aggregate"), (
        "a capacity refusal replaced the tool result with a cache status")
    assert "_replay" not in second


# Outbound controls govern requests; the partition governs access

def test_a_replay_issues_no_provider_request(memo_db, as_caller, providers):
    """Egress, consent, quota and provenance gates govern *requests*. A replay makes
    none, so it cannot spend quota or trip a gate - and it still must not be readable
    outside its own partition, which the isolation test above pins.
    """
    calls = providers()
    first = _call()
    calls.clear()

    second = _call()

    assert calls == [], "a replay reached a provider function"
    assert _fresh_body(second) == first


def test_refresh_runs_the_outbound_path_again(memo_db, as_caller, providers):
    calls = providers()
    _call()
    calls.clear()

    _call(refresh=True)

    assert calls, "refresh skipped the outbound path"
