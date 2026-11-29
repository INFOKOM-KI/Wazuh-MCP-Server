#!/usr/bin/env python3
"""Credential masking must survive response nesting.

A classified path was matched only from the response root, so `data.pwd` was masked
(the name ends in a credential suffix) while `masterUsername`,
`activationLockBypassCode` and `attestationIdentityKey` were masked at the bare path
and returned in clear from `_source`, `hits.hits._source`, `highlight`, or a
`top_hits` sub-aggregation.

Every case here is synthetic. No live cluster, no real credential values.
"""
from __future__ import annotations

import asyncio
import json
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import pytest

from mcp_server.core.redact import (_CREDENTIAL_KEY_ALLOWLIST, _CREDENTIAL_PATHS,
                                    _is_credential_path, _redact_alert_data)
from mcp_server.tools import dsl_query
from mcp_server.wazuh import indexer

PWD = "data.pwd"
MASTER_PASSWORD = "data.aws.requestParameters.masterUserPassword"
MASTER_USER = "data.aws.requestParameters.masterUsername"
BYPASS_CODE = "data.ms-graph.activationLockBypassCode"
ATTESTATION_KEY = ("data.ms-graph.deviceHealthAttestationState"
                   ".attestationIdentityKey")
PROTECTED = (PWD, MASTER_PASSWORD, MASTER_USER, BYPASS_CODE, ATTESTATION_KEY)

SECRET = "SYNTHETIC-SECRET-VALUE"


def _embed(path: str, value: str = SECRET) -> dict:
    """A document holding the value at `path`."""
    out: dict = {}
    cursor = out
    parts = path.split(".")
    for part in parts[:-1]:
        cursor = cursor.setdefault(part, {})
    cursor[parts[-1]] = value
    return out


# The response shapes a document can arrive in. Each is what the Indexer actually
# returns for that parameter, not an approximation.
SHAPES = {
    "bare": lambda doc: doc,
    "_source": lambda doc: {"_source": doc},
    "hits.hits._source": lambda doc: {"hits": {"hits": [{"_source": doc}]}},
    "aggregations.*.hits.hits._source": lambda doc: {
        "aggregations": {"a": {"hits": {"hits": [{"_source": doc}]}}}},
    "fields": lambda doc: {"fields": {_path(doc): [_value(doc)]}},
    "docvalue_fields": lambda doc: {"docvalue_fields": {_path(doc): _value(doc)}},
    "stored_fields": lambda doc: {"fields": {_path(doc): [_value(doc)]}},
    "highlight": lambda doc: {"highlight": {_path(doc): [f"<em>{_value(doc)}</em>"]}},
    "inner_hits": lambda doc: {
        "aggregations": {"a": {"b": {"hits": {"hits": [{"_source": doc}]}}}}},
}


def _value(doc: dict):
    """Leaf value of a single-branch document."""
    node = doc
    while isinstance(node, dict) and node:
        node = next(iter(node.values()))
    return node


def _path(doc: dict) -> str:
    parts: list = []
    node = doc
    while isinstance(node, dict) and node:
        key = next(iter(node))
        parts.append(key)
        node = node[key]
    return ".".join(parts)


# unit: classification

@pytest.mark.parametrize("field", PROTECTED)
def test_bare_path_is_classified(field):
    assert _is_credential_path(field) is True


@pytest.mark.parametrize("prefix", ["_source", "hits.hits._source",
                                    "aggregations.a.hits.hits._source",
                                    "fields", "docvalue_fields",
                                    "stored_fields", "highlight"])
@pytest.mark.parametrize("field", PROTECTED)
def test_prefixed_path_is_classified(field, prefix):
    assert _is_credential_path(f"{prefix}.{field}") is True


def test_annotated_path_is_classified():
    real = {f"a.b.c.{path}" for path in _CREDENTIAL_PATHS}
    assert real <= {p for p in real if _is_credential_path(p)}


@pytest.mark.parametrize("allowed", sorted(_CREDENTIAL_KEY_ALLOWLIST))
def test_allowlisted_key_stays_unclassified(allowed):
    """`data.audit.key` carries no secret and must not be masked."""
    assert _is_credential_path(allowed) is False
    assert _is_credential_path(f"_source.{allowed}") is False
    assert _is_credential_path(f"hits.hits._source.{allowed}") is False


@pytest.mark.parametrize("ordinary", ["agent.name", "rule.id", "data.srcip",
                                      "rule.level", "GeoLocation.country_name"])
def test_ordinary_field_stays_unclassified(ordinary):
    assert _is_credential_path(ordinary) is False
    assert _is_credential_path(f"hits.hits._source.{ordinary}") is False


def test_similar_name_does_not_match_at_a_partial_segment():
    """`notmasterUsername` is a different field; the boundary is a dot."""
    assert _is_credential_path("data.x.notmasterUsername") is False


# masking shapes

@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("field", PROTECTED)
def test_value_is_masked_in_every_response_shape(field, shape):
    payload = SHAPES[shape](_embed(field))
    masked = json.dumps(_redact_alert_data(payload))
    assert SECRET not in masked, f"{field} leaked through {shape}"


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_ordinary_fields_survive_every_shape(shape):
    payload = SHAPES[shape](_embed("agent.name", "host-01"))
    assert "host-01" in json.dumps(_redact_alert_data(payload))


@pytest.mark.parametrize("allowed", sorted(_CREDENTIAL_KEY_ALLOWLIST))
def test_allowlisted_values_survive_nesting(allowed):
    payload = {"hits": {"hits": [{"_source": _embed(allowed, "rotate-me")}]}}
    assert "rotate-me" in json.dumps(_redact_alert_data(payload))


def test_masking_is_not_position_dependent():
    """The same field must be masked bare and at depth four."""
    bare = _redact_alert_data(_embed(MASTER_USER))
    deep = _redact_alert_data({"a": {"b": {"c": {"d": _embed(MASTER_USER)}}}})
    assert SECRET not in json.dumps(bare)
    assert SECRET not in json.dumps(deep)


# through the tools

MAP = {"wazuh-alerts-4.x-test": {"mappings": {"properties": {
    "agent": {"properties": {"name": {"type": "keyword"}}}}}}}


def _run(coro):
    return asyncio.run(coro)


def _tool(fn):
    return getattr(fn, "__wrapped__", fn)


@pytest.fixture
def stubbed_indexer(monkeypatch):
    """Indexer returns one document carrying all five protected values."""
    seen: list = []
    doc = _embed("agent.name", "host-01")
    for index, field in enumerate(PROTECTED):
        _merge(doc, _embed(field, f"{SECRET}-{index}"))

    async def _mapping(index_pattern=None):
        return MAP

    async def _post(body, index_pattern=None):
        seen.append(body)
        return {"hits": {"total": {"value": 1, "relation": "eq"}, "hits": []},
                "aggregations": {"a": {"hits": {
                    "total": {"value": 1, "relation": "eq"},
                    "hits": [{"_source": doc,
                              "highlight": {f: [f"<em>{SECRET}-{i}</em>"]
                                            for i, f in enumerate(PROTECTED)}}]}}}}

    monkeypatch.setattr(indexer, "_wazuh_indexer_mapping", _mapping)
    monkeypatch.setattr(dsl_query, "_wazuh_indexer_post", _post)
    monkeypatch.setattr(dsl_query, "_audit_log", lambda *a, **k: None)
    return seen


def _merge(left: dict, right: dict) -> dict:
    for key, value in right.items():
        if isinstance(value, dict) and isinstance(left.get(key), dict):
            _merge(left[key], value)
        else:
            left[key] = value
    return left


def test_top_hits_does_not_return_credential_values(stubbed_indexer):
    """The document-returning sub-aggregation is the path the guard cannot see."""
    params = dsl_query.DslQueryInput(
        query_json='{"size":0,"aggs":{"a":{"top_hits":{"size":5}}}}',
        index_pattern="wazuh-alerts-*", response_format="json")
    out = _run(_tool(dsl_query.wazuh_alert_dsl_query)(params))
    assert stubbed_indexer, "the query never reached the Indexer"
    assert SECRET not in out
    # The surrounding document must still be readable.
    assert "agent" in out


def test_markdown_response_does_not_return_credential_values(stubbed_indexer):
    params = dsl_query.DslQueryInput(
        query_json='{"size":0,"aggs":{"a":{"top_hits":{"size":5}}}}',
        index_pattern="wazuh-alerts-*", response_format="markdown")
    out = _run(_tool(dsl_query.wazuh_alert_dsl_query)(params))
    assert SECRET not in out


def test_focused_crawl_does_not_return_credential_values(monkeypatch):
    """A second document-returning tool, to prove the fix is in the shared layer."""
    from mcp_server.tools import wazuh_focused

    doc = _embed("agent.name", "host-01")
    for index, field in enumerate(PROTECTED):
        _merge(doc, _embed(field, f"{SECRET}-{index}"))

    async def _post(body, index_pattern=None):
        return {"hits": {"total": {"value": 1, "relation": "eq"},
                         "hits": [{"_source": doc}]}}

    monkeypatch.setattr(wazuh_focused, "_wazuh_indexer_post", _post)
    monkeypatch.setattr(wazuh_focused, "_audit_log", lambda *a, **k: None)
    out = _run(_tool(wazuh_focused.wazuh_alert_focused_crawl)(
        wazuh_focused.FocusedCrawlInput(response_format="json")))
    assert SECRET not in out
