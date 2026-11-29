#!/usr/bin/env python3
"""Credential-field protection for `blueteam_wazuh_alert_dsl_query`.

A reference to a credential field turns the DSL tool into an extraction primitive:
a `terms` aggregation returns the field's values as bucket keys, and any query on
it returns a hit count that confirms a guess. Response redaction cannot close
this, because the bucket path is `aggregations.<name>.buckets.key` and the caller
picks `<name>`.

Every test here uses a synthetic mapping and a stubbed Indexer. No live cluster,
no real credential values, no network.
"""
from __future__ import annotations

import asyncio
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import pytest

from mcp_server.tools import dsl_query
from mcp_server.wazuh import credential_fields as cf
from mcp_server.wazuh import indexer

PWD = "data.pwd"
MASTER_PASSWORD = "data.aws.requestParameters.masterUserPassword"
MASTER_USER = "data.aws.requestParameters.masterUsername"
BYPASS_CODE = "data.ms-graph.activationLockBypassCode"
ATTESTATION_KEY = ("data.ms-graph.deviceHealthAttestationState"
                   ".attestationIdentityKey")

PROTECTED = (PWD, MASTER_PASSWORD, MASTER_USER, BYPASS_CODE, ATTESTATION_KEY)


def _leaf(ftype: str = "keyword") -> dict:
    return {"type": ftype}


MAPPING = {"wazuh-alerts-4.x-test": {"mappings": {"properties": {
    "agent": {"properties": {"name": _leaf(), "id": _leaf()}},
    "rule": {"properties": {"id": _leaf(), "level": _leaf("long")}},
    "data": {"properties": {
        "srcip": _leaf(),
        "pwd": _leaf(),
        "aws": {"properties": {"requestParameters": {"properties": {
            "masterUserPassword": _leaf(),
            "masterUsername": _leaf()}}}},
        "ms-graph": {"properties": {
            "verdict": _leaf(),
            "activationLockBypassCode": _leaf(),
            "deviceHealthAttestationState": {
                "type": "nested",
                "properties": {"attestationIdentityKey": _leaf()}},
        }},
    }},
}}}}

SAFE_AGG = {"by_agent": {"terms": {"field": "agent.name"}}}
SAFE_QUERY = {"term": {"data.srcip": "203.0.113.5"}}


def _run(coro):
    return asyncio.run(coro)


def _tool(fn):
    return getattr(fn, "__wrapped__", fn)


class _Capture:
    def __init__(self) -> None:
        self.bodies: list = []
        self.audits: list = []

    def post(self):
        async def _post(body, index_pattern=None):
            self.bodies.append(body)
            return {"hits": {"total": {"value": 0, "relation": "eq"}, "hits": []},
                    "aggregations": {}}
        return _post

    def audit(self):
        def _audit(tool_name, params, result_preview="", *, detail=None,
                   phase=None, op_id=None, record_metric=True):
            self.audits.append({"tool": tool_name, "params": params,
                                "detail": detail or {}})
        return _audit


@pytest.fixture
def indexer_calls(monkeypatch):
    """Stub both Indexer calls and record them."""
    cap = _Capture()

    async def _mapping(index_pattern=None):
        return MAPPING

    monkeypatch.setattr(indexer, "_wazuh_indexer_mapping", _mapping)
    monkeypatch.setattr(dsl_query, "_wazuh_indexer_post", cap.post())
    monkeypatch.setattr(dsl_query, "_audit_log", cap.audit())
    return cap


# unit: validate

@pytest.mark.parametrize("field", PROTECTED)
def test_every_protected_field_is_rejected_in_a_term(field):
    assert cf.validate({"query": {"term": {field: "guess"}}}, MAPPING)


@pytest.mark.parametrize("field", PROTECTED)
def test_every_protected_field_is_rejected_as_an_aggregation_field(field):
    assert cf.validate({"aggs": {"a": {"terms": {"field": field}}}}, MAPPING)


def test_terms_clause_rejected():
    assert cf.validate({"query": {"terms": {MASTER_PASSWORD: ["a"]}}}, MAPPING)


def test_exists_rejected():
    assert cf.validate({"query": {"exists": {"field": BYPASS_CODE}}}, MAPPING)


def test_bool_must_not_rejected():
    q = {"bool": {"must_not": [{"term": {MASTER_USER: "root"}}]}}
    assert cf.validate({"query": q}, MAPPING)


def test_nested_query_rejected():
    q = {"nested": {"path": "data.ms-graph.deviceHealthAttestationState",
                    "query": {"term": {ATTESTATION_KEY: "guess"}}}}
    assert cf.validate({"query": q}, MAPPING)


def test_query_string_embedded_prefix_rejected():
    q = {"query_string": {"query": f"{PWD}:guess", "default_field": "agent.name"}}
    assert cf.validate({"query": q}, MAPPING)


def test_query_string_declared_field_rejected():
    q = {"query_string": {"query": "x", "fields": [MASTER_PASSWORD]}}
    assert cf.validate({"query": q}, MAPPING)


def test_simple_query_string_field_rejected():
    q = {"simple_query_string": {"query": "x", "fields": [BYPASS_CODE]}}
    assert cf.validate({"query": q}, MAPPING)


def test_multi_match_field_rejected():
    q = {"multi_match": {"query": "x", "fields": [MASTER_USER]}}
    assert cf.validate({"query": q}, MAPPING)


def test_cardinality_aggregation_rejected():
    assert cf.validate({"aggs": {"a": {"cardinality": {"field": PWD}}}}, MAPPING)


def test_nested_aggregation_field_rejected():
    aggs = {"a": {"nested": {"path": "data.ms-graph.deviceHealthAttestationState"},
                  "aggs": {"b": {"terms": {"field": ATTESTATION_KEY}}}}}
    assert cf.validate({"aggs": aggs}, MAPPING)


def test_implicit_default_field_rejected():
    """No `fields`, no `default_field`: the index default set may name them."""
    problems = cf.validate({"query": {"query_string": {"query": "guess"}}}, MAPPING)
    assert problems
    assert "default_field" in " ".join(problems)


def test_wildcard_matching_protected_subtree_rejected():
    q = {"query_string": {"query": "x", "fields": ["data.ms-graph.*"]}}
    assert cf.validate({"query": q}, MAPPING)


def test_bare_wildcard_rejected():
    q = {"query_string": {"query": "x", "fields": ["*"]}}
    assert cf.validate({"query": q}, MAPPING)


def test_uninspectable_query_text_rejected():
    """Fail closed: an unterminated quote means the refs cannot be established."""
    q = {"query_string": {"query": f'{PWD}:"guess', "default_field": "agent.name"}}
    assert cf.validate({"query": q}, MAPPING)


def test_percolate_rejected():
    assert cf.validate({"query": {"percolate": {"field": "query"}}}, MAPPING)


@pytest.mark.parametrize("sort_clause", [
    [{"field": PWD}],
    [{PWD: "asc"}],
    [{PWD: {"order": "asc"}}],
])
def test_sort_on_protected_field_rejected(sort_clause):
    assert cf.validate({"sort": sort_clause, "aggs": SAFE_AGG}, MAPPING)


def test_non_credential_query_accepted():
    assert cf.validate({"query": SAFE_QUERY, "aggs": SAFE_AGG}, MAPPING) == []


def test_non_credential_wildcard_accepted():
    q = {"query_string": {"query": "x", "fields": ["agent.*"]}}
    assert cf.validate({"query": q}, MAPPING) == []


def test_explicit_safe_default_field_accepted():
    q = {"query_string": {"query": "x", "default_field": "agent.name"}}
    assert cf.validate({"query": q}, MAPPING) == []


def test_wildcard_rejected_when_mapping_unavailable():
    """Cannot enumerate the protected set, so a pattern cannot be proven safe."""
    q = {"query_string": {"query": "x", "fields": ["data.src*"]}}
    assert cf.validate({"query": q}, {"error": "Indexer API error: 503"})


def test_exact_non_credential_field_accepted_without_mapping():
    assert cf.validate({"query": {"term": {"agent.name": "h1"}}}, {"error": "503"}) == []


@pytest.mark.parametrize("field", PROTECTED)
def test_keyword_subfield_of_protected_field_rejected(field):
    """`<path>.keyword` is a second aggregation target, not the same name."""
    assert cf.validate({"aggs": {"a": {"terms": {"field": f"{field}.keyword"}}}}, MAPPING)
    assert cf.validate({"query": {"term": {f"{field}.keyword": "x"}}}, MAPPING)


def test_dotted_wildcard_under_protected_field_rejected():
    q = {"query_string": {"query": "x", "fields": [f"{PWD}.*"]}}
    assert cf.validate({"query": q}, MAPPING)


def test_unknown_clause_naming_a_protected_field_rejected():
    """Fail closed: a clause the walker does not model cannot be shown to be safe."""
    assert cf.validate({"query": {"some_future_clause": {PWD: "x"}}}, MAPPING)


def test_unknown_clause_without_protected_names_accepted():
    q = {"rank_feature": {"field": "agent.name", "boost": 1}}
    assert cf.validate({"query": q, "aggs": SAFE_AGG}, MAPPING) == []


# unit: no leakage

def test_error_names_the_field_and_never_the_guessed_value():
    guess = "S3cr3t-Guess-42"
    with pytest.raises(cf.CredentialFieldError) as exc:
        cf.validate_or_raise({"query": {"term": {PWD: guess}}}, MAPPING)
    message = str(exc.value)
    assert PWD in message
    assert guess not in message


def test_denied_fields_returns_names_only():
    guess = "S3cr3t-Guess-42"
    denied = cf.denied_fields({"query": {"term": {PWD: guess}}}, MAPPING)
    assert denied == [PWD]
    assert guess not in denied


# tool-boundary tests

def test_rejection_happens_before_the_indexer_post(indexer_calls):
    params = dsl_query.DslQueryInput(
        aggs={"a": {"terms": {"field": PWD}}}, index_pattern="wazuh-alerts-*")
    with pytest.raises(cf.CredentialFieldError):
        _run(_tool(dsl_query.wazuh_alert_dsl_query)(params))
    assert indexer_calls.bodies == []


def test_query_json_path_is_also_rejected(indexer_calls):
    params = dsl_query.DslQueryInput(
        query_json='{"size":0,"aggs":{"a":{"terms":{"field":"data.pwd"}}}}',
        index_pattern="wazuh-alerts-*")
    with pytest.raises(cf.CredentialFieldError):
        _run(_tool(dsl_query.wazuh_alert_dsl_query)(params))
    assert indexer_calls.bodies == []


def test_audit_records_field_and_reason_without_the_value(indexer_calls):
    guess = "S3cr3t-Guess-42"
    params = dsl_query.DslQueryInput(
        query={"term": {PWD: guess}}, aggs=SAFE_AGG,
        index_pattern="wazuh-alerts-*")
    with pytest.raises(cf.CredentialFieldError):
        _run(_tool(dsl_query.wazuh_alert_dsl_query)(params))
    rejection = [entry for entry in indexer_calls.audits
                 if entry["detail"].get("phase") == "rejected"]
    assert rejection, "rejection was not audited"
    detail = rejection[-1]["detail"]
    assert detail["reason"] == "credential_field"
    assert detail["fields"] == [PWD]
    assert guess not in str(rejection)


def test_non_credential_query_still_reaches_the_indexer(indexer_calls):
    params = dsl_query.DslQueryInput(
        query=SAFE_QUERY, aggs=SAFE_AGG, index_pattern="wazuh-alerts-*")
    _run(_tool(dsl_query.wazuh_alert_dsl_query)(params))
    assert indexer_calls.bodies, "safe query was blocked"
    assert indexer_calls.bodies[0]["aggs"] == SAFE_AGG


def test_rejection_does_not_depend_on_the_nested_validator(indexer_calls, monkeypatch):
    """The two responsibilities are separate: disabling one must not disable the other."""
    monkeypatch.setattr(dsl_query._nested, "validate",
                        lambda body, nm: dsl_query._nested.Check())
    params = dsl_query.DslQueryInput(
        aggs={"a": {"terms": {"field": PWD}}}, index_pattern="wazuh-alerts-*")
    with pytest.raises(cf.CredentialFieldError):
        _run(_tool(dsl_query.wazuh_alert_dsl_query)(params))
