#!/usr/bin/env python3
from __future__ import annotations
import asyncio
import json
import os
import sys

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import pytest

try:
    from mcp_server.wazuh import nested as p1

    P1_MODULE_PRESENT = True
except ImportError:
    p1 = None
    P1_MODULE_PRESENT = False

requires_p1 = pytest.mark.skipif(
    not P1_MODULE_PRESENT,
    reason="P1 not implemented: mcp_server/wazuh/nested.py is absent",
)

requires_schema_field = pytest.mark.skipif(
    not P1_MODULE_PRESENT,
    reason="P1 not implemented: blueteam_index_schema does not report nested_ancestry yet",
)

requires_dsl_guard = pytest.mark.skipif(
    not P1_MODULE_PRESENT,
    reason="P1 not implemented: wazuh_alert_dsl_query does not validate nested scope yet",
)


# fixtures

def _leaf(ftype: str = "keyword") -> dict:
    return {"type": ftype}


def _object(**children: dict) -> dict:
    return {"properties": children}


def _nested(**children: dict) -> dict:
    return {"type": "nested", "properties": children}


def _alerts_mapping() -> dict:
    """Minimal stand-in for one alert index: depth-2 nested, a plain object sibling,
    a nested sibling, and ordinary leaves."""
    return {
        "wazuh-alerts-4.x-2026.01.01": {
            "mappings": {
                "properties": {
                    "data": {
                        "properties": {
                            "srcip": _leaf(),
                            "ms-graph": {
                                "properties": {
                                    "verdict": _leaf(),
                                    "evidence": _nested(_comment=_leaf()),
                                    "actor": _object(
                                        ipAddress=_leaf(),
                                        userPrincipalName=_leaf(),
                                    ),
                                    "resources": _nested(
                                        resourceId=_leaf(),
                                        modifiedProperties=_nested(
                                            newValue=_leaf(),
                                            oldValue=_leaf(),
                                        ),
                                    ),
                                }
                            },
                        }
                    },
                    "rule": {"properties": {"id": _leaf(), "level": _leaf("long")}},
                }
            }
        }
    }


def _mapping_with_resources_flat() -> dict:
    """Same index family, but `resources` is a plain object: nested-ness disagrees
    with `_alerts_mapping()`."""
    return {
        "wazuh-alerts-4.x-2025.06.01": {
            "mappings": {
                "properties": {
                    "data": {
                        "properties": {
                            "srcip": _leaf(),
                            "ms-graph": {
                                "properties": {
                                    "verdict": _leaf(),
                                    "resources": _object(
                                        resourceId=_leaf(),
                                        modifiedProperties=_object(newValue=_leaf()),
                                    ),
                                }
                            },
                        }
                    }
                }
            }
        }
    }


@pytest.fixture
def nested_map():
    return p1.NestedMap.from_mapping_response(_alerts_mapping())


@pytest.fixture
def mixed_map():
    raw = {}
    raw.update(_alerts_mapping())
    raw.update(_mapping_with_resources_flat())
    return p1.NestedMap.from_mapping_response(raw)


@pytest.fixture
def nested_free_map():
    """A pattern with no nested container: no default field can be nested."""
    return p1.NestedMap.from_mapping_response(_mapping_with_resources_flat())


# ancestry / metadata

@requires_p1
def test_ancestry_depth_one(nested_map):
    """A leaf directly under a nested container carries that one container."""
    assert nested_map.ancestry("data.ms-graph.evidence._comment") == (
        "data.ms-graph.evidence",
    )


@requires_p1
def test_ancestry_depth_two_preserves_order(nested_map):
    """Outer before inner. A bare innermost path loses the wrapper the caller must also add."""
    assert nested_map.ancestry("data.ms-graph.resources.modifiedProperties.newValue") == (
        "data.ms-graph.resources",
        "data.ms-graph.resources.modifiedProperties",
    )


@requires_p1
def test_object_field_has_empty_ancestry(nested_map):
    """`actor` is an object, not nested. Its children must not be marked."""
    assert nested_map.ancestry("data.ms-graph.actor.ipAddress") == ()


@requires_p1
def test_plain_leaf_outside_ms_graph_has_empty_ancestry(nested_map):
    assert nested_map.ancestry("data.srcip") == ()
    assert nested_map.ancestry("rule.level") == ()


@requires_p1
def test_absent_field_ancestry_is_none(nested_map):
    """None means the map cannot say. It is not the same answer as ()."""
    assert nested_map.ancestry("data.ms-graph.doesNotExist") is None


@requires_p1
def test_containers_includes_both_nested_levels(nested_map):
    assert "data.ms-graph.resources" in nested_map.containers
    assert "data.ms-graph.resources.modifiedProperties" in nested_map.containers
    assert "data.ms-graph.actor" not in nested_map.containers


@requires_p1
def test_single_index_mapping_is_consistent(nested_map):
    assert nested_map.status == "consistent"


# query validation

@requires_p1
def test_query_missing_outer_wrapper_rejected(nested_map):
    """Unwrapped depth-1 leaf: the response would read as an empty bucket set."""
    q = {"term": {"data.ms-graph.evidence._comment": "phish"}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is False
    assert any("data.ms-graph.evidence" in problem for problem in check.problems)


@requires_p1
def test_query_missing_inner_wrapper_rejected(nested_map):
    """Outer wrapper present, inner missing. Names the inner path, not the outer."""
    q = {"nested": {"path": "data.ms-graph.resources", "query": {
        "term": {"data.ms-graph.resources.modifiedProperties.newValue": "Global Admin"}
    }}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is False
    assert any("data.ms-graph.resources.modifiedProperties" in problem
               for problem in check.problems)


@requires_p1
def test_query_wrong_nested_path_rejected(nested_map):
    """A wrapper of the right shape at the wrong level does not satisfy the ancestry."""
    q = {"nested": {"path": "data.ms-graph.evidence", "query": {
        "term": {"data.ms-graph.resources.resourceId": "abc"}
    }}}
    assert p1.validate_query(q, nested_map).ok is False


@requires_p1
def test_query_wrong_sibling_container_rejected(nested_map):
    q = {"nested": {"path": "data.ms-graph.actor", "query": {
        "term": {"data.ms-graph.resources.resourceId": "abc"}
    }}}
    assert p1.validate_query(q, nested_map).ok is False


@requires_p1
def test_query_depth_two_accepted(nested_map):
    """Correct at both levels."""
    q = {"nested": {"path": "data.ms-graph.resources", "query": {
        "nested": {"path": "data.ms-graph.resources.modifiedProperties", "query": {
            "term": {"data.ms-graph.resources.modifiedProperties.newValue": "Global Admin"}
        }}
    }}}
    assert p1.validate_query(q, nested_map).ok is True


@requires_p1
def test_non_nested_clause_untouched(nested_map):
    """A field with empty ancestry is never asked for a wrapper."""
    q = {"bool": {"must": [{"term": {"data.srcip": "203.0.113.5"}},
                           {"range": {"rule.level": {"gte": 10}}}]}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is True
    assert not check.problems


@requires_p1
def test_query_leaf_with_unknown_ancestry_is_not_rejected(nested_map):
    """Unknown mapping for the field warns; it must not produce a false rejection."""
    q = {"term": {"data.ms-graph.doesNotExist": "x"}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is True
    assert check.degraded is True


@requires_p1
def test_query_validation_is_pure(nested_map):
    """No mutation of caller-supplied DSL: the same dict is sent onward untouched."""
    q = {"nested": {"path": "data.ms-graph.evidence", "query": {
        "term": {"data.ms-graph.evidence._comment": "phish"}}}}
    before = repr(q)
    p1.validate_query(q, nested_map)
    assert repr(q) == before


# boolean composition
#
# A violation nested inside a bool clause is the easiest one to miss: the walker sees a
# clause name it does not special-case and skips the subtree. These pin every context.

@requires_p1
def test_bool_must_nested_violation_detected(nested_map):
    q = {"bool": {"must": [{"term": {"data.ms-graph.evidence._comment": "phish"}}]}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is False
    assert any("data.ms-graph.evidence" in p for p in check.problems)


@requires_p1
def test_bool_filter_nested_violation_detected(nested_map):
    q = {"bool": {"filter": [{"term": {"data.ms-graph.resources.resourceId": "abc"}}]}}
    assert p1.validate_query(q, nested_map).ok is False


@requires_p1
def test_bool_should_nested_violation_detected(nested_map):
    """Two bool levels deep, so a walker that only handles one level still fails this."""
    q = {"bool": {"must": [{"bool": {"should": [
        {"term": {"data.ms-graph.evidence._comment": "phish"}}]}}]}}
    assert p1.validate_query(q, nested_map).ok is False


@requires_p1
def test_bool_must_not_nested_violation_detected(nested_map):
    """Unwrapped in must_not matches nothing, so the exclusion silently does not apply."""
    q = {"bool": {"must_not": [{"term": {"data.ms-graph.evidence._comment": "benign"}}]}}
    assert p1.validate_query(q, nested_map).ok is False


@requires_p1
def test_nested_query_inside_bool_accepted(nested_map):
    """The wrapper arrives as a bool clause, not as the top-level query."""
    q = {"bool": {"must": [
        {"nested": {"path": "data.ms-graph.evidence", "query": {
            "term": {"data.ms-graph.evidence._comment": "phish"}}}}]}}
    assert p1.validate_query(q, nested_map).ok is True


@requires_p1
def test_bool_reports_every_violation_not_only_the_first(nested_map):
    q = {"bool": {"must": [
        {"term": {"data.ms-graph.evidence._comment": "phish"}},
        {"term": {"data.ms-graph.resources.resourceId": "abc"}},
    ]}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is False
    assert len(check.problems) >= 2


# wrapper clauses
#
# Each of these names fields or holds sub-queries without being a `bool` or `nested`.
# A walker that only understands those two silently skips the whole subtree.

@requires_p1
def test_multi_match_field_refs_detected(nested_map):
    q = {"multi_match": {"query": "x",
                         "fields": ["data.ms-graph.evidence._comment^3"]}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is False
    assert any("data.ms-graph.evidence" in p for p in check.problems)


@requires_p1
def test_query_string_fields_detected(nested_map):
    q = {"query_string": {"query": "x", "fields": ["data.ms-graph.evidence._comment"]}}
    assert p1.validate_query(q, nested_map).ok is False


@requires_p1
def test_query_string_default_field_detected(nested_map):
    q = {"query_string": {"query": "x",
                          "default_field": "data.ms-graph.resources.resourceId"}}
    assert p1.validate_query(q, nested_map).ok is False


@requires_p1
def test_simple_query_string_fields_detected(nested_map):
    q = {"simple_query_string": {"query": "x",
                                 "fields": ["data.ms-graph.evidence._comment"]}}
    assert p1.validate_query(q, nested_map).ok is False


@requires_p1
def test_constant_score_filter_descended(nested_map):
    q = {"constant_score": {"filter": {
        "term": {"data.ms-graph.evidence._comment": "phish"}}}}
    assert p1.validate_query(q, nested_map).ok is False


@requires_p1
def test_function_score_query_descended(nested_map):
    q = {"function_score": {"query": {
        "term": {"data.ms-graph.evidence._comment": "phish"}}, "boost": 2}}
    assert p1.validate_query(q, nested_map).ok is False


@requires_p1
def test_function_score_function_filter_descended(nested_map):
    q = {"function_score": {"functions": [
        {"filter": {"term": {"data.ms-graph.evidence._comment": "phish"}}}]}}
    assert p1.validate_query(q, nested_map).ok is False


@requires_p1
def test_dis_max_queries_descended(nested_map):
    q = {"dis_max": {"queries": [
        {"term": {"data.ms-graph.evidence._comment": "phish"}}]}}
    assert p1.validate_query(q, nested_map).ok is False


@requires_p1
def test_boosting_both_clauses_descended(nested_map):
    q = {"boosting": {
        "positive": {"term": {"data.ms-graph.evidence._comment": "phish"}},
        "negative": {"term": {"data.ms-graph.resources.resourceId": "r1"}}}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is False
    assert len(check.problems) == 2


@requires_p1
def test_wildcard_field_ref_degrades_without_rejecting(nested_map):
    """A pattern can cover a nested leaf and cannot be proven safe. Warn, do not guess."""
    q = {"query_string": {"query": "x", "default_field": "data.ms-graph.*"}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is True
    assert check.degraded is True
    assert check.as_payload()["evidence_reliability"] == "unverified"


@requires_p1
def test_nested_wrapper_inside_constant_score_accepted(nested_map):
    q = {"constant_score": {"filter": {"nested": {
        "path": "data.ms-graph.evidence",
        "query": {"term": {"data.ms-graph.evidence._comment": "phish"}}}}}}
    assert p1.validate_query(q, nested_map).ok is True


@requires_p1
def test_metadata_field_never_needs_a_wrapper(nested_map):
    """_id and friends live on every document, including nested ones."""
    check = p1.validate_query({"exists": {"field": "_id"}}, nested_map)
    assert check.ok is True
    assert check.degraded is False


# query string and exotic clauses
#
# A field prefix written into the query text is the easiest bypass: it never appears
# in `fields`, so a validator that only reads the declared list reports success.

@requires_p1
def test_query_string_embedded_field_ref_detected(nested_map):
    q = {"query_string": {"query": "data.ms-graph.evidence._comment:phish"}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is False
    assert any("data.ms-graph.evidence" in p for p in check.problems)


@requires_p1
def test_query_string_embedded_ref_accepted_inside_nested_wrapper(nested_map):
    q = {"nested": {"path": "data.ms-graph.evidence", "query": {
        "query_string": {"query": "data.ms-graph.evidence._comment:phish",
                         "default_field": "data.ms-graph.evidence._comment"}}}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is True
    assert check.status == "enforced"


@requires_p1
def test_query_string_quoted_colon_is_not_a_field_ref(nested_map):
    q = {"query_string": {"query": '"time: 12:30" AND data.srcip:203.0.113.5',
                          "default_field": "data.srcip"}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is True
    assert check.status == "enforced"


@requires_p1
def test_query_string_url_value_is_not_a_field_ref(nested_map):
    """`data.srcip:http://x` must not read `http` as a field name."""
    q = {"query_string": {"query": "data.srcip:http://example.invalid/x",
                          "default_field": "data.srcip"}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is True
    assert check.status == "enforced"


@requires_p1
def test_query_string_unterminated_quote_degrades(nested_map):
    q = {"query_string": {"query": 'data.ms-graph.evidence._comment:"phish'}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is True
    assert check.degraded is True
    assert check.reason == "unsupported_clause"


@requires_p1
def test_query_string_unbalanced_group_degrades(nested_map):
    q = {"query_string": {"query": "(data.ms-graph.evidence._comment:phish"}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is True
    assert check.reason == "unsupported_clause"


@requires_p1
def test_intervals_field_detected(nested_map):
    q = {"intervals": {"field": "data.ms-graph.evidence._comment", "intervals": []}}
    assert p1.validate_query(q, nested_map).ok is False


@requires_p1
def test_pinned_organic_descended(nested_map):
    q = {"pinned": {"organic": {
        "term": {"data.ms-graph.evidence._comment": "phish"}}}}
    assert p1.validate_query(q, nested_map).ok is False


@requires_p1
def test_more_like_this_fields_detected(nested_map):
    q = {"more_like_this": {"fields": ["data.ms-graph.evidence._comment"],
                            "like": ["free text"]}}
    assert p1.validate_query(q, nested_map).ok is False


@requires_p1
def test_more_like_this_doc_entry_degrades(nested_map):
    """A raw document names fields as keys; that cannot be resolved, so it degrades."""
    q = {"more_like_this": {"like": [{"doc": {"anything": 1}}]}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is True
    assert check.reason == "unsupported_clause"


@requires_p1
def test_percolate_degrades_as_unsupported(nested_map):
    q = {"percolate": {"field": "query", "document": {"a": 1}}}
    check = p1.validate_query(q, nested_map)
    assert check.ok is True
    assert check.status == "warned"
    assert check.reason == "unsupported_clause"


@requires_p1
def test_query_string_implicit_default_field_warns(nested_map):
    """No `fields`, no `default_field`: the clause falls back to index settings that
    may list nested leaves. It cannot be reported as validated."""
    check = p1.validate_query({"query_string": {"query": "phish"}}, nested_map)
    assert check.ok is True
    assert check.status == "warned"
    assert check.reason == "implicit_default_field"
    assert check.as_payload()["evidence_reliability"] == "unverified"


@requires_p1
def test_simple_query_string_implicit_default_field_warns(nested_map):
    check = p1.validate_query({"simple_query_string": {"query": "phish"}}, nested_map)
    assert check.status == "warned"
    assert check.reason == "implicit_default_field"


@requires_p1
def test_query_string_empty_fields_list_is_implicit(nested_map):
    check = p1.validate_query({"query_string": {"query": "phish", "fields": []}},
                              nested_map)
    assert check.reason == "implicit_default_field"


@requires_p1
def test_implicit_default_enforced_without_nested_containers(nested_free_map):
    """With no nested container in the pattern, no default field can be nested."""
    check = p1.validate_query({"query_string": {"query": "phish"}}, nested_free_map)
    assert check.ok is True
    assert check.status == "enforced"
    assert check.degraded is False


@requires_p1
def test_query_string_explicit_default_field_stays_enforced(nested_map):
    check = p1.validate_query(
        {"query_string": {"query": "phish", "default_field": "data.srcip"}},
        nested_map)
    assert check.status == "enforced"


@requires_p1
def test_implicit_default_does_not_mask_a_structural_violation(nested_map):
    """Degraded is not a way out: an unwrapped nested leaf still rejects."""
    check = p1.validate_query(
        {"query_string": {"query": "data.ms-graph.evidence._comment:phish"}},
        nested_map)
    assert check.ok is False
    assert check.status == "rejected"


# rejection error contract

@requires_p1
def test_rejection_error_is_value_error_subclass(nested_map):
    """Callers catch ValueError; the MCP boundary must not turn this into an internal error."""
    assert issubclass(p1.NestedValidationError, ValueError)


@requires_p1
def test_rejection_error_names_field_wrappers_and_reason(nested_map):
    """Actionable means the caller can fix the query from the message alone."""
    q = {"term": {"data.ms-graph.resources.modifiedProperties.newValue": "Global Admin"}}
    with pytest.raises(p1.NestedValidationError) as exc:
        p1.validate_query_or_raise(q, nested_map)
    message = str(exc.value)
    assert "data.ms-graph.resources.modifiedProperties.newValue" in message
    assert "data.ms-graph.resources" in message
    assert "data.ms-graph.resources.modifiedProperties" in message
    assert "nested" in message.lower()


# aggregation validation

@requires_p1
def test_agg_terms_inside_correct_nested_scope_accepted(nested_map):
    aggs = {"comment": {"nested": {"path": "data.ms-graph.evidence"}, "aggs": {
        "kinds": {"terms": {"field": "data.ms-graph.evidence._comment"}}}}}
    assert p1.validate_aggs(aggs, nested_map).ok is True


@requires_p1
def test_agg_field_outside_nested_scope_rejected(nested_map):
    """Terms on a nested leaf with no nested agg wrapper: zero buckets, no error."""
    aggs = {"kinds": {"terms": {"field": "data.ms-graph.evidence._comment"}}}
    assert p1.validate_aggs(aggs, nested_map).ok is False


@requires_p1
def test_agg_outer_field_inside_deeper_scope_rejected(nested_map):
    """A depth-1 leaf aggregated inside the depth-2 scope resolves against the wrong doc."""
    aggs = {"comment": {"nested": {"path": "data.ms-graph.evidence"}, "aggs": {
        "vals": {"terms": {"field": "data.ms-graph.resources.modifiedProperties.newValue"}}}}}
    assert p1.validate_aggs(aggs, nested_map).ok is False


@requires_p1
def test_reverse_nested_to_parent_accepted(nested_map):
    aggs = {"res": {"nested": {"path": "data.ms-graph.resources"}, "aggs": {
        "props": {"nested": {"path": "data.ms-graph.resources.modifiedProperties"}, "aggs": {
            "back": {"reverse_nested": {"path": "data.ms-graph.resources"}}}}}}}
    assert p1.validate_aggs(aggs, nested_map).ok is True


@requires_p1
def test_reverse_nested_to_non_ancestor_rejected(nested_map):
    """`evidence` is a sibling of `resources`, not an ancestor. A blind stack pop accepts it."""
    aggs = {"res": {"nested": {"path": "data.ms-graph.resources"}, "aggs": {
        "back": {"reverse_nested": {"path": "data.ms-graph.evidence"}}}}}
    assert p1.validate_aggs(aggs, nested_map).ok is False


@requires_p1
def test_reverse_nested_at_root_rejected(nested_map):
    aggs = {"back": {"reverse_nested": {}}}
    assert p1.validate_aggs(aggs, nested_map).ok is False


@requires_p1
def test_reverse_nested_to_root_then_outer_field_accepted(nested_map):
    """After returning to root, root-level fields are in scope again."""
    aggs = {"res": {"nested": {"path": "data.ms-graph.resources"}, "aggs": {
        "back": {"reverse_nested": {}, "aggs": {
            "agents": {"terms": {"field": "agent.name"}}}}}}}
    assert p1.validate_aggs(aggs, nested_map).ok is True


# fail-open path

@requires_p1
def test_mapping_unavailable_is_warned_not_rejected():
    """Mapping outage must not block the query, and must not look like a clean validation."""
    raw = {"error": "Indexer API error: 503"}
    nm = p1.NestedMap.from_mapping_response(raw)
    q = {"nested": {"path": "data.ms-graph.resources", "query": {
        "term": {"data.ms-graph.resources.resourceId": "abc"}}}}
    check = p1.validate(q, nm)
    assert check.ok is True
    assert check.degraded is True
    assert check.reason == "mapping_error"
    assert check.as_payload()["evidence_reliability"] == "unverified"


@requires_p1
def test_empty_mapping_is_unknown_not_clean():
    """An empty _mapping response means 'no indices matched'. It is not 'nothing is nested'."""
    nm = p1.NestedMap.from_mapping_response({})
    assert nm.status == "unknown"
    check = p1.validate_query({"term": {"data.srcip": "203.0.113.5"}}, nm)
    assert check.degraded is True
    assert check.reason == "mapping_empty"


@requires_p1
def test_missing_credentials_is_degraded():
    nm = p1.NestedMap.from_mapping_response(
        {"error": "WAZUH_INDEXER_URL and WAZUH_INDEXER_PASSWORD must be set."})
    assert nm.status == "unknown"
    assert p1.validate_query({"term": {"data.srcip": "x"}}, nm).degraded is True


@requires_p1
def test_mixed_mapping_warns_without_rejecting(mixed_map):
    """`resources` is nested in one index, a plain object in another. Rejecting either
    form breaks a legitimate query; silence hides a false negative."""
    assert mixed_map.status == "mixed"
    assert "data.ms-graph.resources" in mixed_map.divergence
    q = {"term": {"data.ms-graph.resources.resourceId": "abc"}}
    check = p1.validate_query(q, mixed_map)
    assert check.ok is True
    assert check.degraded is True
    assert check.reason == "mixed_mapping"


@requires_p1
def test_enforced_status_on_clean_validation(nested_map):
    """enforced + no problems + zero results is the only combination that supports a
    negative finding."""
    check = p1.validate_query({"term": {"data.srcip": "203.0.113.5"}}, nested_map)
    payload = check.as_payload()
    assert payload["status"] == "enforced"
    assert payload["evidence_reliability"] == "validated"
    assert payload["problems"] == []


# tool-surface integration

def _run(coro):
    return asyncio.run(coro)


def _patch_mapping(monkeypatch, raw):
    """Patch the mapping fetch wherever it was bound.

    `index_schema` imports the name directly, `dsl_query` reaches it through the module.
    Patching one leaves the other live and the test silently hits the network stub.
    """
    from mcp_server.wazuh import indexer

    async def _get(index_pattern=None):
        return raw

    monkeypatch.setattr(indexer, "_wazuh_indexer_mapping", _get)
    for module in ("mcp_server.tools.index_schema", "mcp_server.tools.dsl_query"):
        target = sys.modules.get(module)
        if target is not None and hasattr(target, "_wazuh_indexer_mapping"):
            monkeypatch.setattr(target, "_wazuh_indexer_mapping", _get)


@requires_schema_field
@requires_p1
def test_index_schema_reports_nested_ancestry(monkeypatch):
    """The discovery layer must carry the fact that decides the query shape."""
    from mcp_server.tools import index_schema

    _patch_mapping(monkeypatch, _alerts_mapping())
    params = index_schema.IndexSchemaInput(
        fields=["data.ms-graph.resources.modifiedProperties.newValue",
                "data.ms-graph.actor.ipAddress",
                "data.srcip"],
        response_format="json")
    out = json.loads(_run(index_schema.blueteam_index_schema(params)))
    by_field = {row["field"]: row for row in out["results"]}
    assert by_field["data.ms-graph.resources.modifiedProperties.newValue"]["nested_ancestry"] == [
        "data.ms-graph.resources", "data.ms-graph.resources.modifiedProperties"]
    assert by_field["data.ms-graph.actor.ipAddress"]["nested_ancestry"] == []
    assert by_field["data.srcip"]["nested_ancestry"] == []


@requires_schema_field
@requires_p1
def test_index_schema_does_not_call_nested_leaf_agg_safe(monkeypatch):
    """Today the explorer reports agg_safe: true for a nested leaf, which asserts that an
    aggregation will work when it returns zero buckets. agg_safe exists to prevent silent
    false negatives, so a nested leaf must not carry it."""
    from mcp_server.tools import index_schema

    _patch_mapping(monkeypatch, _alerts_mapping())
    params = index_schema.IndexSchemaInput(
        fields=["data.ms-graph.resources.modifiedProperties.newValue",
                "data.ms-graph.verdict"],
        response_format="json")
    out = json.loads(_run(index_schema.blueteam_index_schema(params)))
    by_field = {row["field"]: row for row in out["results"]}

    nested_leaf = by_field["data.ms-graph.resources.modifiedProperties.newValue"]
    assert nested_leaf["agg_safe"] is False
    assert nested_leaf["nested_scope_required"] is True
    # Not the same claim as "cannot be aggregated": it is aggregatable in context.
    assert nested_leaf["agg_safe_in_nested_scope"] is True

    plain_leaf = by_field["data.ms-graph.verdict"]
    assert plain_leaf["agg_safe"] is True
    assert "nested_scope_required" not in plain_leaf
    assert "agg_safe_in_nested_scope" not in plain_leaf


@requires_dsl_guard
@requires_p1
def test_structured_path_validated(monkeypatch):
    """`aggs` + `query` dict path reaches the guard."""
    from mcp_server.tools import dsl_query

    _patch_mapping(monkeypatch, _alerts_mapping())
    params = dsl_query.DslQueryInput(
        aggs={"kinds": {"terms": {"field": "data.ms-graph.evidence._comment"}}},
        index_pattern="wazuh-alerts-*")
    with pytest.raises(ValueError) as exc:
        _run(dsl_query.wazuh_alert_dsl_query(params))
    # Actionable at the boundary: the message must let the caller rebuild the query.
    assert "data.ms-graph.evidence._comment" in str(exc.value)
    assert "data.ms-graph.evidence" in str(exc.value)


@requires_dsl_guard
@requires_p1
def test_query_json_path_validated(monkeypatch):
    """The deprecated raw-string path must not be the bypass."""
    from mcp_server.tools import dsl_query

    _patch_mapping(monkeypatch, _alerts_mapping())
    params = dsl_query.DslQueryInput(
        query_json='{"size":0,"aggs":{"kinds":{"terms":'
                   '{"field":"data.ms-graph.evidence._comment"}}}}',
        index_pattern="wazuh-alerts-*")
    with pytest.raises(ValueError, match="data.ms-graph.evidence"):
        _run(dsl_query.wazuh_alert_dsl_query(params))


@requires_dsl_guard
@requires_p1
def test_degraded_warning_reaches_json_response(monkeypatch):
    """Mapping outage: query proceeds, payload carries the unverified marker."""
    from mcp_server.tools import dsl_query

    _patch_mapping(monkeypatch, {"error": "Indexer API error: 503"})

    async def _fake_post(body, index_pattern=None):
        return {"took": 1, "timed_out": False,
                "_shards": {"total": 1, "successful": 1, "failed": 0},
                "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []},
                "aggregations": {}}

    monkeypatch.setattr(dsl_query, "_wazuh_indexer_post", _fake_post)
    params = dsl_query.DslQueryInput(
        aggs={"agents": {"terms": {"field": "agent.name"}}},
        index_pattern="wazuh-alerts-*")
    out = json.loads(_run(dsl_query.wazuh_alert_dsl_query(params)))
    assert out["_nested_validation"]["status"] == "skipped"
    assert out["_nested_validation"]["evidence_reliability"] == "unverified"


@requires_dsl_guard
@requires_p1
def test_degraded_warning_reaches_markdown_response(monkeypatch):
    """Markdown returns aggregations only; the warning must be rendered explicitly or it is lost."""
    from mcp_server.tools import dsl_query

    _patch_mapping(monkeypatch, {"error": "Indexer API error: 503"})

    async def _fake_post(body, index_pattern=None):
        return {"took": 1, "_shards": {"total": 1, "successful": 1, "failed": 0},
                "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []},
                "aggregations": {}}

    monkeypatch.setattr(dsl_query, "_wazuh_indexer_post", _fake_post)
    params = dsl_query.DslQueryInput(
        aggs={"agents": {"terms": {"field": "agent.name"}}},
        index_pattern="wazuh-alerts-*", response_format="markdown")
    out = _run(dsl_query.wazuh_alert_dsl_query(params))
    assert "nested validation" in out.lower()


@requires_dsl_guard
@requires_p1
def test_degraded_warning_reaches_toon_response(monkeypatch):
    """TOON is a third serializer; the marker must be in the document, not the banner."""
    from mcp_server.tools import dsl_query

    _patch_mapping(monkeypatch, {"error": "Indexer API error: 503"})

    async def _fake_post(body, index_pattern=None):
        return {"took": 1, "_shards": {"total": 1, "successful": 1, "failed": 0},
                "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []},
                "aggregations": {}}

    monkeypatch.setattr(dsl_query, "_wazuh_indexer_post", _fake_post)
    params = dsl_query.DslQueryInput(
        aggs={"agents": {"terms": {"field": "agent.name"}}},
        index_pattern="wazuh-alerts-*", response_format="toon")
    out = _run(dsl_query.wazuh_alert_dsl_query(params))
    assert "nested_validation" in out
    assert "unverified" in out


# back-compat

def test_flatten_props_third_argument_still_valid():
    """Existing positional callers must keep working when the fourth parameter is added."""
    from mcp_server.wazuh.indexer import _flatten_props

    out = {}
    _flatten_props("", _alerts_mapping()["wazuh-alerts-4.x-2026.01.01"]["mappings"]["properties"], out)
    assert "data.ms-graph.resources.modifiedProperties.newValue" in out
    assert "data.srcip" in out
