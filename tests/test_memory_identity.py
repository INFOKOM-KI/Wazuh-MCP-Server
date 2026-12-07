#!/usr/bin/env python3
"""Fingerprint and identity derivation in core/memory_engine.py.

Pure functions, no store: these are the decisions everything else depends on. The
load-bearing cases are the ones that silently break correctness when wrong: a
privileged parameter leaking into a key, case folding a case-sensitive query, two
different evidence sets collapsing to one manifest, and a re-capture reusing an
earlier snapshot id.
"""
from __future__ import annotations
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import pytest

from mcp_server.core import memory_engine as engine

PARTITION = engine.security_partition("principal-hash", "default", "test-namespace", "read")
POLICY = engine.policy_fingerprint(policy="full", layer_flags=[True] * 6,
                                   reveal_identities=False, salt_hash="salt",
                                   owned_domains_hash="owned")
LOCATOR = {"source": "wazuh-indexer", "data_namespace": "test-namespace",
           "index_name": "wazuh-alerts-2026.11.29", "doc_id": "abc123",
           "doc_timestamp": "2026-11-29T10:00:00Z", "doc_sha256": "a" * 64}


# Parameter canonicalization

def test_control_and_privileged_params_never_enter_a_key():
    params = {"query": "keep-me", "refresh": True, "bypass_character_limit": True,
              "bypass_redaction": True, "forensic_token": "secret",
              "redaction_policy": "raw", "reveal_owned": True,
              "reveal_identities": True, "forensic_full_output": True}

    assert engine.canonical_params(params) == {"query": "keep-me"}


def test_ip_fields_are_compressed_and_hosts_case_folded():
    params = {"srcip": "2001:0db8:0000:0000:0000:0000:0000:0001", "dstip": "10.1.2.3",
              "Domain": "ignore", "domain": "Evil-C2.Example.NET.", "host": "WEB-01"}

    out = engine.canonical_params(params)

    assert out["srcip"] == "2001:db8::1"
    assert out["dstip"] == "10.1.2.3"
    # Leading zeros are not a valid IPv4 form; ipaddress refuses it, so the value
    # stays exactly as the caller wrote it rather than being guessed into shape.
    assert engine.canonical_params({"dstip": "010.001.2.3"})["dstip"] == "010.001.2.3"
    assert out["domain"] == "evil-c2.example.net"
    assert out["host"] == "web-01"
    assert out["Domain"] == "ignore"  # not a declared field, left exactly as given


def test_everything_else_is_byte_exact():
    params = {"query": "SELECT * FROM x WHERE Name = 'A'", "rule": "5710",
              "filter": "data.User == 'AULI'", "title": "Ünïcode Query"}

    assert engine.canonical_params(params) == params


def test_absent_none_and_empty_are_three_different_requests():
    key_of = lambda params: engine.request_key(  # noqa: E731
        security_partition=PARTITION, policy_fingerprint=POLICY, tool_name="probe",
        required_permission="read", render_class="structured", params=params)

    keys = {key_of({}), key_of({"agent": None}), key_of({"agent": ""})}
    assert len(keys) == 3


def test_an_unparsable_ip_is_kept_verbatim():
    assert engine.canonical_params({"srcip": "not-an-ip"})["srcip"] == "not-an-ip"
    assert engine.canonical_params({"srcip": None})["srcip"] is None


# Privileged reveal detection

@pytest.mark.parametrize("params,reason", [
    ({"bypass_redaction": True}, "bypass_redaction"),
    ({"forensic_full_output": True}, "forensic_full_output"),
    ({"forensic_token": "abc"}, "forensic_token"),
    ({"redaction_policy": "raw"}, "redaction_policy=raw"),
    ({"reveal_owned": True}, "reveal_owned"),
    ({"reveal_identities": True}, "reveal_identities"),
    ({"bypass_redaction": False, "forensic_token": "  "}, None),
    ({"redaction_policy": ""}, None),
    ({}, None),
    (None, None),
])
def test_privileged_reveal_modes_are_recognised(params, reason):
    assert engine.privileged_reason(params) == reason


# Security partition and request key

def test_security_partition_separates_every_dimension():
    base = ("p", "t", "n", "read")
    variants = [("p2", "t", "n", "read"), ("p", "t2", "n", "read"),
                ("p", "t", "n2", "read"), ("p", "t", "n", "report")]
    rolling = {engine.security_partition(*base)}
    for variant in variants:
        rolling.add(engine.security_partition(*variant))
    assert len(rolling) == 5


def test_security_partition_refuses_an_empty_dimension():
    with pytest.raises(engine.MemoryEngineError):
        engine.security_partition("p", "t", "", "read")


def _key(**overrides):
    kwargs = dict(security_partition=PARTITION, policy_fingerprint=POLICY,
                  tool_name="probe", required_permission="read",
                  render_class="structured", params={"srcip": "10.0.0.1"},
                  window=("2026-11-28T00:00:00Z", "2026-11-29T00:00:00Z"),
                  env_dims={"index_pattern": "wazuh-alerts-*"})
    kwargs.update(overrides)
    return engine.request_key(**kwargs)


def test_request_key_is_stable_across_parameter_order():
    first = _key(params={"srcip": "10.0.0.1", "agent": "web-01"})
    second = _key(params={"agent": "web-01", "srcip": "10.0.0.1"})
    assert first == second


def test_render_class_separates_structured_from_markdown():
    assert _key(render_class="structured") != _key(render_class="markdown")
    with pytest.raises(engine.MemoryEngineError):
        _key(render_class="json")


def test_window_env_dims_and_policy_change_the_key():
    assert _key() != _key(window=("2026-11-28T00:00:01Z", "2026-11-29T00:00:00Z"))
    assert _key() != _key(env_dims={"index_pattern": "other-*"})
    other_policy = engine.policy_fingerprint(policy="protect_victim",
                                             layer_flags=[True] * 6,
                                             reveal_identities=False,
                                             salt_hash="salt", owned_domains_hash="owned")
    assert _key() != _key(policy_fingerprint=other_policy)


# Evidence manifest

def test_manifest_is_order_invariant():
    second = dict(LOCATOR, doc_id="def456", doc_sha256="b" * 64)

    assert (engine.evidence_manifest([LOCATOR, second])
            == engine.evidence_manifest([second, LOCATOR]))


def test_manifest_binds_content_not_just_the_locator():
    same_locator_new_content = dict(LOCATOR, doc_sha256="c" * 64)

    first, state_a = engine.evidence_manifest([LOCATOR])
    second, state_b = engine.evidence_manifest([same_locator_new_content])
    assert state_a == state_b == "complete"
    assert first != second


def test_manifest_distinguishes_an_unknown_set_from_an_empty_one():
    assert engine.evidence_manifest(None) == ("", "unknown")
    empty_hash, empty_state = engine.evidence_manifest([])
    assert empty_state == "empty"
    assert empty_hash and empty_hash != ""


@pytest.mark.parametrize("missing", ["source", "data_namespace", "index_name",
                                     "doc_id", "doc_timestamp", "doc_sha256"])
def test_a_locator_missing_a_field_yields_unknown(missing):
    locator = dict(LOCATOR)
    locator.pop(missing)
    assert engine.evidence_manifest([locator]) == ("", "unknown")


def test_duplicate_locators_are_preserved_not_normalized():
    once, _ = engine.evidence_manifest([LOCATOR])
    twice, _ = engine.evidence_manifest([LOCATOR, LOCATOR])
    assert once != twice


# Identity derivation

def test_payload_identity_is_content_addressed():
    first = engine.derive_payload_id(PARTITION, "probe", '{"a":1}')
    assert first == engine.derive_payload_id(PARTITION, "probe", '{"a":1}')
    assert first != engine.derive_payload_id(PARTITION, "probe", '{"a":2}')
    assert first != engine.derive_payload_id(PARTITION, "other", '{"a":1}')


def test_snapshot_identity_changes_with_the_capture_generation():
    payload_id = engine.derive_payload_id(PARTITION, "probe", "{}")
    kwargs = dict(memo_key="k" * 64, payload_id=payload_id,
                  evidence_manifest_hash="m" * 64, policy_fingerprint=POLICY,
                  window_start="2026-11-28T00:00:00Z", window_end="2026-11-29T00:00:00Z",
                  cursor_hash="", records_total=3)

    first = engine.derive_snapshot_id(capture_gen=1, **kwargs)
    again = engine.derive_snapshot_id(capture_gen=1, **kwargs)
    later = engine.derive_snapshot_id(capture_gen=2, **kwargs)

    assert first == again
    assert first != later
    assert engine.derive_memref(first) != engine.derive_memref(later)


def test_memref_is_opaque_stable_and_prefixed():
    snapshot_id = "f" * 64
    memref = engine.derive_memref(snapshot_id)

    assert memref.startswith("mem:")
    assert len(memref) == 4 + 26
    assert memref == engine.derive_memref(snapshot_id)
    assert set(memref[4:]) <= set("abcdefghijklmnopqrstuvwxyz234567")


def test_snapshot_identity_refuses_a_missing_generation():
    with pytest.raises(engine.MemoryEngineError):
        engine.derive_snapshot_id(capture_gen=0, memo_key="k", payload_id="p",
                                  evidence_manifest_hash="m",
                                  policy_fingerprint=POLICY)
