#!/usr/bin/env python3
"""Cross-subject leak detector used by tests/bench_memory_recall.py.

The detector is checked against an owner map built from the whole store after the
replay, so the order subjects are visited in cannot decide the verdict. Both directions
are covered: a unit owned by a subject visited later, and one owned by a subject visited
earlier, must each be reported.
"""
from __future__ import annotations
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

from tests import bench_memory_recall as bench

OWNER = {"u1": "srcip:1", "u2": "srcip:2"}


def test_clean_envelopes_report_nothing():
    envelopes = [{"subject": "srcip:1", "unit_ids": ["u1"]},
                 {"subject": "srcip:2", "unit_ids": ["u2"]}]
    assert bench.cross_subject_leaks(envelopes, OWNER) == []


def test_foreign_unit_owned_by_a_later_subject_is_detected():
    """srcip:1 is replayed first and shown a unit that belongs to srcip:2, whose rows are
    recorded afterwards. The old incremental check could not see this one."""
    envelopes = [{"subject": "srcip:1", "unit_ids": ["u1", "u2"]},
                 {"subject": "srcip:2", "unit_ids": ["u2"]}]
    assert bench.cross_subject_leaks(envelopes, OWNER) == [
        {"subject": "srcip:1", "unit_id": "u2", "owner": "srcip:2"}]


def test_foreign_unit_owned_by_an_earlier_subject_is_detected():
    envelopes = [{"subject": "srcip:1", "unit_ids": ["u1"]},
                 {"subject": "srcip:2", "unit_ids": ["u1", "u2"]}]
    assert bench.cross_subject_leaks(envelopes, OWNER) == [
        {"subject": "srcip:2", "unit_id": "u1", "owner": "srcip:1"}]


def test_replay_order_does_not_change_the_verdict():
    first = {"subject": "srcip:1", "unit_ids": ["u1", "u2"]}
    second = {"subject": "srcip:2", "unit_ids": ["u2"]}
    assert (bench.cross_subject_leaks([first, second], OWNER)
            == bench.cross_subject_leaks([second, first], OWNER))


def test_unit_id_with_no_owner_counts_as_a_leak():
    envelopes = [{"subject": "srcip:1", "unit_ids": ["u1", "ghost"]}]
    assert bench.cross_subject_leaks(envelopes, OWNER) == [
        {"subject": "srcip:1", "unit_id": "ghost", "owner": None}]
