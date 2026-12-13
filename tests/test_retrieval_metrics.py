#!/usr/bin/env python3
"""Tests for core/retrieval_metrics.py, the shared precision/recall/MRR module.

Expected values are computed by hand per case, not captured from a run, so a wrong
metric fails here instead of being frozen as the baseline. Coverage: the two precision
denominators and where they diverge, single-label queries (recall 1.0 beside precision
1/k), multi-label queries, duplicate ids inside the top k, empty label sets, empty
retrieved lists, k below 1, and the counts ``evaluate`` reports beside its means.
"""

from __future__ import annotations
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import pytest
from mcp_server.core import retrieval_metrics as rm

# The worked example from the design note: three labelled documents, two retrieved.
RETRIEVED = ["doc_10", "doc_2", "doc_8", "doc_5", "doc_1"]
RELEVANT = {"doc_2", "doc_1", "doc_99"}


def test_recall_counts_labelled_documents_found():
    assert rm.recall_at_k(RETRIEVED, RELEVANT, 3) == pytest.approx(1 / 3)
    assert rm.recall_at_k(RETRIEVED, RELEVANT, 5) == pytest.approx(2 / 3)


def test_single_label_query_still_has_a_precision():
    """One label, correct at rank 1: recall is 1.0 and precision is 1/k. Both are
    real numbers and neither substitutes for the other."""
    retrieved = ["a", "x", "y", "z", "w"]
    assert rm.recall_at_k(retrieved, {"a"}, 5) == 1.0
    assert rm.precision_at_k(retrieved, {"a"}, 5) == pytest.approx(0.2)
    assert rm.precision_at_k(retrieved, {"a"}, 1) == 1.0


def test_multi_label_precision_over_k():
    retrieved = ["a", "x", "b"]
    relevant = {"a", "b", "q"}
    assert rm.precision_at_k(retrieved, relevant, 3) == pytest.approx(2 / 3)
    assert rm.recall_at_k(retrieved, relevant, 3) == pytest.approx(2 / 3)
    assert rm.recall_at_k(retrieved, relevant, 10) == pytest.approx(2 / 3)


def test_duplicate_ids_are_not_counted_twice():
    assert rm.precision_at_k(["a", "a", "a"], {"a"}, 3) == pytest.approx(1 / 3)
    assert rm.recall_at_k(["a", "a", "a"], {"a"}, 3) == 1.0
    assert rm.mrr_at_k(["a", "a"], {"a"}, 2) == 1.0


def test_duplicate_labels_do_not_inflate_the_denominator():
    """A label listed twice is one document. Counting it twice would score a perfect
    retriever below 1.0."""
    assert rm.recall_at_k(["a"], ["a", "a"], 1) == 1.0
    assert rm.recall_at_k(["a", "b"], ["a", "a", "b", "b"], 2) == 1.0
    assert rm.precision_at_k(["a"], ["a", "a"], 3) == pytest.approx(1 / 3)


def test_precision_at_k_returned_accepts_a_generator():
    """One-shot input is consumed once: the denominator and the hit count read the same
    materialised list. Reading it twice scored a generator 0.0."""
    assert rm.precision_at_k_returned((i for i in ["a", "b"]), {"a"}, 5) == pytest.approx(0.5)
    assert rm.precision_at_k_returned((i for i in ["a"]), (l for l in ["a"]), 5) == 1.0


def test_evaluate_accepts_generator_retrieved_ids():
    got = rm.evaluate([{"retrieved": (i for i in ["a", "b"]), "relevant": {"a"}}],
                      ks=(1, 2))
    assert got["recall@1"] == 1.0
    assert got["recall@2"] == 1.0
    assert got["precision@2"] == pytest.approx(0.5)
    assert got["mrr@2"] == 1.0


def test_evaluate_accepts_generator_labels():
    got = rm.evaluate([{"retrieved": ["b", "a"],
                        "relevant": (l for l in ["a", "c"])}], ks=(1, 2))
    assert got["n_scored"] == 1
    assert got["recall@2"] == pytest.approx(0.5)
    assert got["precision@2"] == pytest.approx(0.5)
    assert got["mrr@2"] == pytest.approx(0.5)


def test_evaluate_accepts_generators_for_both_fields():
    rows = ({"retrieved": (i for i in ids), "relevant": (l for l in rels)}
            for ids, rels in ((["a", "b"], ["a"]), (["c"], ["c", "d"])))
    got = rm.evaluate(rows, ks=(1, 2))
    assert got["n_scored"] == 2
    assert got["recall@1"] == pytest.approx((1.0 + 0.5) / 2)
    assert got["recall@2"] == pytest.approx((1.0 + 0.5) / 2)
    assert got["precision@2"] == pytest.approx(0.5)
    assert got["mrr@2"] == pytest.approx(1.0)


def test_short_list_separates_the_two_denominators():
    """One document returned when five were asked for. Conventional precision reads
    0.2, the returned-length variant reads 1.0, and the difference is the point."""
    assert rm.precision_at_k(["a"], {"a"}, 5) == pytest.approx(0.2)
    assert rm.precision_at_k_returned(["a"], {"a"}, 5) == 1.0


def test_the_two_denominators_agree_on_a_full_list():
    for k in (1, 3, 5):
        assert rm.precision_at_k(RETRIEVED, RELEVANT, k) == pytest.approx(
            rm.precision_at_k_returned(RETRIEVED, RELEVANT, k))


def test_empty_retrieved_list_is_zero_not_a_division_error():
    assert rm.precision_at_k_returned([], {"a"}, 5) == 0.0
    assert rm.precision_at_k([], {"a"}, 5) == 0.0
    assert rm.recall_at_k([], {"a"}, 5) == 0.0
    assert rm.mrr_at_k([], {"a"}, 5) == 0.0


def test_empty_label_set_scores_zero_everywhere():
    assert rm.recall_at_k(RETRIEVED, [], 5) == 0.0
    assert rm.precision_at_k(RETRIEVED, [], 5) == 0.0
    assert rm.precision_at_k_returned(RETRIEVED, [], 5) == 0.0
    assert rm.mrr_at_k(RETRIEVED, [], 5) == 0.0


@pytest.mark.parametrize("k", [0, -1])
def test_k_below_one_raises(k: int):
    for metric in (rm.recall_at_k, rm.precision_at_k, rm.precision_at_k_returned,
                   rm.mrr_at_k):
        with pytest.raises(ValueError):
            metric(RETRIEVED, RELEVANT, k)


def test_mrr_takes_the_first_relevant_rank():
    assert rm.mrr_at_k(["x", "a", "b"], {"a", "b"}, 3) == 0.5
    assert rm.mrr_at_k(["x", "y"], {"a"}, 2) == 0.0
    assert rm.mrr_at_k(["x", "y", "a"], {"a"}, 2) == 0.0


def test_recall_never_decreases_with_k():
    scores = [rm.recall_at_k(RETRIEVED, RELEVANT, k) for k in (1, 3, 5, 10)]
    assert scores == sorted(scores)


def test_evaluate_reports_counts_beside_the_means():
    rows = [
        {"id": "hit", "retrieved": ["a", "b"], "relevant": {"a"}},
        {"id": "miss", "retrieved": ["b", "c"], "relevant": {"a"}},
        {"id": "short", "retrieved": ["a"], "relevant": {"a", "b"}},
        {"id": "unlabelled", "retrieved": ["a"], "relevant": set()},
    ]
    got = rm.evaluate(rows, ks=(1, 2))
    assert got["n_scored"] == 3
    assert got["n_skipped_empty"] == 1
    assert got["n_short_list"] == 1
    assert got["n_short_list@1"] == 0
    assert got["n_short_list@2"] == 1
    assert got["recall@1"] == pytest.approx((1.0 + 0.0 + 0.5) / 3)
    assert got["recall@2"] == pytest.approx((1.0 + 0.0 + 0.5) / 3)
    assert got["precision@2"] == pytest.approx((0.5 + 0.0 + 0.5) / 3)
    assert got["precision_returned@2"] == pytest.approx((0.5 + 0.0 + 1.0) / 3)
    assert got["mrr@2"] == pytest.approx((1.0 + 0.0 + 1.0) / 3)


def test_short_list_is_counted_per_cutoff():
    """One row returns two documents. It is short at k=3 but not at k=2, and the flat
    n_short_list field reports the largest cutoff only."""
    got = rm.evaluate([{"retrieved": ["a", "b"], "relevant": {"a"}}], ks=(1, 2, 3))
    assert got["n_short_list@1"] == 0
    assert got["n_short_list@2"] == 0
    assert got["n_short_list@3"] == 1
    assert got["n_short_list"] == 1


def test_evaluate_over_no_labelled_rows_returns_counts_that_say_so():
    got = rm.evaluate([{"retrieved": ["a"], "relevant": []}], ks=(1,))
    assert got["n_scored"] == 0
    assert got["n_skipped_empty"] == 1
    assert got["recall@1"] == 0.0
    assert got["mrr@1"] == 0.0


def test_evaluate_accepts_an_iterator_of_rows():
    rows = ({"retrieved": ["a"], "relevant": {"a"}} for _ in range(2))
    assert rm.evaluate(rows, ks=(1,))["n_scored"] == 2


def test_evaluate_rejects_an_empty_cutoff_list():
    with pytest.raises(ValueError):
        rm.evaluate([{"retrieved": ["a"], "relevant": {"a"}}], ks=())
