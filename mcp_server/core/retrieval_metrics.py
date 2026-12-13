#!/usr/bin/env python3
"""
© NAuliajati - TangerangKota-CSIRT
Retrieval-quality metrics shared by the tool-routing, RAG and memory harnesses.

Quality only. Nothing here times anything; the harnesses report p50/p95 latency
separately, so a scoring change and a speed change cannot arrive as one number.

Relevance is read from explicit fixture labels. No score threshold converts a rank into
a label: a model that scores a labelled hit low still scores it as a hit.

Two precision denominators, and they are not interchangeable:

  precision_at_k           hits / k. Conventional, and what EVAL_PLAN_RAG_PHASE1_3.md
                           section 3.2 names.
  precision_at_k_returned  hits / min(k, len(retrieved)). Does not punish a retriever
                           for a corpus smaller than k.

They differ only on a short list. ``evaluate`` reports both and counts those queries in
``n_short_list``, so the difference stays visible rather than silently redefining a
score. Single-label queries are scored by both: recall@5 = 1.0 beside precision@5 = 0.2
is the normal case, not a degenerate one.

Each argument is consumed exactly once. ``retrieved`` and ``relevant`` may be generators,
and a metric that walked them twice would score zero on the second pass.

Pure stdlib, no model, no network, no config.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence


def _dedupe(ids: Iterable[Any]) -> list[Any]:
    """Order-preserving dedupe. A repeated id inside the top k would otherwise count
    as two relevant hits."""
    seen: set[Any] = set()
    out: list[Any] = []
    for doc_id in ids:
        if doc_id not in seen:
            seen.add(doc_id)
            out.append(doc_id)
    return out


def _check_k(k: int) -> None:
    if k < 1:
        raise ValueError(f"k must be >= 1, got {k}")


def _hits(docs: list[Any], relevant: set[Any], k: int) -> int:
    return sum(1 for doc_id in docs[:k] if doc_id in relevant)


def _recall(docs: list[Any], relevant: set[Any], k: int) -> float:
    return _hits(docs, relevant, k) / len(relevant) if relevant else 0.0


def _precision(docs: list[Any], relevant: set[Any], k: int) -> float:
    return _hits(docs, relevant, k) / k


def _precision_returned(docs: list[Any], relevant: set[Any], k: int) -> float:
    filled = min(k, len(docs))
    return _hits(docs, relevant, k) / filled if filled else 0.0


def _mrr(docs: list[Any], relevant: set[Any], k: int) -> float:
    for rank, doc_id in enumerate(docs[:k], 1):
        if doc_id in relevant:
            return 1.0 / rank
    return 0.0


def _mean(values: list[float]) -> float:
    return sum(values) / len(values) if values else 0.0


# Public wrappers. Each normalises its two arguments once, then hands the prepared pair
# to the body above, so the formula exists in one place and a one-shot iterable is safe.

def recall_at_k(retrieved: Iterable[Any], relevant: Iterable[Any], k: int) -> float:
    """Share of the labelled documents that appear in the top k.

    An empty label set has no defined denominator and returns 0.0. A mean over queries
    must exclude and count those cases rather than average them in; ``evaluate`` does.
    """
    _check_k(k)
    return _recall(_dedupe(retrieved), set(relevant), k)


def precision_at_k(retrieved: Iterable[Any], relevant: Iterable[Any], k: int) -> float:
    """Relevant share of the first k slots, ``hits / k``.

    A retriever that returns three documents when asked for ten and gets all three
    right scores 0.3 here, because the seven empty slots are misses.
    """
    _check_k(k)
    return _precision(_dedupe(retrieved), set(relevant), k)


def precision_at_k_returned(retrieved: Iterable[Any], relevant: Iterable[Any],
                            k: int) -> float:
    """``hits / min(k, len(retrieved))``: the same score, over the slots the retriever
    actually filled. Use this when the corpus can be smaller than k; report it beside
    the conventional figure, never in place of it.
    """
    _check_k(k)
    return _precision_returned(_dedupe(retrieved), set(relevant), k)


def mrr_at_k(retrieved: Iterable[Any], relevant: Iterable[Any], k: int) -> float:
    """``1 / rank`` of the first relevant document inside the top k, else 0.0."""
    _check_k(k)
    return _mrr(_dedupe(retrieved), set(relevant), k)


def evaluate(rows: Iterable[Mapping[str, Any]],
             ks: Sequence[int] = (1, 3, 10)) -> dict:
    """Mean of each metric over the labelled rows, with the counts that qualify it.

    Each row needs ``retrieved`` (ids in rank order) and ``relevant`` (labelled ids);
    every other key is ignored. Both fields may be generators: the row is normalised
    once here, then every metric and every cutoff reads that one copy. A row whose label
    set is empty is skipped and counted in ``n_skipped_empty``.

    ``n_short_list@k`` counts scored rows whose retrieved list is shorter than ``k``, the
    population where ``precision@k`` and ``precision_returned@k`` disagree. ``n_short_list``
    is the same count at the largest cutoff, kept so existing readers keep working; read
    the per-cutoff field when more than one ``k`` is requested.

    ``n_scored == 0`` returns zeros. Read the count before the number: a zero mean over
    no queries is an empty run, not a retriever that found nothing.

    The means are macro-averaged: one score per labelled query, so a query with four
    labels weighs the same as a query with one.
    """
    ks = list(ks)
    if not ks:
        raise ValueError("ks must list at least one cutoff")
    for k in ks:
        _check_k(k)
    top = max(ks)

    prepared: list[tuple[list[Any], set[Any]]] = []
    skipped = 0
    for row in rows:
        relevant = set(row.get("relevant") or ())
        if not relevant:
            skipped += 1
            continue
        prepared.append((_dedupe(row.get("retrieved") or ()), relevant))

    out: dict = {
        "ks": ks,
        "n_scored": len(prepared),
        "n_skipped_empty": skipped,
        "n_short_list": sum(1 for docs, _ in prepared if len(docs) < top),
    }
    for k in ks:
        out[f"n_short_list@{k}"] = sum(1 for docs, _ in prepared if len(docs) < k)
        out[f"recall@{k}"] = _mean([_recall(docs, rel, k) for docs, rel in prepared])
        out[f"precision@{k}"] = _mean([_precision(docs, rel, k) for docs, rel in prepared])
        out[f"precision_returned@{k}"] = _mean(
            [_precision_returned(docs, rel, k) for docs, rel in prepared])
    out[f"mrr@{top}"] = _mean([_mrr(docs, rel, top) for docs, rel in prepared])
    return out
