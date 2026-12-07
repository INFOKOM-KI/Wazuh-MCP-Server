#!/usr/bin/env python3
"""Character measurement for the L3 context digest.

Characters, not tokens. No tokenizer is installed, no provider usage is reachable
from this process, and `chars / 4` is not a token count. This harness answers one
narrow question: how many characters of analysis context does a digest carry,
compared with the same analyses' stored bodies.

Run: python3 tests/bench_l3_digest.py
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import asyncio
import json
import pathlib
import statistics
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from mcp_server.core import memory_engine

ANALYSES = 25
BODY_CHARS = 1400          # a representative stored body per analysis


def _hit(index: int, claim_class: str) -> dict:
    return {
        "analysis_id": f"{index:040x}",
        "analysis_type": "triage",
        "claim_class": claim_class,
        "subject": f"srcip:203.0.113.{index}",
        "verdict": "suspicious",
        "confidence": 0.4 + (index % 5) / 10,
        "freshness_state": "settled_after_configured_lag",
        "assessment_status": "complete",
        "created_at": f"2026-11-{10 + index % 18:02d}T09:00:00Z",
        "revision_of": "",
        "security_partition": "a" * 64,
        "permission": "read",
        "score": 0.9 - index / 100,
        "evidence_count": 3,
        "evidence": [],
    }


def _synthetic_search():
    classes = ["observed_fact", "enrichment", "analyst_conclusion", "inferred_assessment"]
    hits = [_hit(index, classes[index % len(classes)]) for index in range(ANALYSES)]

    async def _fake(_text, **_kwargs):
        return {"status": "ok", "hits": hits, "searched_scopes": ["read"],
                "failed_scopes": [], "capped_scopes": [], "cap_reached": False,
                "candidate_window": 125, "scopes": []}

    return _fake


def main() -> int:
    body = "x" * BODY_CHARS
    baseline = ANALYSES * len(body)
    original = memory_engine.search_analysis
    memory_engine.search_analysis = _synthetic_search()
    try:
        results = []
        for max_chars in (2000, 1200, 800):
            rendered = asyncio.run(memory_engine.build_digest("benchmark",
                                                              max_chars=max_chars))
            results.append((max_chars, len(rendered["digest"]), rendered["truncated"]))
    finally:
        memory_engine.search_analysis = original

    print(f"analyses: {ANALYSES}   stored body each: {BODY_CHARS} chars   "
          f"baseline: {baseline} chars")
    print("measurement: characters, not tokens")
    print()
    print(f"{'max_chars':>9} {'digest chars':>13} {'vs baseline':>12} {'truncated':>10}")
    for max_chars, chars, truncated in results:
        print(f"{max_chars:>9} {chars:>13} {chars / baseline:>11.1%} {str(truncated):>10}")

    sizes = [chars for _limit, chars, _truncated in results]
    print()
    print(f"median digest: {statistics.median(sizes):.0f} chars "
          f"({statistics.median(sizes) / baseline:.1%} of the stored bodies)")
    print(json.dumps({
        "analyses": ANALYSES,
        "body_chars_each": BODY_CHARS,
        "baseline_chars": baseline,
        "digest_chars": [chars for _limit, chars, _truncated in results],
        "unit": "characters",
        "tokens": "not measured: no tokenizer, no provider usage",
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
