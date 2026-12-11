#!/usr/bin/env python3
"""NetAPI compromised-check provider: verdict mapping, limits, cache, failures.

Every test mocks ``_api_call``; nothing reaches the network.
"""
from __future__ import annotations

import asyncio
import json
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import httpx
import pytest

from mcp_server.core import external_egress
from mcp_server.core.external_egress import ExternalEgressDisabled
from mcp_server.threat_intel import netapi
from mcp_server.threat_intel._cache import cache_delete_prefix
from mcp_server.tools import threat_intel_aggregate as agg

_URL = "https://netapi.com/api-json/"

IP_NOW = {
    "value": "182.8.5.232", "type": "ip", "listed_now": True, "listed_ever": True,
    "matched_value": "182.8.5.232", "first_seen": "2026-12-10",
    "last_seen": "2026-12-10 06:47:46 UTC",
    "block_reason": "NetAPI network sensors: service exploit",
    "threat_type": None, "registrar": None,
    "note": "Seen in the compromised feed within the last 48 hours.",
}
IP_PAST = {
    **IP_NOW, "listed_now": False, "first_seen": "2026-11-20",
    "last_seen": "2026-11-22 10:00:00 UTC",
    "note": "Listed in the past but not seen in the last 48 hours.",
}
NO_MATCH = {
    "value": "8.8.8.8", "type": "ip", "listed_now": False, "listed_ever": False,
    "matched_value": None, "first_seen": None, "last_seen": None,
    "block_reason": None, "threat_type": None, "registrar": None,
    "note": "Not in the compromised IP feed (live list or the last 30 days).",
}


def _domain(threat_type: str, reason: str, value: str = "bad.example.com",
            matched: str | None = None) -> dict:
    return {"value": value, "type": "domain", "listed_now": True,
            "listed_ever": True, "matched_value": matched or value,
            "first_seen": "2026-11-21", "last_seen": "2026-12-10 16:00:13 UTC",
            "block_reason": reason, "threat_type": threat_type, "registrar": None,
            "note": "In the current compromised domain list."}


def _response(payload, status: int = 200, headers: dict | None = None):
    req = httpx.Request("GET", _URL)
    if isinstance(payload, (dict, list)):
        return httpx.Response(status, json=payload, request=req, headers=headers)
    return httpx.Response(status, content=payload, request=req, headers=headers)


def _status_error(status: int, headers: dict | None = None):
    resp = _response({"error": {"code": "x"}}, status, headers)
    return httpx.HTTPStatusError(f"HTTP {status}", request=resp.request, response=resp)


@pytest.fixture(autouse=True)
def _fresh_state(monkeypatch):
    monkeypatch.setattr(netapi._netapi_limiter, "min_interval", 0)
    netapi._budget.reset()
    cache_delete_prefix("netapi", "")
    yield
    netapi._budget.reset()
    cache_delete_prefix("netapi", "")


def _mock(monkeypatch, *answers):
    """Serve the answers in order; an exception instance is raised."""
    calls = []
    queue = list(answers)

    async def fake(method, url, **kw):
        calls.append({"method": method, "url": url, **kw})
        item = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(item, BaseException):
            raise item
        return item

    monkeypatch.setattr(netapi, "_api_call", fake)
    return calls


def _provider(indicator: str, ind_type: str) -> agg.TIProviderResult:
    return asyncio.run(agg._netapi_provider(indicator, ind_type))


# Verdict mapping

def test_current_ip_match_is_a_malicious_vote_presented_as_observation(monkeypatch):
    calls = _mock(monkeypatch, _response(IP_NOW))
    r = _provider("182.8.5.232", "IPv4")

    assert r.error is None
    assert r.is_malicious is True and r.risk_level == "medium"
    assert r.tags == ["listed_now", "honeypot_observation"]
    assert r.detail["listed_now"] is True and r.detail["listed_ever"] is True
    assert r.detail["block_reason"] == "NetAPI network sensors: service exploit"
    assert r.detail["first_seen"] == "2026-12-10"
    assert "not attribution" in r.detail["observation"]
    assert r.detail["source"] == "https://netapi.com/compromised-ips/"
    assert "CC BY 4.0" in r.detail["attribution"]
    assert calls[0]["method"] == "get" and calls[0]["url"] == _URL
    assert calls[0]["params"] == {"method": "compromised-check", "value": "182.8.5.232"}
    assert calls[0]["max_retries"] == 0


@pytest.mark.parametrize("threat_type,reason,risk", [
    ("sinkhole-ns", "NetAPI: sinkholed malware domain", "high"),
    ("cert-polska", "CERT Polska phishing list", "high"),
    ("related-phishing", "NetAPI: related to confirmed phishing", "medium"),
])
def test_domain_threat_types_stay_distinguishable(monkeypatch, threat_type, reason, risk):
    _mock(monkeypatch, _response(_domain(threat_type, reason)))
    r = _provider("bad.example.com", "domain")

    assert r.is_malicious is True and r.risk_level == risk
    assert r.tags == ["listed_now", threat_type]
    assert r.detail["threat_type"] == threat_type
    assert r.detail["block_reason"] == reason
    assert r.detail["source"] == "https://netapi.com/compromised-urls/"
    assert "observation" not in r.detail


def test_hostname_keeps_the_matched_parent_and_evidence(monkeypatch):
    body = _domain("sinkhole-ns", "NetAPI: sinkholed malware domain",
                   value="cdn.bad.example.com", matched="bad.example.com")
    body["evidence"] = "ns sc-a.sinkhole.example.org"
    _mock(monkeypatch, _response(body))
    r = _provider("cdn.bad.example.com", "hostname")

    assert r.detail["matched_value"] == "bad.example.com"
    assert r.detail["evidence"] == "ns sc-a.sinkhole.example.org"


def test_historical_match_is_inconclusive_not_current(monkeypatch):
    _mock(monkeypatch, _response(IP_PAST))
    r = _provider("182.8.5.232", "IPv4")

    assert r.error is None
    assert r.is_malicious is None and r.risk_level is None
    assert r.tags == ["listed_in_past"]
    assert r.detail["listed_now"] is False and r.detail["listed_ever"] is True
    assert r.detail["last_seen"] == "2026-11-22 10:00:00 UTC"


def test_no_match_is_inconclusive_never_clean(monkeypatch):
    _mock(monkeypatch, _response(NO_MATCH))
    r = _provider("8.8.8.8", "IPv4")

    assert r.error is None and r.is_malicious is None and r.risk_level is None
    assert r.tags == ["no_match"]
    out = agg._aggregate([r])
    assert out.verdicts_clean == 0 and out.verdicts_inconclusive == 1
    assert out.verdict_basis == "inconclusive"


# Input validation before transport

@pytest.mark.parametrize("indicator,ind_type", [
    ("2001:4860:4860::8888", "IPv6"),
    ("10.0.0.5", "IPv4"),
    ("127.0.0.1", "IPv4"),
    ("http://bad.example.com/x", "url"),
    ("d41d8cd98f00b204e9800998ecf8427e", "file"),
    ("-bad-.example.com", "domain"),
    ("no_tld", "hostname"),
])
def test_unsupported_or_invalid_indicators_are_never_sent(monkeypatch, indicator, ind_type):
    calls = _mock(monkeypatch, _response(NO_MATCH))
    r = _provider(indicator, ind_type)

    assert r.error_kind == "unsupported_type"
    assert calls == []


def test_disabled_enrichment_sends_nothing(monkeypatch):
    calls = _mock(monkeypatch, _response(IP_NOW))
    monkeypatch.setattr(external_egress, "EXTERNAL_ENRICHMENT_ENABLED", False)

    r = _provider("182.8.5.232", "IPv4")
    assert r.error_kind == "disabled"
    with pytest.raises(ExternalEgressDisabled):
        asyncio.run(netapi._netapi_lookup("182.8.5.232"))
    assert calls == []


# Upstream failures

@pytest.mark.parametrize("payload", [
    ["not", "an", "object"],
    {"value": "182.8.5.232", "listed_ever": True},
    {"listed_now": "yes", "listed_ever": True},
    {"listed_now": True, "listed_ever": False},
    b"<html>maintenance</html>",
])
def test_malformed_answers_fail_and_are_not_cached(monkeypatch, payload):
    calls = _mock(monkeypatch, _response(payload), _response(IP_NOW))

    r = _provider("182.8.5.232", "IPv4")
    assert r.error_kind == "upstream_error" and "malformed" in r.error
    assert r.is_malicious is None

    again = _provider("182.8.5.232", "IPv4")
    assert again.is_malicious is True and len(calls) == 2


def test_timeout_is_reported_not_retried(monkeypatch):
    req = httpx.Request("GET", _URL)
    calls = _mock(monkeypatch, httpx.ReadTimeout("timed out", request=req))
    r = _provider("182.8.5.232", "IPv4")

    assert r.error_kind == "timeout" and r.is_malicious is None
    assert len(calls) == 1


@pytest.mark.parametrize("status,kind", [(500, "upstream_error"),
                                         (503, "upstream_error"),
                                         (400, "bad_request")])
def test_upstream_errors_keep_their_kind(monkeypatch, status, kind):
    _mock(monkeypatch, _status_error(status))
    r = _provider("182.8.5.232", "IPv4")

    assert r.error_kind == kind and r.is_malicious is None


# Rate limits

def test_429_sets_a_cooldown_from_retry_after_and_is_not_retried(monkeypatch):
    calls = _mock(monkeypatch, _status_error(429, {"Retry-After": "60"}),
                  _response(IP_NOW))

    first = _provider("182.8.5.232", "IPv4")
    assert first.error_kind == "rate_limited"
    assert len(calls) == 1 and calls[0]["max_retries"] == 0

    second = _provider("140.82.0.86", "IPv4")
    assert second.error_kind == "cooldown" and "retry in" in second.error
    assert len(calls) == 1  # refused locally, nothing sent


def test_429_without_retry_after_still_cools_down(monkeypatch):
    calls = _mock(monkeypatch, _status_error(429), _response(IP_NOW))

    assert _provider("182.8.5.232", "IPv4").error_kind == "rate_limited"
    assert _provider("182.8.5.232", "IPv4").error_kind == "cooldown"
    assert len(calls) == 1


def test_cooldown_ends_after_retry_after(monkeypatch):
    clock = {"now": 1000.0}
    monkeypatch.setattr(netapi._budget, "_clock", lambda: clock["now"])
    calls = _mock(monkeypatch, _status_error(429, {"Retry-After": "5"}),
                  _response(IP_NOW))

    assert _provider("182.8.5.232", "IPv4").error_kind == "rate_limited"
    clock["now"] += 6
    assert _provider("182.8.5.232", "IPv4").is_malicious is True
    assert len(calls) == 2


def test_daily_limit_refuses_locally(monkeypatch):
    calls = _mock(monkeypatch, _response(NO_MATCH))
    for _ in range(netapi.NETAPI_PER_DAY):
        netapi._budget.reserve()

    r = _provider("8.8.8.8", "IPv4")
    assert r.error_kind == "daily_exhausted" and "00:00 UTC" in r.error
    assert calls == []


def test_daily_counter_resets_on_a_new_utc_day(monkeypatch):
    for _ in range(netapi.NETAPI_PER_DAY):
        netapi._budget.reserve()
    netapi._budget._day = "2000-01-01"
    netapi._budget.reserve()  # a new day: no refusal


def test_requests_are_spaced_to_the_per_minute_limit():
    assert netapi.NETAPI_PER_MINUTE == 30
    assert netapi._MIN_INTERVAL == 2.0
    assert netapi._netapi_limiter._semaphore._value == 1


# Cache

def test_answers_are_cached_and_errors_are_not(monkeypatch):
    calls = _mock(monkeypatch, _status_error(500), _response(IP_NOW))

    assert _provider("182.8.5.232", "IPv4").error_kind == "upstream_error"
    first = _provider("182.8.5.232", "IPv4")
    second = _provider("182.8.5.232", "IPv4")

    assert first.is_malicious is True and second.is_malicious is True
    assert len(calls) == 2


def test_cached_answers_cost_no_daily_budget(monkeypatch):
    _mock(monkeypatch, _response(NO_MATCH))
    for _ in range(3):
        _provider("8.8.8.8", "IPv4")
    assert netapi._budget._used == 1


# Aggregate integration

def test_aggregate_markdown_carries_source_and_attribution(monkeypatch):
    _mock(monkeypatch, _response(IP_NOW))

    async def skipped(indicator, ind_type, *args, **kwargs):
        return agg.TIProviderResult(provider="other", indicator=indicator,
                                    indicator_type=ind_type, error="not configured",
                                    error_kind="not_configured")

    for name in ("_crowdsec_provider", "_threatfox_provider", "_otx_provider",
                 "_greynoise_provider", "_abuseipdb_provider", "_virustotal_provider"):
        monkeypatch.setattr(agg, name, skipped)
    monkeypatch.setattr(agg, "VIRUSTOTAL_API_KEY", "")
    tool = getattr(agg.blueteam_threat_intel_aggregate, "__wrapped__",
                   agg.blueteam_threat_intel_aggregate)

    text = asyncio.run(tool(agg.ThreatIntelAggregateInput(indicator="182.8.5.232")))
    assert "### NetAPI" in text
    assert "listed now" in text
    assert "https://netapi.com/compromised-ips/" in text and "CC BY 4.0" in text
    assert "not attribution" in text

    raw = asyncio.run(tool(agg.ThreatIntelAggregateInput(
        indicator="182.8.5.232", response_format="json")))
    out = json.loads(raw)
    row = next(r for r in out["results"] if r["provider"] == "netapi")
    assert row["is_malicious"] is True
    assert out["verdicts_malicious"] == 1
