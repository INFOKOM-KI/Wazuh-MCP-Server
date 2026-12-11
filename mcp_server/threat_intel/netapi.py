#!/usr/bin/env python3
"""
NetAPI compromised-check - free IPv4 and domain lookup, no key required.

One GET per indicator against the public ``compromised-check`` method:

- IPv4: addresses seen attacking NetAPI's honeypot sensors in the last 48 hours
  (``listed_now``) or within the last 30 days (``listed_ever``). This is observed
  activity from that address, not attribution of an actor.
- Domains and hostnames: NetAPI's live malware and phishing domain list, with a
  ``threat_type`` per entry (``sinkhole-ns``, ``related-phishing``,
  ``cert-polska``). A hostname also matches a listed parent domain; the matched
  entry is returned as ``matched_value``.

Published limits for the unauthenticated method are 30 requests per minute and
1,000 per day per client IP (the day resets at 00:00 UTC). This client keeps
under both: requests are spaced by ``60 / 30`` seconds, a per-process UTC-day
counter refuses locally once the daily limit is spent, answers are cached, and a
429 sets a local cooldown from ``Retry-After`` instead of being retried.

Data: NetAPI (https://netapi.com/compromised-ips/, https://netapi.com/compromised-urls/),
licensed CC BY 4.0.
"""
from __future__ import annotations

import ipaddress
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any

import httpx

from mcp_server import NETAPI_BASE_URL, NETAPI_CACHE_TTL
from mcp_server.core.http_client import _api_call
from mcp_server.threat_intel._cache import cache_get, cache_set, get_limiter

# Published per-client-IP limits of the unauthenticated method.
NETAPI_PER_MINUTE = 30
NETAPI_PER_DAY = 1000
# Retry-After the API sends for the per-minute limit; used when the header is absent.
_DEFAULT_COOLDOWN = 60.0
# The answer is a small JSON object; anything larger is not this method.
_MAX_RESPONSE_BYTES = 65536

ATTRIBUTION = "NetAPI (https://netapi.com/), CC BY 4.0"
SOURCE_PAGES = {
    "ip": "https://netapi.com/compromised-ips/",
    "domain": "https://netapi.com/compromised-urls/",
}

_MIN_INTERVAL = 60.0 / NETAPI_PER_MINUTE
_netapi_limiter = get_limiter("netapi", max_concurrent=1, min_interval=_MIN_INTERVAL)

# A label is 1-63 letters, digits, or hyphens, not starting or ending with a
# hyphen; the last label is a TLD of letters (or an IDN A-label).
_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_HOST_RE = re.compile(rf"^(?:{_LABEL}\.)+(?:[a-z]{{2,63}}|xn--[a-z0-9-]{{1,59}})$")


class NetapiLimitError(Exception):
    """A local refusal that keeps this client inside the published limits.

    ``kind`` is ``daily_exhausted`` or ``cooldown``; both are refusals before
    transport, not findings.
    """

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message


class _Budget:
    """Process-local UTC-day request counter and 429 cooldown."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._day = ""
        self._used = 0
        self._cooldown_until = 0.0
        self._clock = time.monotonic

    def reserve(self) -> None:
        """Count one request, or raise ``NetapiLimitError`` before transport."""
        with self._lock:
            now = self._clock()
            if now < self._cooldown_until:
                left = int(self._cooldown_until - now) + 1
                raise NetapiLimitError(
                    "cooldown", f"NetAPI asked to wait (HTTP 429); retry in {left}s")
            day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            if day != self._day:
                self._day, self._used = day, 0
            if self._used >= NETAPI_PER_DAY:
                raise NetapiLimitError(
                    "daily_exhausted",
                    f"NetAPI daily limit of {NETAPI_PER_DAY} lookups reached; "
                    "resets at 00:00 UTC")
            self._used += 1

    def cool_down(self, seconds: float) -> None:
        with self._lock:
            self._cooldown_until = max(self._cooldown_until,
                                       self._clock() + seconds)

    def reset(self) -> None:
        with self._lock:
            self._day, self._used, self._cooldown_until = "", 0, 0.0


_budget = _Budget()


def _retry_after(response: httpx.Response) -> float:
    value = (response.headers.get("Retry-After") or "").strip()
    try:
        seconds = float(value)
    except ValueError:
        return _DEFAULT_COOLDOWN
    return seconds if seconds > 0 else _DEFAULT_COOLDOWN


def netapi_indicator(indicator: str, ind_type: str) -> str | None:
    """Return the value to send, or None when NetAPI does not cover the type.

    Only public IPv4 addresses and well-formed domain or host names qualify.
    Nothing else is ever sent.
    """
    value = (indicator or "").strip().lower().rstrip(".")
    if ind_type == "IPv4":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        mapped = getattr(address, "ipv4_mapped", None)
        address = mapped or address
        if address.version != 4 or not address.is_global or address.is_multicast:
            return None
        return str(address)
    if ind_type in ("domain", "hostname"):
        if len(value) > 253 or not _HOST_RE.match(value):
            return None
        return value
    return None


def _validate(raw: Any) -> dict:
    """Accept only the documented answer shape; anything else is malformed."""
    if not isinstance(raw, dict):
        raise ValueError("malformed NetAPI response (not a JSON object)")
    for key in ("listed_now", "listed_ever"):
        if not isinstance(raw.get(key), bool):
            raise ValueError(f"malformed NetAPI response ({key} is not a boolean)")
    if raw["listed_now"] and not raw["listed_ever"]:
        raise ValueError("malformed NetAPI response (listed_now without listed_ever)")
    return raw


async def _netapi_lookup(value: str) -> dict:
    """Look up one indicator already accepted by ``netapi_indicator``.

    Returns the validated provider body. Errors are not cached. A 429 sets the
    local cooldown and propagates; it is not retried.
    """
    from mcp_server.core.external_egress import egress_check
    egress_check()
    cached = cache_get("netapi", value)
    if cached is not None:
        return cached
    async with _netapi_limiter:
        cached = cache_get("netapi", value)  # a concurrent caller may have filled it
        if cached is not None:
            return cached
        _budget.reserve()
        headers = {"accept": "application/json", "User-Agent": "blue-team-mcp/1.0.0"}
        try:
            resp = await _api_call(
                "get", NETAPI_BASE_URL, headers=headers,
                params={"method": "compromised-check", "value": value},
                max_retries=0, max_response_bytes=_MAX_RESPONSE_BYTES)
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 429:
                _budget.cool_down(_retry_after(e.response))
            raise
        try:
            raw = resp.json()
        except ValueError as e:
            raise ValueError("malformed NetAPI response (not JSON)") from e
    raw = _validate(raw)
    cache_set("netapi", value, raw, NETAPI_CACHE_TTL)
    return raw
