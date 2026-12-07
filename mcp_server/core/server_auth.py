#!/usr/bin/env python3
"""
© NAuliajati - TangerangKota-CSIRT
Inbound authentication for the HTTP transports (streamable-http / http).
Independent of ``mcp_server/wazuh/auth.py`` (outbound JWT to the Wazuh Manager API).
Scope model (fail-closed):
- ``wazuh:read``  - default, granted to every valid key (read-only tools).
- ``wazuh:write`` - opt-in via MCP_API_KEY_SCOPES; required for tools whose
``readOnlyHint`` annotation is not True (or ``destructiveHint`` is True), except
tools with a dedicated scope override.
- ``threatintel:report`` - required for ``blueteam_abuseipdb_report``; a separate
scope because the call publishes to a third party, not to Wazuh.
The write-tool set is derived at request time from the FastMCP registry's
tool annotations rather than a hardcoded allowlist, so a newly added write tool is
automatically protected. The only explicit map is the egress scope override.
"""
from __future__ import annotations
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import threading
import time
from collections import deque
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

logger = logging.getLogger("blue_team_mcp.server_auth")

READ_SCOPE = "wazuh:read"
WRITE_SCOPE = "wazuh:write"
REPORT_SCOPE = "threatintel:report"
_VALID_SCOPES = (READ_SCOPE, WRITE_SCOPE, REPORT_SCOPE)

# External publications are not SIEM writes. A report leaves the SOC and cannot be
# undone by a Wazuh role change, so it gets its own scope instead of reusing
# wazuh:write. Add new egress tools here, never by widening WRITE_SCOPE.
TOOL_SCOPE_OVERRIDES: dict[str, str] = {
    "blueteam_abuseipdb_report": REPORT_SCOPE,
}

# "btm_" + secrets.token_urlsafe(32)  ->  4 + 43 = 47 chars
API_KEY_PREFIX = "btm_"
API_KEY_LENGTH = 47


@dataclass
class APIKey:
    """A validated inbound API key and it's granted scopes."""
    key_hash: bytes
    scopes: frozenset[str] = field(default_factory=lambda: frozenset({READ_SCOPE}))

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes


class ServerAuthManager:
    """Validate inbound ``Authorization: Bearer <api-key>`` credentials.
    Reads MCP_API_KEY / MCP_API_KEY_SCOPES from the environment at import.
    The key is stored only as a SHA-256 digest (the key is a 256-bit random
    token, so a plain digest suffices, no HMAC salt required), compared with
    ``hmac.compare_digest`` for constant-time equality.
    """
    def __init__(self) -> None:
        self._keys: dict[str, APIKey] = {}
        self._configured = False
        self._load_from_env()

    @property
    def configured(self) -> bool:
        """True when a well-formed MCP_API_KEY was loaded."""
        return self._configured

    def _load_from_env(self) -> None:
        raw = os.environ.get("MCP_API_KEY", "").strip()
        if not raw:
            return
        if not (raw.startswith(API_KEY_PREFIX) and len(raw) == API_KEY_LENGTH):
            logger.error(
                "MCP_API_KEY format invalid (expected %s<43-char-urlsafe-base64>, %d chars). "
                "Generate with: python3 -c \"import secrets; print('btm_' + secrets.token_urlsafe(32))\". "
                "HTTP transport will treat auth as unconfigured.",
                API_KEY_PREFIX, API_KEY_LENGTH,
            )
            return
        raw_scopes = os.environ.get("MCP_API_KEY_SCOPES", "").strip()
        scopes = frozenset(s for s in raw_scopes.split() if s in _VALID_SCOPES) or frozenset({READ_SCOPE})
        self._keys[raw] = APIKey(key_hash=self._hash(raw), scopes=scopes)
        self._configured = True
        logger.info("Inbound API key loaded (scopes: %s).", " ".join(sorted(scopes)))

    @staticmethod
    def _hash(api_key: str) -> bytes:
        return hashlib.sha256(api_key.encode()).digest()

    def validate_api_key(self, api_key: str) -> Optional[APIKey]:
        """Return the matching APIKey, or None if invalid/unconfigured."""
        if not api_key or not self._configured:
            return None
        digest = self._hash(api_key)
        for key in self._keys.values():
            if hmac.compare_digest(key.key_hash, digest):
                return key
        return None

    def authenticate(self, authorization: Optional[str]) -> Optional[APIKey]:
        """Parse ``Authorization: Bearer <key>`` and validate. None if invalid."""
        if not authorization or not authorization.startswith("Bearer "):
            return None
        return self.validate_api_key(authorization[7:].strip())


# Module
auth_manager = ServerAuthManager()


@dataclass(frozen=True)
class CallerIdentity:
    """Who is making the current call, as far as the memory layer is concerned.

    Derived from the authenticated API key only. Nothing a caller can put in a tool
    parameter reaches this structure, so a request cannot name its own partition.
    """
    principal_hash: str
    scopes: frozenset[str] = frozenset({READ_SCOPE})
    authenticated: bool = False


# stdio has no request to authenticate. Memory stays off on that transport unless the
# operator declares a principal label, which is an assertion of process ownership
# rather than an identity check.
_STDIO_PRINCIPAL = os.environ.get("BLUETEAM_STDIO_PRINCIPAL", "").strip()

_caller: ContextVar[Optional[CallerIdentity]] = ContextVar("blue_team_caller", default=None)

# Which transport this execution is really on. Bound at the entry point, never
# inferred: "no caller identity" is not evidence of stdio, and a request that skips
# the HTTP middleware must not be able to inherit the stdio label.
HTTP_TRANSPORT = "http"
STDIO_TRANSPORT = "stdio"
_transport: ContextVar[Optional[str]] = ContextVar("blue_team_transport", default=None)


def set_transport(name: str):
    """Bind the transport for the current execution. Returns the reset token."""
    return _transport.set(name)


def reset_transport(token) -> None:
    _transport.reset(token)


def current_transport() -> Optional[str]:
    return _transport.get()


def set_caller(identity: CallerIdentity):
    """Bind the identity for the current request. Returns the reset token."""
    return _caller.set(identity)


def reset_caller(token) -> None:
    _caller.reset(token)


def current_caller() -> Optional[CallerIdentity]:
    return _caller.get()


def memory_identity() -> Optional[CallerIdentity]:
    """The identity memory may partition on, or None when nothing trustworthy says.

    The transport decides which identity source applies, and it is read from an
    explicit binding rather than inferred from a missing caller. A missing identity
    on HTTP is a refusal, not a hint that the request might be stdio. An unbound
    transport refuses too: an execution path that did not go through a known entry
    point gets no memory.
    """
    transport = _transport.get()
    if transport == HTTP_TRANSPORT:
        identity = _caller.get()
        # Granting an anonymous caller a read-only identity would let every
        # anonymous caller share one partition with every other.
        return identity if identity is not None and identity.authenticated else None
    if transport == STDIO_TRANSPORT:
        if not _STDIO_PRINCIPAL:
            return None
        return CallerIdentity(
            principal_hash=hashlib.sha256(_STDIO_PRINCIPAL.encode()).hexdigest(),
            scopes=frozenset({READ_SCOPE}), authenticated=False)
    return None


MAX_BODY_BYTES = 1_000_000   # 1 MB JSON-RPC request cap
MAX_JSON_DEPTH = 100         # reject deeper nesting before json.loads exhausts the stack

_OPEN = (0x5B, 0x7B)    # [ {
_CLOSE = (0x5D, 0x7D)   # ] }
_QUOTE = 0x22           # "
_BACKSLASH = 0x5C       # \


def _max_json_depth(data: bytes) -> int:
    depth = max_depth = 0
    in_string = escaped = False
    for b in data:
        if in_string:
            if escaped:
                escaped = False
            elif b == _BACKSLASH:
                escaped = True
            elif b == _QUOTE:
                in_string = False
        elif b == _QUOTE:
            in_string = True
        elif b in _OPEN:
            depth += 1
            max_depth = max(max_depth, depth)
        elif b in _CLOSE:
            depth -= 1
    return max_depth


def parse_json_body_safe(body: bytes) -> Optional[dict]:
    if len(body) > MAX_BODY_BYTES:
        logger.warning("Rejected oversized JSON-RPC body (%d bytes).", len(body))
        return None
    if _max_json_depth(body) > MAX_JSON_DEPTH:
        logger.warning("Rejected deeply nested JSON-RPC body.")
        return None
    try:
        payload = json.loads(body)
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None


class SlidingWindowRateLimiter:
    """Per-key sliding-window request limiter (opt-in, 60s window).
    one global lock + a deque of monotonic timestamps per key. Memory
    is bounded by pruning expired hits and sweeping stale keys past 10k clients.
    """

    _MAX_KEYS = 10_000

    def __init__(self, limit: int, window_seconds: float = 60.0):
        self.limit = max(0, int(limit))
        self.window = window_seconds
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        if self.limit <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            dq = self._hits.get(key)
            if dq is None:
                dq = deque()
                self._hits[key] = dq
            while dq and now - dq[0] >= self.window:
                dq.popleft()
            if len(dq) >= self.limit:
                return False
            dq.append(now)
            if len(self._hits) > self._MAX_KEYS:
                stale = [k for k, d in self._hits.items() if not d or now - d[-1] >= self.window]
                for k in stale:
                    self._hits.pop(k, None)
            return True


def _origin_allowed(origin: str, allowed: frozenset[str]) -> bool:
    """True if an Origin header is safe: exact allowlist hit or a loopback origin."""
    if origin in allowed:
        return True
    host = urlparse(origin).hostname
    if host is None:
        return False  # opaque origin (e.g. "null") always reject
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


# Inbound HTTP rate limit (requests/min per client IP; 0 = disabled). Separate
# from BLUETEAM_RATE_LIMIT, which gates destructive tools (fail2ban unban,
# tcpdump capture) with a per-minute global cap not request admission.
_http_rate_limit = 0
try:
    _http_rate_limit = max(0, int(os.environ.get("BLUETEAM_HTTP_RATE_LIMIT", "0")))
except ValueError:
    _http_rate_limit = 0
_rate_limiter = SlidingWindowRateLimiter(_http_rate_limit)
_allowed_origins = frozenset(
    o.strip() for o in os.environ.get("BLUETEAM_ALLOWED_ORIGINS", "").split(",") if o.strip()
)


def _write_tool_names() -> frozenset[str]:
    """Derive the write-tool set from FastMCP registry annotations.
    Fail-closed: a tool is write-scoped when readOnlyHint is *not explicitly
    True* (False or None) or destructiveHint is True.
    """
    try:
        from mcp_server import mcp
        tools = getattr(mcp._tool_manager, "_tools", {})
        return frozenset(
            name for name, t in tools.items()
            if (ann := getattr(t, "annotations", None)) is not None
            and (ann.readOnlyHint is not True or ann.destructiveHint is True)
        )
    except Exception as e:  # noqa: BLE001 - fail closed to empty set on registry error
        logger.error("Failed to derive write-tool set: %s", e)
        return frozenset()


class APIAuthMiddleware(BaseHTTPMiddleware):
    """Enforce API-key auth + write scope on the streamable-http transport.
    - 401 when the ``Authorization: Bearer <key>`` header is missing/invalid.
    - 403 when a ``tools/call`` targets a write tool but the key lacks wazuh:write.
    BaseHTTPMiddleware may interfere with SSE streaming responses in
    some Starlette versions. If the streamable-http transport ever serves
    long-lived SSE streams, replace with a pure-ASGI wrapper (header check
    only, no body read) authn still holds, per-request scope can move to a thin ``tools/call`` hook.
    """
    def __init__(self, app, dispatch=None):
        super().__init__(app, dispatch)
        self._write_tools = _write_tool_names()

    def _required_scope(self, tool_name: str | None) -> str | None:
        """Return the scope a tool call needs, or None for a read tool.

        A dedicated override wins over the annotation-derived write set so an
        egress tool can be granted without handing over the Wazuh write scope.
        """
        if not tool_name:
            return None
        override = TOOL_SCOPE_OVERRIDES.get(tool_name)
        if override is not None:
            return override
        return WRITE_SCOPE if tool_name in self._write_tools else None

    async def dispatch(self, request: Request, call_next):
        # Inbound rate limit (per client IP) before any other work.
        client_ip = request.client.host if request.client else "unknown"
        if not _rate_limiter.allow(client_ip):
            return JSONResponse({"error": "Too many requests"}, status_code=429)

        # Origin validation: reject cross-origin browser requests.
        origin = request.headers.get("origin")
        if origin is not None and not _origin_allowed(origin, _allowed_origins):
            return JSONResponse({"error": "Forbidden: origin not allowed"}, status_code=403)

        # Inbound API-key auth (only enforced when a key is configured).
        key = None
        if auth_manager.configured:
            key = auth_manager.authenticate(request.headers.get("authorization"))
            if key is None:
                return JSONResponse(
                    {"error": "Unauthorized: valid MCP_API_KEY required"},
                    status_code=401,
                    headers={"WWW-Authenticate": 'Bearer realm="blue_team_mcp"'},
                )

        identity = CallerIdentity(
            principal_hash=key.key_hash.hex() if key is not None else "anonymous",
            scopes=key.scopes if key is not None else frozenset({READ_SCOPE}),
            authenticated=key is not None)
        transport_token = set_transport(HTTP_TRANSPORT)
        caller_token = set_caller(identity)
        try:
            return await self._dispatch_identified(request, call_next, key)
        finally:
            reset_caller(caller_token)
            reset_transport(transport_token)

    async def _dispatch_identified(self, request: Request, call_next, key) -> JSONResponse:
        # Body guard and write-scope check (POST only; body is cached for downstream).
        if request.method == "POST":
            try:
                body = await request.body()
            except Exception:  # client disconnect / read error reject, don't crash.
                return JSONResponse({"error": "Bad request"}, status_code=400)
            payload = parse_json_body_safe(body)
            if payload is None:
                return JSONResponse({"error": "Invalid or oversized JSON body"}, status_code=400)
            tool_name = None
            if payload.get("method") == "tools/call" and isinstance(payload.get("params"), dict):
                name = (payload.get("params") or {}).get("name")
                tool_name = name if isinstance(name, str) else None
            if key is not None and tool_name:
                required = self._required_scope(tool_name)
                if required is not None and not key.has_scope(required):
                    return JSONResponse(
                        {"error": f"Forbidden: tool '{tool_name}' requires '{required}' scope"},
                        status_code=403,
                    )

        return await call_next(request)


def serve_authenticated(mcp, host: str, port: int, log_level: str = "INFO") -> None:
    """Serve the streamable-http transport with hardening middleware."""
    import uvicorn
    app = mcp.streamable_http_app()
    # Always install: rate limiting + origin validation apply even without a key;
    # auth itself is a no-op branch unless MCP_API_KEY is configured.
    app.add_middleware(APIAuthMiddleware)
    if not auth_manager.configured:
        logger.warning(
            "MCP_API_KEY not set - serving HTTP transport WITHOUT inbound auth "
            "(loopback only; non-loopback bind is refused at startup)."
        )
    config = uvicorn.Config(app, host=host, port=port, log_level=log_level.lower())
    uvicorn.Server(config).run()


if __name__ == "__main__":   # self-check
    _os = os
    _os.environ["MCP_API_KEY"] = API_KEY_PREFIX + secrets.token_urlsafe(32)
    _os.environ["MCP_API_KEY_SCOPES"] = READ_SCOPE
    _m = ServerAuthManager()
    _raw = _os.environ["MCP_API_KEY"]
    assert _m.configured is True
    _k = _m.validate_api_key(_raw)
    assert _k is not None and _k.has_scope(READ_SCOPE) and not _k.has_scope(WRITE_SCOPE)
    assert _m.validate_api_key(API_KEY_PREFIX + secrets.token_urlsafe(32)) is None  # wrong key
    assert _m.authenticate(None) is None
    assert _m.authenticate("Bearer " + _raw) is not None
    assert _m.authenticate("Bearer wrong") is None
    _os.environ["MCP_API_KEY"] = "short"  # malformed -> unconfigured
    assert ServerAuthManager().configured is False
    print("server_auth self-check OK")
