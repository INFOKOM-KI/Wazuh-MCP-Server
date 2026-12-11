#!/usr/bin/env python3
"""
© NAuliajati - TangerangKota-CSIRT
Typed configuration for Blue Team MCP Server.
Replaces the ~60 import-time os.environ reads in mcp_server/__init__.py
with structured dataclasses that validate at startup and raise
ConfigurationError on invalid values.
All defaults are production-safe: localhost bind, TLS on, redaction on.
"""
from __future__ import annotations
import os
import re
import ipaddress
import math
import logging
import pathlib
import sqlite3
import stat
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import quote
from mcp_server.core.exceptions import ConfigurationError
from mcp_server.core.url_policy import validate_https_base_url

logger = logging.getLogger("blue_team_mcp.config")


def _bool(v: str, default: bool = False) -> bool:
    """Parse an env-var string as a boolean."""
    if not v:
        return default
    return v.strip().lower() in ("1", "true", "yes")


def _plan(v: str) -> str:
    """AbuseIPDB plan label; an invalid non-empty value falls back to standard."""
    plan = (v or "").strip().lower()
    if not plan:
        return "premium"
    if plan in ("premium", "standard"):
        return plan
    logger.warning("Unknown BLUETEAM_ABUSEIPDB_PLAN=%r; using standard.", v)
    return "standard"

# Nested config groups, one dataclass per trust domain.
@dataclass
class ServerConfig:
    """MCP transport and binding configuration."""
    host: str = "127.0.0.1"
    port: int = 8000
    server_name: str = "blue_team_mcp"
    log_level: str = "INFO"

    @classmethod
    def from_env(cls) -> "ServerConfig":
        name = os.environ.get("BLUE_TEAM_MCP_SERVER_NAME", "blue_team_mcp").strip().lower()
        return cls(
            host=os.environ.get("MCP_HOST", "127.0.0.1"),
            port=int(os.environ.get("MCP_PORT", "8000")),
            server_name=name,
            log_level=os.environ.get("LOG_LEVEL", "INFO"),
        )

    def validate(self) -> None:
        if not self.server_name:
            raise ConfigurationError("BLUE_TEAM_MCP_SERVER_NAME must not be empty")


@dataclass
class WazuhManagerConfig:
    """Wazuh Manager API connection parameters."""
    url: str = ""
    username: str = "wazuh-wui"
    password: str = ""
    verify_ssl: bool = True

    @classmethod
    def from_env(cls) -> "WazuhManagerConfig":
        return cls(
            url=os.environ.get("WAZUH_API_URL", "").rstrip("/"),
            username=os.environ.get("WAZUH_API_USER", "wazuh-wui"),
            password=os.environ.get("WAZUH_API_PASSWORD", ""),
            verify_ssl=_bool(os.environ.get("WAZUH_API_VERIFY_SSL", "true"), True),
        )

    def validate(self) -> None:
        """Reject a URL without a password; an unset URL disables the tools."""
        if self.url and not self.password:
            raise ConfigurationError(
                "WAZUH_API_URL is set but WAZUH_API_PASSWORD is empty -"
                "Manager API tools will fail."
            )


@dataclass
class WazuhIndexerConfig:
    """Wazuh Indexer / OpenSearch connection parameters."""
    url: str = ""
    username: str = "admin"
    password: str = ""
    verify_ssl: bool = True
    max_size: int = 10000

    @classmethod
    def from_env(cls) -> "WazuhIndexerConfig":
        return cls(
            url=os.environ.get("WAZUH_INDEXER_URL", "").rstrip("/"),
            username=os.environ.get("WAZUH_INDEXER_USER", "admin"),
            password=os.environ.get("WAZUH_INDEXER_PASSWORD", ""),
            verify_ssl=_bool(os.environ.get("WAZUH_INDEXER_VERIFY_SSL", "true"), True),
            max_size=int(os.environ.get("WAZUH_INDEXER_MAX_SIZE", "10000")),
        )

    def validate(self) -> None:
        if not self.url:
            raise ConfigurationError(
                "WAZUH_INDEXER_URL is required - Indexer tools cannot function without it."
            )
        if not self.password:
            raise ConfigurationError(
                "WAZUH_INDEXER_PASSWORD is required - Indexer tools cannot authenticate."
            )


@dataclass
class ThreatIntelConfig:
    """External threat-intelligence API keys and endpoints."""
    # CrowdSec
    crowdsec_api_key: str = ""
    crowdsec_cache_ttl: int = 900
    crowdsec_base_url: str = "https://cti.api.crowdsec.net"
    # GreyNoise
    greynoise_base_url: str = "https://api.greynoise.io/v3/community"
    # NetAPI compromised-check (no key; 30/min and 1,000/day per client IP)
    netapi_base_url: str = "https://netapi.com/api-json/"
    netapi_cache_ttl: int = 900
    # ThreatFox
    threatfox_api_key: str = ""
    threatfox_cache_ttl: int = 900
    threatfox_base_url: str = "https://threatfox-api.abuse.ch/api/v1/"
    # AbuseIPDB
    abuseipdb_api_key: str = ""
    abuseipdb_base_url: str = "https://api.abuseipdb.com/api/v2"
    abuseipdb_cache_ttl: int = 900          # 15 min: score moves as reports land
    abuseipdb_reporting_enabled: bool = False
    abuseipdb_exclude: str = ""             # comma-separated IPs/CIDRs never reported
    abuseipdb_report_min_interval: float = 1.0
    abuseipdb_report_max_per_call: int = 50
    abuseipdb_plan: str = "premium"        # configured reference; response headers win
    abuseipdb_quota_reserve: int = 100      # capacity kept for interactive work
    abuseipdb_bootstrap_concurrency: int = 1  # until the first quota header is seen
    abuseipdb_bootstrap_budget: int = 5       # total local requests before a header
    # VirusTotal
    virustotal_api_key: str = ""
    virustotal_base_url: str = "https://www.virustotal.com/api/v3"
    virustotal_cache_ttl: int = 3600
    virustotal_rate_per_minute: int = 4       # provider quota, not the local budget
    virustotal_daily_limit: int = 500         # provider quota, not the local budget
    virustotal_budget: int = 0                 # 0 = fail-closed until an operator initializes state
    virustotal_budget_hours: float = 8.0      # authorized arm window
    virustotal_state_path: str = "/var/log/blue-team-mcp/virustotal_quota.db"
    virustotal_autoinit: bool = False          # opt-in: create missing state at first request
    virustotal_auto_rearm: bool = True         # renew an expired arm window from the stored policy
    virustotal_ioc_sharing: bool = False       # opt-in: allow verified attacker IOCs to leave
    external_enrichment_enabled: bool = False  # opt-in: allow any outbound provider lookup
    virustotal_attribution_exclude: str = ""  # comma-separated IPs/CIDRs never sent to VT
    virustotal_allowed_hosts: str = "www.virustotal.com"
    virustotal_max_response_bytes: int = 2_000_000
    # Netra
    netra_api_key: str = ""
    netra_verify_ssl: bool = False
    netra_base_url: str = "https://netra.fbi.gov:8013/api/v1"
    netra_min_interval: float = 30.0     # seconds between Netra lookups
    # Argus
    argus_api_key: str = ""
    argus_verify_ssl: bool = False
    argus_base_url: str = "http://localhost:8088/lookup-jobs"
    argus_min_interval: float = 30.0     # seconds between Argus lookups
    # RDAP / crt.sh
    rdap_base_url: str = "https://rdap.org"
    crtsh_base_url: str = "https://crt.sh"
    # AlienVault OTX
    otx_cache_ttl: int = 1800
    otx_base_url: str = "https://otx.alienvault.com"
    # URLhaus
    urlhaus_cache_ttl: int = 1800
    urlhaus_base_url: str = "https://urlhaus-api.abuse.ch/v1/"
    # HudsonRock (stealer logs)
    hudsonrock_base_url: str = "https://cavalier.hudsonrock.com/api/json/v2"
    # offensive.agency (public tracker; no key)
    offensive_agency_base_url: str = "https://www.offensive.agency/api/v1"
    offensive_agency_cache_ttl: int = 21600
    offensive_agency_max_response_bytes: int = 2_000_000
    # RapidAPI capability lookups (IP blacklist, IOC search, breach check, bulk IP intel)
    rapidapi_key: str = ""
    rapidapi_cache_ttl: int = 604800          # 7 days: the binding limit is 100/month, not staleness
    rapidapi_monthly_cap: int = 100           # account-wide hard limit, shared by every product
    rapidapi_budget: int = 0                  # 0 = fail-closed, armed per incident window
    rapidapi_budget_hours: float = 8.0            # one shift; a restart mid-incident is worse than a long window
    rapidapi_cache_path: str = ""
    rapidapi_raw_whois: bool = True                # documented PII exemption, bulk only.
    rapidapi_min_interval: float = 0.25       # seconds between RapidAPI requests; 7.0 where the plan requires it

    @classmethod
    def from_env(cls) -> "ThreatIntelConfig":
        return cls(
            crowdsec_api_key=os.environ.get("CROWDSEC_API_KEY", ""),
            crowdsec_cache_ttl=int(os.environ.get("CROWDSEC_CACHE_TTL", "900")),
            crowdsec_base_url=os.environ.get("CROWDSEC_BASE_URL", "https://cti.api.crowdsec.net"),
            greynoise_base_url=os.environ.get("GREYNOISE_BASE_URL", "https://api.greynoise.io/v3/community"),
            netapi_base_url=os.environ.get("NETAPI_BASE_URL", "https://netapi.com/api-json/"),
            netapi_cache_ttl=int(os.environ.get("NETAPI_CACHE_TTL", "900")),
            threatfox_api_key=os.environ.get("THREATFOX_API_KEY", ""),
            threatfox_cache_ttl=int(os.environ.get("THREATFOX_CACHE_TTL", "900")),
            threatfox_base_url=os.environ.get("THREATFOX_BASE_URL", "https://threatfox-api.abuse.ch/api/v1/"),
            abuseipdb_api_key=os.environ.get("ABUSEIPDB_API_KEY", ""),
            abuseipdb_base_url=os.environ.get("ABUSEIPDB_BASE_URL", "https://api.abuseipdb.com/api/v2"),
            abuseipdb_cache_ttl=int(os.environ.get("ABUSEIPDB_CACHE_TTL", "900")),
            abuseipdb_reporting_enabled=_bool(os.environ.get(
                "BLUETEAM_ABUSEIPDB_REPORTING_ENABLED", "false")),
            abuseipdb_exclude=os.environ.get("BLUETEAM_ABUSEIPDB_EXCLUDE", ""),
            abuseipdb_report_min_interval=float(os.environ.get(
                "BLUETEAM_ABUSEIPDB_REPORT_MIN_INTERVAL", "1.0")),
            abuseipdb_report_max_per_call=int(os.environ.get(
                "BLUETEAM_ABUSEIPDB_REPORT_MAX_PER_CALL", "50")),
            abuseipdb_plan=_plan(os.environ.get("BLUETEAM_ABUSEIPDB_PLAN", "premium")),
            abuseipdb_quota_reserve=max(0, int(os.environ.get(
                "BLUETEAM_ABUSEIPDB_QUOTA_RESERVE", "100"))),
            abuseipdb_bootstrap_concurrency=max(1, int(os.environ.get(
                "BLUETEAM_ABUSEIPDB_BOOTSTRAP_CONCURRENCY", "1"))),
            abuseipdb_bootstrap_budget=max(1, int(os.environ.get(
                "BLUETEAM_ABUSEIPDB_BOOTSTRAP_BUDGET", "5"))),
            virustotal_api_key=os.environ.get("VIRUSTOTAL_API_KEY", ""),
            virustotal_base_url=os.environ.get("VIRUSTOTAL_BASE_URL", "https://www.virustotal.com/api/v3"),
            virustotal_cache_ttl=int(os.environ.get("VIRUSTOTAL_CACHE_TTL", "3600")),
            virustotal_rate_per_minute=int(os.environ.get("VIRUSTOTAL_RATE_PER_MINUTE", "4")),
            virustotal_daily_limit=int(os.environ.get("VIRUSTOTAL_DAILY_LIMIT", "500")),
            virustotal_budget=int(os.environ.get("BLUETEAM_VIRUSTOTAL_BUDGET", "0")),
            virustotal_budget_hours=float(os.environ.get(
                "BLUETEAM_VIRUSTOTAL_BUDGET_HOURS", "8")),
            virustotal_state_path=os.environ.get(
                "BLUETEAM_VIRUSTOTAL_STATE",
                "/var/log/blue-team-mcp/virustotal_quota.db"),
            virustotal_autoinit=_bool(
                os.environ.get("BLUETEAM_VIRUSTOTAL_AUTOINIT", "false"), False),
            virustotal_auto_rearm=_bool(
                os.environ.get("BLUETEAM_VIRUSTOTAL_AUTO_REARM", "true"), True),
            virustotal_ioc_sharing=_bool(
                os.environ.get("BLUETEAM_VIRUSTOTAL_IOC_SHARING", "false"), False),
            external_enrichment_enabled=_bool(
                os.environ.get("BLUETEAM_EXTERNAL_ENRICHMENT", "false"), False),
            virustotal_attribution_exclude=os.environ.get(
                "BLUETEAM_VIRUSTOTAL_ATTRIBUTION_EXCLUDE", ""),
            virustotal_allowed_hosts=os.environ.get(
                "VIRUSTOTAL_ALLOWED_HOSTS", "www.virustotal.com"),
            virustotal_max_response_bytes=int(os.environ.get(
                "VIRUSTOTAL_MAX_RESPONSE_BYTES", "2000000")),
            netra_api_key=os.environ.get("NETRA_API_KEY", ""),
            netra_verify_ssl=_bool(os.environ.get("NETRA_VERIFY_SSL", "false")),
            netra_base_url=os.environ.get("NETRA_BASE_URL", "https://netra.fbi.gov:8013/api/v1"),
            netra_min_interval=float(os.environ.get("NETRA_MIN_INTERVAL", "30")),
            argus_api_key=os.environ.get("ARGUS_API_KEY", ""),
            argus_verify_ssl=_bool(os.environ.get("ARGUS_VERIFY_SSL", "false")),
            argus_base_url=os.environ.get("ARGUS_BASE_URL", "http://localhost:8088/lookup-jobs"),
            argus_min_interval=float(os.environ.get("ARGUS_MIN_INTERVAL", "30")),
            rdap_base_url=os.environ.get("RDAP_BASE_URL", "https://rdap.org"),
            crtsh_base_url=os.environ.get("CRTSH_BASE_URL", "https://crt.sh"),
            otx_cache_ttl=int(os.environ.get("OTX_CACHE_TTL", "1800")),
            otx_base_url=os.environ.get("OTX_BASE_URL", "https://otx.alienvault.com"),
            urlhaus_cache_ttl=int(os.environ.get("URLHAUS_CACHE_TTL", "1800")),
            urlhaus_base_url=os.environ.get("URLHAUS_BASE_URL", "https://urlhaus-api.abuse.ch/v1/"),
            hudsonrock_base_url=os.environ.get("HUDSONROCK_BASE_URL", "https://cavalier.hudsonrock.com/api/json/v2"),
            offensive_agency_base_url=os.environ.get(
                "OFFENSIVE_AGENCY_BASE_URL", "https://www.offensive.agency/api/v1"),
            offensive_agency_cache_ttl=int(os.environ.get(
                "OFFENSIVE_AGENCY_CACHE_TTL", "21600")),
            offensive_agency_max_response_bytes=int(os.environ.get(
                "OFFENSIVE_AGENCY_MAX_RESPONSE_BYTES", "2000000")),
            rapidapi_key=os.environ.get("RAPIDAPI_KEY", ""),
            rapidapi_cache_ttl=int(os.environ.get("RAPIDAPI_CACHE_TTL", "604800")),
            rapidapi_monthly_cap=int(os.environ.get("BLUETEAM_RAPIDAPI_MONTHLY_CAP", "100")),
            rapidapi_budget=int(os.environ.get("BLUETEAM_RAPIDAPI_BUDGET", "0")),
            rapidapi_budget_hours=float(os.environ.get("BLUETEAM_RAPIDAPI_BUDGET_HOURS", "8")),
            rapidapi_cache_path=os.environ.get("BLUETEAM_RAPIDAPI_CACHE", ""),
            rapidapi_raw_whois=_bool(os.environ.get("BLUETEAM_RAPIDAPI_RAW_WHOIS", "true")),
            rapidapi_min_interval=float(os.environ.get("BLUETEAM_RAPIDAPI_MIN_INTERVAL", "0.25")),
        )

    def validate(self) -> None:
        """Reject negative intervals and budgets; absent keys leave tools unconfigured."""
        if self.netra_min_interval < 0:
            raise ConfigurationError("NETRA_MIN_INTERVAL must be >= 0")
        if self.argus_min_interval < 0:
            raise ConfigurationError("ARGUS_MIN_INTERVAL must be >= 0")
        if self.rapidapi_min_interval < 0:
            raise ConfigurationError("BLUETEAM_RAPIDAPI_MIN_INTERVAL must be >= 0")
        if self.rapidapi_budget < 0:
            raise ConfigurationError("BLUETEAM_RAPIDAPI_BUDGET must be >= 0")
        if self.rapidapi_budget_hours <= 0:
            raise ConfigurationError("BLUETEAM_RAPIDAPI_BUDGET_HOURS must be > 0")
        if self.rapidapi_monthly_cap <= 0:
            raise ConfigurationError("BLUETEAM_RAPIDAPI_MONTHLY_CAP must be > 0")
        if self.rapidapi_budget > self.rapidapi_monthly_cap:
            raise ConfigurationError(
                f"BLUETEAM_RAPIDAPI_BUDGET ({self.rapidapi_budget}) exceeds the account wide "
                f"BLUETEAM_RAPIDAPI_MONTHLY_CAP ({self.rapidapi_monthly_cap}); the excess would "
                f"be spent against a 429."
            )
        if self.virustotal_rate_per_minute <= 0:
            raise ConfigurationError("VIRUSTOTAL_RATE_PER_MINUTE must be > 0")
        if self.virustotal_daily_limit <= 0:
            raise ConfigurationError("VIRUSTOTAL_DAILY_LIMIT must be > 0")
        if self.virustotal_budget < 0:
            raise ConfigurationError("BLUETEAM_VIRUSTOTAL_BUDGET must be >= 0")
        if not math.isfinite(self.virustotal_budget_hours) or self.virustotal_budget_hours <= 0:
            raise ConfigurationError("BLUETEAM_VIRUSTOTAL_BUDGET_HOURS must be finite and > 0")
        if self.virustotal_autoinit and self.virustotal_budget <= 0:
            raise ConfigurationError(
                "BLUETEAM_VIRUSTOTAL_AUTOINIT requires BLUETEAM_VIRUSTOTAL_BUDGET > 0; "
                "an auto-created state must still carry an operator-set budget")
        if self.virustotal_budget > 0 and not self.virustotal_state_path:
            raise ConfigurationError(
                "BLUETEAM_VIRUSTOTAL_STATE must be set when the budget is positive")
        if self.virustotal_state_path and not os.path.isabs(self.virustotal_state_path):
            raise ConfigurationError("BLUETEAM_VIRUSTOTAL_STATE must be an absolute path")
        if self.virustotal_max_response_bytes <= 0:
            raise ConfigurationError("VIRUSTOTAL_MAX_RESPONSE_BYTES must be > 0")
        for token in (self.virustotal_attribution_exclude or "").split(","):
            token = token.strip()
            if not token:
                continue
            try:
                ipaddress.ip_network(token, strict=False)
            except ValueError as exc:
                raise ConfigurationError(
                    "BLUETEAM_VIRUSTOTAL_ATTRIBUTION_EXCLUDE must be a comma-separated "
                    f"list of IPs or CIDRs; {token!r} is invalid ({exc})") from exc
        try:
            validate_https_base_url(
                self.virustotal_base_url, self.virustotal_allowed_hosts,
                required_path="/api/v3")
        except ValueError as exc:
            raise ConfigurationError(f"VIRUSTOTAL_BASE_URL is invalid: {exc}") from exc
        if self.offensive_agency_cache_ttl < 0:
            raise ConfigurationError("OFFENSIVE_AGENCY_CACHE_TTL must be >= 0")
        if self.offensive_agency_max_response_bytes <= 0:
            raise ConfigurationError(
                "OFFENSIVE_AGENCY_MAX_RESPONSE_BYTES must be > 0")
        try:
            validate_https_base_url(
                self.offensive_agency_base_url, "www.offensive.agency",
                required_path="/api/v1")
        except ValueError as exc:
            raise ConfigurationError(
                f"OFFENSIVE_AGENCY_BASE_URL is invalid: {exc}") from exc


@dataclass
class MispConfig:
    """MISP threat-intelligence instance connection parameters.
    MISP is operator-owned internal infrastructure (same trust class as the
    Wazuh Manager / Indexer), so the public-IP SSRF guard is intentionally NOT
    applied to it.
    ``api_key`` is the MISP automation key. Both ``url`` and ``api_key`` must be
    present for the tools to run; ``enabled`` encodes that. ``verify_ssl`` maps
    to the per-pool ``verify`` flag in ``_get_client`` (the flag is part of the
    pool key), so pointing at a self-signed internal MISP never relaxes TLS
    verification for any other upstream.
    """
    url: str = ""
    api_key: str = ""
    verify_ssl: bool = True
    cache_ttl: int = 900          # reputation data does not change second-to-second
    min_interval: float = 1.0     # seconds between any two MISP requests
    max_concurrent: int = 2
    timeout: float = 20.0

    @classmethod
    def from_env(cls) -> "MispConfig":
        return cls(
            url=os.environ.get("MISP_URL", "").rstrip("/"),
            api_key=os.environ.get("MISP_API_KEY", ""),
            verify_ssl=_bool(os.environ.get("MISP_VERIFYCERT", "true"), True),
            cache_ttl=int(os.environ.get("MISP_CACHE_TTL", "900")),
            min_interval=float(os.environ.get("MISP_MIN_INTERVAL", "1.0")),
            max_concurrent=int(os.environ.get("MISP_MAX_CONCURRENT", "2")),
            timeout=float(os.environ.get("MISP_TIMEOUT", "20.0")),
        )

    def validate(self) -> None:
        """MISP is optional, only a half configured instance is fatal.
        A URL with no key makes every MISP tool fail at call time with a message
        that looks like an outage, so it is rejected at startup instead.
        """
        if self.url and not self.api_key:
            raise ConfigurationError(
                "MISP_URL is set but MISP_API_KEY is empty, MISP tools will fail."
            )
        if self.cache_ttl < 0:
            raise ConfigurationError("MISP_CACHE_TTL must be >= 0")
        if self.min_interval < 0:
            raise ConfigurationError("MISP_MIN_INTERVAL must be >= 0")
        if self.max_concurrent < 1:
            raise ConfigurationError("MISP_MAX_CONCURRENT must be >= 1")
        if self.timeout <= 0:
            raise ConfigurationError("MISP_TIMEOUT must be > 0")

    @property
    def enabled(self) -> bool:
        """True when both the URL and the API key are configured."""
        return bool(self.url and self.api_key)


@dataclass
class SangforConfig:
    """Sangfor blocklist integration parameters."""
    url: str = ""
    token: str = ""
    timeout: float = 15.0
    verify_ssl: bool = False
    min_interval: float = 5.0   # in seconds

    @classmethod
    def from_env(cls) -> "SangforConfig":
        return cls(
            url=os.environ.get("SANGFOR_BLOCKLIST_URL", "").rstrip("/"),
            token=os.environ.get("SANGFOR_BLOCKLIST_TOKEN", ""),
            timeout=float(os.environ.get("SANGFOR_BLOCKLIST_TIMEOUT", "15")),
            verify_ssl=_bool(os.environ.get("SANGFOR_BLOCKLIST_VERIFY_SSL", "false")),
            min_interval=float(os.environ.get("SANGFOR_MIN_INTERVAL", "5")),
        )

    def validate(self) -> None:
        if self.min_interval < 0:
            raise ConfigurationError("SANGFOR_MIN_INTERVAL must be >= 0")


@dataclass
class RedactionConfig:
    """PII redaction policy and layer toggles."""
    policy: str = "full"     # full | protect_victim | raw
    redact_pii: bool = True
    redact_emails: bool = True
    redact_domains: bool = True
    redact_locations: bool = True
    redact_identities: bool = True
    owned_domains: str = ""
    allow_runtime_domains: bool = False   # gate for blueteam_set_owned_domains
    allow_forensic_bypass: bool = False
    allow_identity_reveal: bool = False
    forensic_token: str = ""

    _VALID_POLICIES = frozenset({"full", "protect_victim", "raw"})

    @classmethod
    def from_env(cls) -> "RedactionConfig":
        return cls(
            policy=os.environ.get("BLUETEAM_REDACTION_POLICY", "full").strip().lower(),
            redact_pii=_bool(os.environ.get("BLUETEAM_REDACT_PII", "true"), True),
            redact_emails=_bool(os.environ.get("BLUETEAM_REDACT_EMAILS", "true"), True),
            redact_domains=_bool(os.environ.get("BLUETEAM_REDACT_DOMAINS", "true"), True),
            redact_locations=_bool(os.environ.get("BLUETEAM_REDACT_LOCATIONS", "true"), True),
            redact_identities=_bool(os.environ.get("BLUETEAM_REDACT_IDENTITIES", "true"), True),
            owned_domains=os.environ.get("BLUETEAM_OWNED_DOMAINS", ""),
            allow_runtime_domains=_bool(os.environ.get("BLUETEAM_ALLOW_RUNTIME_DOMAINS", "false")),
            allow_forensic_bypass=_bool(os.environ.get("BLUETEAM_ALLOW_FORENSIC_BYPASS", "false")),
            allow_identity_reveal=_bool(os.environ.get("BLUETEAM_ALLOW_IDENTITY_REVEAL", "false")),
            forensic_token=os.environ.get("BLUETEAM_FORENSIC_TOKEN", ""),
        )

    def validate(self) -> None:
        if self.policy not in self._VALID_POLICIES:
            raise ConfigurationError(
                f"BLUETEAM_REDACTION_POLICY={self.policy!r} is invalid. "
                f"Must be one of: {', '.join(sorted(self._VALID_POLICIES))}."
            )
        if self.policy == "raw" and not self.allow_forensic_bypass:
            raise ConfigurationError(
                "BLUETEAM_REDACTION_POLICY='raw' requires "
                "BLUETEAM_ALLOW_FORENSIC_BYPASS=true."
            )
        # Fail-safe: 'protect_victim' with no owned domains masks NOTHING (every
        # email/domain is treated as attacker). Fall back to 'full' to prevent
        # accidental PII leaks, so operators know to set owned domains.
        if self.policy == "protect_victim" and not self.owned_domains.strip():
            logger.warning(
                "BLUETEAM_REDACTION_POLICY='protect_victim' requires BLUETEAM_OWNED_DOMAINS, "
                "but it is empty - falling back to 'full' to prevent accidental PII leaks. "
                "Set BLUETEAM_OWNED_DOMAINS to a comma-separated list of your owned domains "
                "(e.g. tangerangkota.go.id)."
            )
            self.policy = "full"
        if self.allow_forensic_bypass and self.forensic_token:
            # Token is set, validate it's non-empty and reasonable length.
            if len(self.forensic_token) < 8:
                raise ConfigurationError(
                    "BLUETEAM_FORENSIC_TOKEN must be at least 8 characters."   # use openssl rand fot generate it.
                )
        if self.allow_identity_reveal and not self.forensic_token:
            logger.warning(
                "BLUETEAM_ALLOW_IDENTITY_REVEAL=true but BLUETEAM_FORENSIC_TOKEN is empty "
                "- reveal_identities calls will be refused."
            )


@dataclass
class AttackerRegistryConfig:
    """Attacker-IOC registry persistence (JSONL)."""
    path: str = ""
    ttl: int = 604800     # 7 days; 0 = never expire
    max_entries: int = 10000

    @classmethod
    def from_env(cls) -> "AttackerRegistryConfig":
        return cls(
            path=os.environ.get("BLUETEAM_ATTACKER_REGISTRY", ""),
            ttl=int(os.environ.get("BLUETEAM_ATTACKER_REGISTRY_TTL", "604800")),
            max_entries=int(os.environ.get("BLUETEAM_ATTACKER_REGISTRY_MAX", "10000")),
        )

    def validate(self) -> None:
        pass


@dataclass
class IOCStoreConfig:
    """IOC lifecycle store persistence (JSONL)."""
    path: str = ""
    max_entries: int = 50000

    @classmethod
    def from_env(cls) -> "IOCStoreConfig":
        return cls(
            path=os.environ.get("BLUETEAM_IOC_STORE", ""),
            max_entries=int(os.environ.get("BLUETEAM_IOC_STORE_MAX", "50000")),
        )

    def validate(self) -> None:
        pass


@dataclass
class OperationalConfig:
    """Operational hardening and lifecycle parameters."""
    export_retention_days: int = 0       # 0 = keep forever
    auto_promote_ips: bool = False
    export_dir: str = "/var/log/blue-team-mcp/exports"

    @classmethod
    def from_env(cls) -> "OperationalConfig":
        return cls(
            export_retention_days=int(os.environ.get("BLUETEAM_EXPORT_RETENTION_DAYS", "0")),
            auto_promote_ips=_bool(os.environ.get("BLUETEAM_AUTO_PROMOTE_IPS", "false")),
            export_dir=os.environ.get("BLUETEAM_EXPORT_DIR", "/var/log/blue-team-mcp/exports"),
        )

    def validate(self) -> None:
        if self.export_retention_days < 0:
            raise ConfigurationError("BLUETEAM_EXPORT_RETENTION_DAYS must be >= 0")


@dataclass
class AuditConfig:
    """Audit logging and rate-limiting parameters."""
    audit_log_path: str = ""
    rate_limit: int = 0                  # 0 = no rate limiting
    investigation_history: str = ""
    mitre_stix_url: str = (
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
        "refs/heads/master/enterprise-attack/enterprise-attack.json"
    )

    @classmethod
    def from_env(cls) -> "AuditConfig":
        return cls(
            audit_log_path=os.environ.get("BLUETEAM_AUDIT_LOG", ""),
            rate_limit=int(os.environ.get("BLUETEAM_RATE_LIMIT", "0")),
            investigation_history=os.environ.get("BLUETEAM_INVESTIGATION_HISTORY", ""),
            mitre_stix_url=os.environ.get(
                "MITRE_ATTACK_STIX",
                "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
                "refs/heads/master/enterprise-attack/enterprise-attack.json",
            ),
        )

    def validate(self) -> None:
        if self.rate_limit < 0:
            raise ConfigurationError("BLUETEAM_RATE_LIMIT must be >= 0")


@dataclass
class LimitsConfig:
    """Performance and safety limits."""
    character_limit: int = 100000
    # Per-file input ceiling for the document tools. Independent of character_limit:
    # the file may be 1 GB while the response stays capped at 100k characters.
    max_input_file_bytes: int = 1024 * 1024 * 1024
    http_timeout: float = 30.0
    allow_untruncated: bool = False
    max_log_lines: int = 2000

    @classmethod
    def from_env(cls) -> "LimitsConfig":
        return cls(
            character_limit=int(os.environ.get("BLUETEAM_CHARACTER_LIMIT", "100000")),
            max_input_file_bytes=(
                int(os.environ.get("BLUETEAM_MAX_INPUT_FILE_MB", "1024")) * 1024 * 1024
            ),
            http_timeout=float(os.environ.get("HTTP_TIMEOUT", "30.0")),
            allow_untruncated=_bool(os.environ.get("BLUETEAM_ALLOW_UNTRUNCATED", "false")),
            max_log_lines=2000,
        )

    def validate(self) -> None:
        if self.character_limit < 1000:
            raise ConfigurationError("BLUETEAM_CHARACTER_LIMIT must be at least 1000")
        cap_mb = self.max_input_file_bytes // (1024 * 1024)
        if not 1 <= cap_mb <= 4096:
            raise ConfigurationError(
                f"BLUETEAM_MAX_INPUT_FILE_MB must be between 1 and 4096 (got {cap_mb})"
            )
        if self.http_timeout <= 0:
            raise ConfigurationError("HTTP_TIMEOUT must be > 0")


@dataclass
class ToolGatingConfig:
    """Tool enable/disable and read-only enforcement."""
    disabled_tools: list[str] = field(default_factory=list)
    disabled_categories: list[str] = field(default_factory=list)
    read_only: bool = False

    @classmethod
    def from_env(cls) -> "ToolGatingConfig":
        tools_str = os.environ.get("WAZUH_DISABLED_TOOLS", "")
        categories_str = os.environ.get("WAZUH_DISABLED_CATEGORIES", "")
        return cls(
            disabled_tools=[t.strip() for t in tools_str.split(",") if t.strip()],
            disabled_categories=[c.strip() for c in categories_str.split(",") if c.strip()],
            read_only=_bool(os.environ.get("WAZUH_READ_ONLY", "false")),
        )

    def validate(self) -> None:
        pass


def _fastembed_rerank_models() -> Optional[set[str]]:
    """Cross-encoder model ids fastembed can actually load.
    Returns ``None`` when fastembed is not installed, so callers can tell
    "dependency absent" apart from "model name not in the registry". Only the
    installed fastembed's registry counts: a model on Hugging Face but absent
    here can never load, and the failure would otherwise only appear as a
    per-call ``unavailable:`` status.
    """
    try:
        from fastembed.rerank.cross_encoder import TextCrossEncoder
    except ImportError:
        return None
    return {entry["model"] for entry in TextCrossEncoder.list_supported_models()}


@dataclass
class RerankConfig:
    """Two stage retrieval reranker (BM25 recall -> cross-encoder rerank), ON by default.
    Tools expose a ``rerank`` flag whose default is per tool (see each tool's field) that
    re-scores BM25 candidates with a local ONNX cross-encoder
    (``BAAI/bge-reranker-base``, MIT, ~1.0 GB).
    Never a hosted API: query and document text never leave the process.
    Startup is fail-closed. With ``enabled=True``, an unsupported model name or a
    missing fastembed raises ConfigurationError at boot instead of silently
    ranking with BM25. Set ``BLUETEAM_RERANK_ENABLED=false`` to accept BM25-only.
    ``sha256`` pins the exact cached ONNX file; when set the model is never
    downloaded at runtime (air-gapped hosts stay air-gapped).
    ``allow_download`` (default false) puts the unpinned path behind the same
    ``local_files_only=True``; only a controlled bootstrap should ever enable it.
    ``model_path`` points at a VENDORED model directory already on disk (the layout
    ``huggingface_hub.snapshot_download`` writes: ``config.json`` plus ``onnx/model.onnx``
    and its tokenizer files). When set it is handed to fastembed as
    ``specific_model_path``, so the weights are read from that path and no download path
    is reachable at all, pinned or not. Combine with ``sha256`` for a vendor-and-pin
    deployment: the pin proves the file has not changed since it was hashed.
    ``normalize`` (default false) rescales cross-encoder output onto [0,1] before the
    lexical blend, which is what lets ``vector_weight`` reorder the result. It applies to
    the RAG fusion path only: a caller that does not fuse still receives the raw logit.
    """
    enabled: bool = True
    model: str = "BAAI/bge-reranker-base"
    cache_path: str = ""            # empty = fastembed default cache dir
    model_path: str = ""            # vendored model dir; empty = resolve via fastembed
    max_candidates: int = 100       # hard ceiling for the rerank_candidates tool param
    sha256: str = ""                # supply chain pin: sha256 of the cached ONNX fastembed loads
    allow_download: bool = False    # False = local_files_only; setup.sh is the bootstrap path
    normalize: bool = False         # True = [0,1] scores on the fusion path; raw logits elsewhere

    @classmethod
    def from_env(cls) -> "RerankConfig":
        return cls(
            enabled=_bool(os.environ.get("BLUETEAM_RERANK_ENABLED", "true")),
            model=os.environ.get("BLUETEAM_RERANK_MODEL", "BAAI/bge-reranker-base").strip(),
            cache_path=os.environ.get("BLUETEAM_RERANK_CACHE_PATH", ""),
            model_path=os.environ.get("BLUETEAM_RERANK_MODEL_PATH", "").strip(),
            max_candidates=int(os.environ.get("BLUETEAM_RERANK_MAX_CANDIDATES", "100")),
            sha256=os.environ.get("BLUETEAM_RERANK_MODEL_SHA256", "").strip().lower(),
            allow_download=_bool(os.environ.get("BLUETEAM_RERANK_ALLOW_DOWNLOAD", "false")),
            normalize=_bool(os.environ.get("BLUETEAM_RERANK_NORMALIZE", "false")),
        )

    def validate(self) -> None:
        if self.enabled:
            from mcp_server.core.rerank import register_custom_models
            register_custom_models()
            supported = _fastembed_rerank_models()
            if supported is None:
                raise ConfigurationError(
                    "BLUETEAM_RERANK_ENABLED=true but fastembed is not installed, so "
                    "no cross-encoder can load. Install it (setup.sh does: "
                    "pip install 'fastembed>=0.5.0,<1.0.0') or set "
                    "BLUETEAM_RERANK_ENABLED=false to accept BM25-only ranking."
                )
            if self.model not in supported:
                raise ConfigurationError(
                    "BLUETEAM_RERANK_MODEL=%r is not in fastembed's cross-encoder "
                    "registry, so it can never load and the server would silently "
                    "rank with BM25 only. Supported models: %s. "
                    "Note BAAI/bge-reranker-v2-m3 is NOT supported by fastembed; "
                    "BAAI/bge-reranker-base (MIT) is the in-registry equivalent."
                    % (self.model, ", ".join(sorted(supported)))
                )
        if self.max_candidates < 1:
            raise ConfigurationError("BLUETEAM_RERANK_MAX_CANDIDATES must be >= 1")
        if self.model_path and not os.path.isdir(self.model_path):
            raise ConfigurationError(
                "BLUETEAM_RERANK_MODEL_PATH=%r is not an existing directory. Point it at a "
                "vendored model dir (the snapshot_download layout: config.json plus "
                "onnx/model.onnx and its tokenizer files)." % self.model_path
            )
        if self.model_path and not os.path.isfile(os.path.join(self.model_path, "onnx", "model.onnx")):
            raise ConfigurationError(
                "BLUETEAM_RERANK_MODEL_PATH=%r has no onnx/model.onnx. A flat copy of the "
                "ONNX file alone is not enough: fastembed also reads config.json and the "
                "tokenizer files from the same directory." % self.model_path
            )
        if self.sha256 and not re.fullmatch(r"[0-9a-f]{64}", self.sha256):
            raise ConfigurationError(
                "BLUETEAM_RERANK_MODEL_SHA256 must be a 64-char hex sha256 digest "
                "(got %r); regenerate with: sha256sum <cached .onnx>" % self.sha256
            )


@dataclass
class RAGConfig:
    """Local case-knowledge retrieval store (ONNX embeddings + SQLite).
    Retrieval over analyst-authored cases, confirmed false positives and
    converted IR playbooks. Two independent off-switches, mirroring the
    optional-store convention used by BLUETEAM_CASE_STORE:

    - ``enabled=False`` (default) keeps the whole subsystem dormant.
    - ``db_path=""`` (default) means no store is configured.

    Setting ``enabled=True`` with an empty ``db_path`` is a startup error, not
    a silent no-op: an operator who flipped the flag expects retrieval to work,
    so failing at boot beats returning empty results forever.

    **Egress guarantee**: embeddings are computed in-process by fastembed's
    ONNX runtime. The model is pre-downloaded by setup.sh into ``cache_path``;
    when ``allow_download`` is False (default) the embedder is constructed with
    ``local_files_only=True`` so no query or document text can reach HuggingFace.
    ``allow_download`` is the one knob that permits network access, and it is
    only needed for the first bootstrap.

    **The SQLite file holds attacker IOCs.** It must not be committed; see
    .gitignore. Chunks are stored unredacted on purpose, they are embedded
    locally and never leave the process. Redaction belongs on the output path.
    """
    enabled: bool = False
    # No default path: a store the operator did not configure is a store that
    # never silently accumulates attacker IOCs under a guessed location.
    db_path: str = ""
    model: str = "BAAI/bge-small-en-v1.5"
    cache_path: str = ""            # empty = fastembed default model cache
    max_candidates: int = 100       # Stage 1 recall (high recall, wide net)
    top_k: int = 10                 # Stage 3 default after rerank (high precision)
    max_chunks: int = 50000         # hard ceiling on corpus size
    chunk_chars: int = 1200
    chunk_overlap: int = 200
    # "sentences" | "paragraphs" | "length". "length" is the pre-chunker.py sliding
    # window, kept selectable so a deployment can revert without a code change.
    chunk_strategy: str = "sentences"
    # 1.0 is today's vector-only ranking. Below 1.0 blends in the term-weighted lexical
    # leg from core/term_sim.py. RAGFlow's own default is 0.3; this ships at 1.0 so the
    # blend is opt-in until it is measured on this corpus.
    vector_weight: float = 1.0
    allow_download: bool = False    # False = local_files_only, no network
    # True = a document spanning several chunks also gets a parent row holding the whole
    # text; children are matched, the parent is returned. Off keeps every row a chunk.
    parent_child: bool = False
    # True = NFKC the caller's query before retrieval, so a pasted full-width indicator
    # can match. NFKC is a no-op for ASCII, so false is the byte-identical raw path.
    query_normalize: bool = False
    sha256: str = ""                # supply chain pin: sha256 of the cached ONNX

    @classmethod
    def from_env(cls) -> "RAGConfig":
        return cls(
            enabled=_bool(os.environ.get("BLUETEAM_RAG_ENABLED", "false")),
            db_path=os.environ.get("BLUETEAM_RAG_DB", "").strip(),
            model=os.environ.get("BLUETEAM_RAG_MODEL", "BAAI/bge-small-en-v1.5").strip(),
            cache_path=os.environ.get("BLUETEAM_RAG_CACHE_PATH", "").strip(),
            max_candidates=int(os.environ.get("BLUETEAM_RAG_MAX_CANDIDATES", "100")),
            top_k=int(os.environ.get("BLUETEAM_RAG_TOP_K", "10")),
            max_chunks=int(os.environ.get("BLUETEAM_RAG_MAX_CHUNKS", "50000")),
            chunk_chars=int(os.environ.get("BLUETEAM_RAG_CHUNK_CHARS", "1200")),
            chunk_overlap=int(os.environ.get("BLUETEAM_RAG_CHUNK_OVERLAP", "200")),
            chunk_strategy=os.environ.get("BLUETEAM_RAG_CHUNK_STRATEGY", "sentences").strip().lower(),
            vector_weight=float(os.environ.get("BLUETEAM_RAG_VECTOR_WEIGHT", "1.0")),
            allow_download=_bool(os.environ.get("BLUETEAM_RAG_ALLOW_DOWNLOAD", "false")),
            parent_child=_bool(os.environ.get("BLUETEAM_RAG_PARENT_CHILD", "false")),
            query_normalize=_bool(os.environ.get("BLUETEAM_RAG_QUERY_NORMALIZE", "false")),
            sha256=os.environ.get("BLUETEAM_RAG_MODEL_SHA256", "").strip().lower(),
        )

    def validate(self) -> None:
        if self.enabled and not self.db_path:
            raise ConfigurationError(
                "BLUETEAM_RAG_ENABLED=true requires BLUETEAM_RAG_DB to be set "
                "(an enabled retrieval store with no path can only return empty results)."
            )
        if self.db_path and not os.path.isabs(self.db_path):
            raise ConfigurationError(
                f"BLUETEAM_RAG_DB must be an absolute path (got {self.db_path!r})"
            )
        if self.enabled and not self.model:
            raise ConfigurationError(
                "BLUETEAM_RAG_MODEL must not be empty when BLUETEAM_RAG_ENABLED=true"
            )
        if self.top_k < 1:
            raise ConfigurationError("BLUETEAM_RAG_TOP_K must be >= 1")
        if self.max_candidates < self.top_k:
            raise ConfigurationError(
                f"BLUETEAM_RAG_MAX_CANDIDATES ({self.max_candidates}) must be >= "
                f"BLUETEAM_RAG_TOP_K ({self.top_k}) - recall stage cannot be "
                "narrower than the precision stage."
            )
        if self.max_chunks < 1:
            raise ConfigurationError("BLUETEAM_RAG_MAX_CHUNKS must be >= 1")
        if self.chunk_chars < 200:
            raise ConfigurationError("BLUETEAM_RAG_CHUNK_CHARS must be >= 200")
        if not (0 <= self.chunk_overlap < self.chunk_chars):
            raise ConfigurationError(
                f"BLUETEAM_RAG_CHUNK_OVERLAP must be 0 <= overlap < chunk_chars "
                f"(got {self.chunk_overlap} vs {self.chunk_chars})"
            )
        if self.chunk_strategy not in ("sentences", "paragraphs", "length"):
            raise ConfigurationError(
                "BLUETEAM_RAG_CHUNK_STRATEGY must be 'sentences', 'paragraphs' or "
                f"'length' (got {self.chunk_strategy!r})"
            )
        if not 0.0 <= self.vector_weight <= 1.0:
            raise ConfigurationError(
                "BLUETEAM_RAG_VECTOR_WEIGHT must be 0.0 <= weight <= 1.0 "
                f"(got {self.vector_weight})"
            )
        if self.sha256 and not re.fullmatch(r"[0-9a-f]{64}", self.sha256):
            raise ConfigurationError(
                "BLUETEAM_RAG_MODEL_SHA256 must be a 64-char hex sha256 digest "
                "(got %r); regenerate with: sha256sum <cached .onnx>" % self.sha256
            )


# Namespace and tenant names only ever feed a hash input, never SQL or a path, so
# this is about stable identity rather than injection. Kept narrow so a typo in a
# deployment variable is loud at startup instead of producing a second partition.
_IDENTITY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")

_SQLITE_MAGIC = b"SQLite format 3\x00"
_PROBE_PREFIX = ".blue-team-mem-probe"


def _mkdir_private(directory: pathlib.Path) -> None:
    """Create ``directory`` and every missing ancestor with mode 0700.

    ``Path.mkdir(parents=True)`` applies its mode to the leaf only, so a missing
    ``.../blue-team-mcp`` under a missing parent would leave that parent at the
    process umask. Each level is created explicitly instead.
    """
    missing: list[pathlib.Path] = []
    cursor = directory
    while not cursor.exists():
        missing.append(cursor)
        if cursor.parent == cursor:
            break
        cursor = cursor.parent
    for level in reversed(missing):
        os.mkdir(level, 0o700)


def _probe_writable(directory: pathlib.Path) -> None:
    """Prove ``directory`` accepts a file, then remove the probe.

    A permission bit is not evidence: the effective uid may lack write access, or the
    filesystem may be read-only. The probe is uniquely named, created 0600, and
    unlinked on every path including failure. It is never the database.
    """
    import secrets
    probe = directory / f"{_PROBE_PREFIX}-{os.getpid()}-{secrets.token_hex(4)}"
    try:
        fd = os.open(probe, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError as exc:
        raise ConfigurationError(
            f"Memory store directory {directory} is not writable by this process "
            f"({exc.strerror}). Give the service user write access to it, or point "
            "BLUETEAM_MEM_DB at a directory that user owns."
        ) from exc
    os.close(fd)
    try:
        os.unlink(probe)
    except OSError:
        logger.warning("Memory store probe file %s could not be removed", probe)


@dataclass
class MemoryConfig:
    """Typed investigation memory store (core/memory_store.py).
    Off by default with no default path: the store holds subject-linked
    investigation text, so enabling it is an explicit operator decision, and an
    enabled store with no path is a startup error rather than a silent no-op.
    Capacity is enforced at write time; TTL and consolidation land with the code
    that enforces them.
    """
    enabled: bool = False
    # No default path: memory written to a guessed location is invisible state.
    db_path: str = ""
    # Per-subject write-time bound. Until consolidation exists, this is what stops
    # one subject's repeated verdicts from growing without limit.
    max_units_per_subject: int = 50
    # Retention window, from the last confirmation. 0 keeps units forever, the same
    # convention as BLUETEAM_IOC_STORE_TTL and BLUETEAM_FALSE_POSITIVE_TTL.
    ttl_seconds: int = 7776000
    # Result memory (core/memory_store.py payload/memo/memory_ref, driven by
    # core/memory_engine.py). Separate switch from ``enabled``: units and cached
    # results have different retention and can be enabled independently.
    memo_enabled: bool = False
    # Identity dimensions of the security partition. A namespace identifies the
    # cluster whose data answered the query; there is no hostname fallback, because
    # two clusters behind one host, or one cluster behind a changing host, both make
    # the hostname the wrong discriminator.
    data_namespace: str = ""
    tenant_id: str = "default"
    memo_ttl_seconds: int = 300
    # L2 analysis retention, independent of the snapshot cache: an analysis is the
    # record of a conclusion, a snapshot is a short-lived copy of one tool result.
    # 0 means the row is written already expired, matching the memo TTL convention.
    analysis_ttl_seconds: int = 7776000
    # Provisioning assumption, not a measured watermark: the age at which a closed
    # window is treated as settled. Real Wazuh ingest delay is unmeasured here.
    memo_ingest_lag_seconds: int = 900
    memo_max_rows: int = 2000
    payload_max_bytes: int = 131072
    memo_db_busy_ms: int = 250

    @classmethod
    def from_env(cls) -> "MemoryConfig":
        return cls(
            enabled=_bool(os.environ.get("BLUETEAM_MEM_ENABLED", "false")),
            db_path=os.environ.get("BLUETEAM_MEM_DB", "").strip(),
            max_units_per_subject=int(os.environ.get("BLUETEAM_MEM_MAX_UNITS_PER_SUBJECT", "50")),
            ttl_seconds=int(os.environ.get("BLUETEAM_MEM_TTL", "7776000")),
            memo_enabled=_bool(os.environ.get("BLUETEAM_MEMO_ENABLED", "false")),
            data_namespace=os.environ.get("BLUETEAM_DATA_NAMESPACE", "").strip(),
            tenant_id=os.environ.get("BLUETEAM_TENANT_ID", "default").strip() or "default",
            memo_ttl_seconds=int(os.environ.get("BLUETEAM_MEMO_TTL_SECONDS", "300")),
            analysis_ttl_seconds=int(
                os.environ.get("BLUETEAM_ANALYSIS_TTL_SECONDS", "7776000")),
            memo_ingest_lag_seconds=int(
                os.environ.get("BLUETEAM_MEMO_INGEST_LAG_SECONDS", "900")),
            memo_max_rows=int(os.environ.get("BLUETEAM_MEMO_MAX_ROWS", "2000")),
            payload_max_bytes=int(os.environ.get("BLUETEAM_PAYLOAD_MAX_BYTES", "131072")),
            memo_db_busy_ms=int(os.environ.get("BLUETEAM_MEMO_DB_BUSY_MS", "250")),
        )

    def validate(self) -> None:
        if self.enabled and not self.db_path:
            raise ConfigurationError(
                "BLUETEAM_MEM_ENABLED=true requires BLUETEAM_MEM_DB to be set "
                "(an enabled memory store with no path can only return empty results)."
            )
        if self.db_path and not os.path.isabs(self.db_path):
            raise ConfigurationError(
                f"BLUETEAM_MEM_DB must be an absolute path (got {self.db_path!r})"
            )
        if self.max_units_per_subject < 1:
            raise ConfigurationError("BLUETEAM_MEM_MAX_UNITS_PER_SUBJECT must be >= 1")
        if self.ttl_seconds < 0:
            raise ConfigurationError("BLUETEAM_MEM_TTL must be >= 0 (0 keeps units forever)")

        if self.memo_enabled:
            if not self.db_path:
                raise ConfigurationError(
                    "BLUETEAM_MEMO_ENABLED=true requires BLUETEAM_MEM_DB to be set"
                )
            if not self.data_namespace:
                raise ConfigurationError(
                    "BLUETEAM_MEMO_ENABLED=true requires BLUETEAM_DATA_NAMESPACE. "
                    "There is no hostname fallback: name the cluster whose data answers "
                    "the query, so a cached result cannot cross clusters."
                )
        for flag, value in (("BLUETEAM_DATA_NAMESPACE", self.data_namespace),
                            ("BLUETEAM_TENANT_ID", self.tenant_id)):
            if value and not _IDENTITY_RE.fullmatch(value):
                raise ConfigurationError(
                    f"{flag} must match {_IDENTITY_RE.pattern} (got {value!r})"
                )
        if self.memo_ttl_seconds < 0:
            raise ConfigurationError("BLUETEAM_MEMO_TTL_SECONDS must be >= 0")
        if self.memo_enabled and self.memo_ttl_seconds == 0:
            # A zero snapshot TTL writes rows whose expires_at equals their created_at,
            # so every read rejects them: the cache stores and can never serve. That is
            # indistinguishable from a broken cache, so it fails at boot instead.
            # ANALYSIS_TTL_SECONDS=0 keeps its different, documented meaning.
            raise ConfigurationError(
                "BLUETEAM_MEMO_TTL_SECONDS=0 writes snapshot rows that are already "
                "expired, so result memory could never serve a replay. Set it to a "
                "positive number of seconds, or leave BLUETEAM_MEMO_ENABLED=false to "
                "keep result caching off."
            )
        if self.analysis_ttl_seconds < 0:
            raise ConfigurationError(
                "BLUETEAM_ANALYSIS_TTL_SECONDS must be >= 0 (0 writes an analysis "
                "already expired, matching the memo TTL convention)")
        if self.memo_ingest_lag_seconds < 0:
            raise ConfigurationError("BLUETEAM_MEMO_INGEST_LAG_SECONDS must be >= 0")
        if self.memo_max_rows < 1:
            raise ConfigurationError("BLUETEAM_MEMO_MAX_ROWS must be >= 1")
        if not 1024 <= self.payload_max_bytes <= 1048576:
            raise ConfigurationError(
                "BLUETEAM_PAYLOAD_MAX_BYTES must be 1024 <= n <= 1048576 "
                f"(got {self.payload_max_bytes})"
            )
        if not 1 <= self.memo_db_busy_ms <= 60000:
            raise ConfigurationError("BLUETEAM_MEMO_DB_BUSY_MS must be 1 <= n <= 60000")

    def filesystem_check(self) -> None:
        """Prove the configured store is usable, without touching an existing database.

        Called once at startup, after ``validate()``. Value validation cannot see a
        read-only directory, a database owned by another user, or a file that is not a
        database at all; without this check those surface long after boot as a per-call
        ``unavailable: ...`` status, which reads like a memory bug rather than a
        deployment mistake.

        Creating happens only for a path that does not exist yet and only while a
        switch is on: every new directory is 0700 and the new database is 0600. An
        existing file is opened read-only and left exactly as found - never chmodded,
        chowned, replaced, initialised, checkpointed or deleted. An unsafe state raises
        ``ConfigurationError`` naming the remedy instead.
        """
        if not self.db_path:
            return
        path = pathlib.Path(self.db_path)
        if path.is_symlink():
            raise ConfigurationError(
                f"BLUETEAM_MEM_DB {path} is a symlink. Point it at the database file "
                "itself, so the path cannot be swapped between validation and use."
            )
        if path.exists() and path.is_dir():
            raise ConfigurationError(
                f"BLUETEAM_MEM_DB {path} is a directory. It must name the database file."
            )
        if path.exists() and not path.is_file():
            raise ConfigurationError(
                f"BLUETEAM_MEM_DB {path} is not a regular file."
            )
        if not (self.enabled or self.memo_enabled):
            # Configured but switched off: check the shape of the path, provision nothing.
            return

        parent = path.parent
        if not parent.exists():
            try:
                _mkdir_private(parent)
            except OSError as exc:
                raise ConfigurationError(
                    f"Cannot create memory store directory {parent} ({exc.strerror}). "
                    "Create it as the service user with mode 0700, then restart."
                ) from exc
            logger.info("Created memory store directory %s (mode 0700)", parent)
        elif not parent.is_dir():
            raise ConfigurationError(
                f"Memory store parent {parent} is not a directory."
            )
        _probe_writable(parent)

        if path.exists():
            self._check_existing_database(path)
        else:
            self._create_database(path)

    def _check_existing_database(self, path: pathlib.Path) -> None:
        """Refuse an unusable database and never repair it."""
        info = path.stat()
        if info.st_size == 0:
            raise ConfigurationError(
                f"BLUETEAM_MEM_DB {path} exists but is 0 bytes, so it is not a database. "
                "Remove the file if it is leftover, or point BLUETEAM_MEM_DB at the real "
                "database. It is never initialised in place."
            )
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o077:
            raise ConfigurationError(
                f"BLUETEAM_MEM_DB {path} is mode {mode:04o}: readable or writable beyond "
                f"its owner. Memory holds investigation history. Run `chmod 600 {path}` "
                "and restart; the server does not change the mode itself."
            )
        if info.st_uid != os.geteuid():
            raise ConfigurationError(
                f"BLUETEAM_MEM_DB {path} is owned by uid {info.st_uid}, not this process "
                f"(uid {os.geteuid()}). Run `chown {os.geteuid()} {path}` and restart, or "
                "start the server as the user that owns it."
            )
        with path.open("rb") as handle:
            header = handle.read(len(_SQLITE_MAGIC))
        if header != _SQLITE_MAGIC:
            raise ConfigurationError(
                f"BLUETEAM_MEM_DB {path} is not a SQLite database. Point the variable at "
                "the database file, or move this file aside; it is never overwritten."
            )

        wal = pathlib.Path(f"{path}-wal")
        shm = pathlib.Path(f"{path}-shm")
        if wal.exists() or shm.exists():
            # Normal for a WAL database. The check reads nothing from them and never
            # checkpoints, so they are left exactly as found.
            logger.info("Memory store %s has a WAL pair; leaving it in place", path.name)
        # immutable=1, not mode=ro: a read-only open of a WAL database still writes read
        # marks into -shm, and creates -wal/-shm when they are absent. Both mutate
        # database sidecars, which this check exists to avoid. An immutable open takes no
        # locks and touches nothing; page 1 is all a readiness check needs.
        uri = f"file:{quote(str(path))}?immutable=1"
        try:
            conn = sqlite3.connect(uri, uri=True)
            try:
                conn.execute("PRAGMA schema_version").fetchone()
            finally:
                conn.close()
        except sqlite3.Error as exc:
            raise ConfigurationError(
                f"BLUETEAM_MEM_DB {path} is not an openable SQLite database ({exc}). "
                "Restore it from a backup or point BLUETEAM_MEM_DB elsewhere; this "
                "check does not modify the file."
            ) from exc

    def _create_database(self, path: pathlib.Path) -> None:
        """Create the database with mode 0600, so there is no permissive window.

        Built beside the target and linked into place, so the configured path only
        ever appears fully initialised at 0600. Creating it in place would expose a
        0-byte file to a second process starting at the same moment, which is exactly
        the state this check refuses.
        """
        import secrets
        staging = pathlib.Path(f"{path}.init-{os.getpid()}-{secrets.token_hex(4)}")
        try:
            fd = os.open(staging, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            os.close(fd)
            conn = sqlite3.connect(str(staging))
            try:
                # An assignment, not a read: page 1 is written here, so the file is a
                # real database before it gets its final name.
                conn.execute("PRAGMA user_version = 0")
                conn.commit()
            finally:
                conn.close()
            try:
                os.link(staging, path)
            except FileExistsError:
                # Another process created it first; validate what it produced.
                self._check_existing_database(path)
                return
        except OSError as exc:
            raise ConfigurationError(
                f"Cannot create BLUETEAM_MEM_DB {path} ({exc.strerror})."
            ) from exc
        except sqlite3.Error as exc:
            raise ConfigurationError(
                f"BLUETEAM_MEM_DB {path} could not be initialised ({exc})."
            ) from exc
        finally:
            try:
                os.unlink(staging)
            except OSError:
                pass
        logger.info("Created memory store database %s (mode 0600)", path)


@dataclass
class SSRFConfig:
    """Outbound URL / SSRF guard configuration.
    ``allowed_internal_domains`` is a comma separated allowlist of internal
    domains the webshell checker (and future URL fetchers) may reach even when
    they resolve to non-public IPs (e.g. ``tangerangkota.go.id``). Any host not
    in this list must resolve only to public (``is_global``) IPs.
    """
    allowed_internal_domains: list[str] = field(default_factory=list)
    @classmethod
    def from_env(cls) -> "SSRFConfig":
        raw = os.environ.get("ALLOWED_INTERNAL_DOMAINS", "")
        return cls(
            allowed_internal_domains=[d.strip().lower() for d in raw.split(",") if d.strip()]
        )

    def validate(self) -> None:
        for d in self.allowed_internal_domains:
            if not re.fullmatch(r"[a-z0-9.-]+", d):
                raise ConfigurationError(
                    f"ALLOWED_INTERNAL_DOMAINS entry {d!r} is not a valid domain name."
                )


@dataclass
class YaraConfig:
    """YARA rule synthesis settings (blueteam_yara_rule_generate / _save).
    ``rules_dir`` is a STAGING directory. Rules written there are not loaded by
    Wazuh until an operator promotes them. Pointing this at a live rules.d path
    defeats the manual review step, so it defaults to a dedicated staging dir.
    """

    rules_dir: str = "/opt/yara_rules/yara_staging"

    @classmethod
    def from_env(cls) -> "YaraConfig":
        return cls(
            rules_dir=os.environ.get(
                "BLUETEAM_YARA_RULES_DIR", "/opt/yara_rules/yara_staging"
            ).strip(),
        )

    def validate(self) -> None:
        if not self.rules_dir:
            raise ConfigurationError("BLUETEAM_YARA_RULES_DIR must not be empty")
        if not os.path.isabs(self.rules_dir):
            raise ConfigurationError(
                f"BLUETEAM_YARA_RULES_DIR must be an absolute path (got {self.rules_dir!r})"
            )


@dataclass
class SigmaConfig:
    """Sigma rule synthesis settings (blueteam_sigma_rule_generate / _save).
    ``rules_dir`` is a STAGING directory, same contract as YaraConfig: nothing
    written there is loaded by an engine until an operator promotes the file.
    ``verify_fields`` and ``check_existing`` are the operator-level defaults for
    the per-call flags. Turn them off globally only if the Indexer or Manager API
    is unreachable and the drafts are still wanted.
    """

    rules_dir: str = "/opt/sigma_rules/sigma_staging"
    verify_fields: bool = True
    check_existing: bool = True
    # OpenSearch artifact target for blueteam_sigma_rule_convert. The pySigma
    # backend defaults to 'beats-*', which is wrong for Wazuh on every format
    # that embeds an index name (monitor, saved_search).
    index_pattern: str = "wazuh-alerts-*"
    monitor_interval: int = 5

    @classmethod
    def from_env(cls) -> "SigmaConfig":
        return cls(
            rules_dir=os.environ.get(
                "BLUETEAM_SIGMA_RULES_DIR", "/opt/sigma_rules/sigma_staging"
            ).strip(),
            verify_fields=_bool(os.environ.get("BLUETEAM_SIGMA_VERIFY_FIELDS", ""), True),
            check_existing=_bool(os.environ.get("BLUETEAM_SIGMA_CHECK_EXISTING", ""), True),
            index_pattern=os.environ.get(
                "BLUETEAM_SIGMA_INDEX_PATTERN", "wazuh-alerts-*"
            ).strip(),
            monitor_interval=int(
                os.environ.get("BLUETEAM_SIGMA_MONITOR_INTERVAL", "5")
            ),
        )

    def validate(self) -> None:
        if not self.rules_dir:
            raise ConfigurationError("BLUETEAM_SIGMA_RULES_DIR must not be empty")
        if not os.path.isabs(self.rules_dir):
            raise ConfigurationError(
                f"BLUETEAM_SIGMA_RULES_DIR must be an absolute path (got {self.rules_dir!r})"
            )
        if not self.index_pattern:
            raise ConfigurationError("BLUETEAM_SIGMA_INDEX_PATTERN must not be empty")
        if not (1 <= self.monitor_interval <= 1440):
            raise ConfigurationError(
                f"BLUETEAM_SIGMA_MONITOR_INTERVAL must be 1-1440 minutes "
                f"(got {self.monitor_interval})"
            )


@dataclass
class ClusterConfig:
    """Alert-entity clustering settings (blueteam_alert_cluster).
    Disabled by default: the store is a new on-disk artifact and the optional
    scikit-learn dependency is absent on a plain install, so enabling it is an
    explicit operator decision. ``enabled`` with no ``store_path`` is fatal at
    startup an enabled cluster subsystem that cannot persist a fit can only
    return noise. ``max_fits`` is a capacity ceiling, not a retention
    guarantee: the store keeps the newest fits by observation window, and
    time-based retention is a separate policy.
    """
    enabled: bool = False
    store_path: str = ""
    store_max: int = 20000
    ttl_seconds: int = 86400
    max_fits: int = 100
    min_cluster_size: int = 5
    min_samples: int = 3
    assign_factor: float = 1.0
    lineage_min_fits: int = 2
    lineage_match_factor: float = 1.5
    lineage_min_points: int = 3
    lineage_shift_z: float = 2.5
    lineage_tactic_shift: float = 0.25

    @classmethod
    def from_env(cls) -> "ClusterConfig":
        return cls(
            enabled=_bool(os.environ.get("BLUETEAM_CLUSTER_ENABLED", "false"), False),
            store_path=os.environ.get("BLUETEAM_CLUSTER_STORE", "").strip(),
            store_max=int(os.environ.get("BLUETEAM_CLUSTER_STORE_MAX", "20000")),
            ttl_seconds=int(os.environ.get("BLUETEAM_CLUSTER_TTL", "86400")),
            max_fits=int(os.environ.get("BLUETEAM_CLUSTER_MAX_FITS", "100")),
            min_cluster_size=int(os.environ.get("BLUETEAM_CLUSTER_MIN_SIZE", "5")),
            min_samples=int(os.environ.get("BLUETEAM_CLUSTER_MIN_SAMPLES", "3")),
            assign_factor=float(os.environ.get("BLUETEAM_CLUSTER_ASSIGN_FACTOR", "1.0")),
            lineage_min_fits=int(os.environ.get("BLUETEAM_CLUSTER_LINEAGE_MIN_FITS", "2")),
            lineage_match_factor=float(
                os.environ.get("BLUETEAM_CLUSTER_LINEAGE_MATCH_FACTOR", "1.5")),
            lineage_min_points=int(os.environ.get("BLUETEAM_CLUSTER_LINEAGE_MIN_POINTS", "3")),
            lineage_shift_z=float(os.environ.get("BLUETEAM_CLUSTER_LINEAGE_SHIFT_Z", "2.5")),
            lineage_tactic_shift=float(
                os.environ.get("BLUETEAM_CLUSTER_LINEAGE_TACTIC_SHIFT", "0.25")),
        )

    def validate(self) -> None:
        if self.enabled and not self.store_path:
            raise ConfigurationError(
                "BLUETEAM_CLUSTER_ENABLED=true requires BLUETEAM_CLUSTER_STORE "
                "(an absolute path); a fit that cannot persist cannot be assigned against."
            )
        if self.store_path and not os.path.isabs(self.store_path):
            raise ConfigurationError(
                f"BLUETEAM_CLUSTER_STORE must be an absolute path (got {self.store_path!r})"
            )
        if self.store_max < 1:
            raise ConfigurationError("BLUETEAM_CLUSTER_STORE_MAX must be >= 1")
        if self.ttl_seconds < 0:
            raise ConfigurationError("BLUETEAM_CLUSTER_TTL must be >= 0 (0 disables expiry)")
        if not 10 <= self.max_fits <= 1000:
            raise ConfigurationError("BLUETEAM_CLUSTER_MAX_FITS must be 10-1000")
        if self.min_cluster_size < 2:
            raise ConfigurationError("BLUETEAM_CLUSTER_MIN_SIZE must be >= 2")
        if self.min_samples < 1:
            raise ConfigurationError("BLUETEAM_CLUSTER_MIN_SAMPLES must be >= 1")
        if self.assign_factor <= 0:
            raise ConfigurationError("BLUETEAM_CLUSTER_ASSIGN_FACTOR must be > 0")
        if self.lineage_min_fits < 2:
            raise ConfigurationError("BLUETEAM_CLUSTER_LINEAGE_MIN_FITS must be >= 2")
        if self.lineage_match_factor <= 0:
            raise ConfigurationError("BLUETEAM_CLUSTER_LINEAGE_MATCH_FACTOR must be > 0")
        if self.lineage_min_points < 2:
            raise ConfigurationError("BLUETEAM_CLUSTER_LINEAGE_MIN_POINTS must be >= 2")
        if self.lineage_shift_z <= 0:
            raise ConfigurationError("BLUETEAM_CLUSTER_LINEAGE_SHIFT_Z must be > 0")
        if not 0 < self.lineage_tactic_shift < 2:
            raise ConfigurationError("BLUETEAM_CLUSTER_LINEAGE_TACTIC_SHIFT must be in (0, 2)")


@dataclass
class ForecastConfig:
    """Tactic sequence forecasting settings (blueteam_tactic_forecast).
    Disabled by default: the store is a new on-disk corpus and the optional
    hmmlearn dependency is absent on a plain install. ``enabled`` with no
    ``store_path`` is fatal at startup an enabled forecaster that cannot
    persist its corpus can only return noise. ``retention_days`` is deliberately
    long: the corpus is the evidence the next retrain learns from, so it must
    outlive the cluster store's 24h fit TTL.
    ``max_hits`` bounds a paged fetch independently of ``store_max``: retrieval
    and storage serve different purposes. ``require_complete_corpus`` refuses a
    fit whenever the fetch or the store truncated the window.
    """
    enabled: bool = False
    store_path: str = ""
    store_max: int = 200000
    retention_days: int = 365
    fetch_page_size: int = 1000
    max_hits: int = 100000
    require_complete_corpus: bool = False
    alpha: float = 1.0
    min_sequences: int = 5
    min_transitions: int = 20
    min_support: int = 3
    hmm_components: int = 4
    hmm_min_sequences: int = 15
    hmm_iter: int = 50
    hmm_seed: int = 42
    volume_min_buckets: int = 48
    volume_components: int = 3
    volume_horizon_buckets: int = 24
    volume_context_buckets: int = 24

    @classmethod
    def from_env(cls) -> "ForecastConfig":
        return cls(
            enabled=_bool(os.environ.get("BLUETEAM_FORECAST_ENABLED", "false"), False),
            store_path=os.environ.get("BLUETEAM_FORECAST_STORE", "").strip(),
            store_max=int(os.environ.get("BLUETEAM_FORECAST_STORE_MAX", "200000")),
            retention_days=int(os.environ.get("BLUETEAM_FORECAST_RETENTION_DAYS", "365")),
            fetch_page_size=int(os.environ.get("BLUETEAM_FORECAST_FETCH_PAGE_SIZE", "1000")),
            max_hits=int(os.environ.get("BLUETEAM_FORECAST_MAX_HITS", "100000")),
            require_complete_corpus=_bool(
                os.environ.get("BLUETEAM_FORECAST_REQUIRE_COMPLETE_CORPUS", "false"), False),
            alpha=float(os.environ.get("BLUETEAM_FORECAST_ALPHA", "1.0")),
            min_sequences=int(os.environ.get("BLUETEAM_FORECAST_MIN_SEQUENCES", "5")),
            min_transitions=int(os.environ.get("BLUETEAM_FORECAST_MIN_TRANSITIONS", "20")),
            min_support=int(os.environ.get("BLUETEAM_FORECAST_MIN_SUPPORT", "3")),
            hmm_components=int(os.environ.get("BLUETEAM_FORECAST_HMM_COMPONENTS", "4")),
            hmm_min_sequences=int(os.environ.get("BLUETEAM_FORECAST_HMM_MIN_SEQUENCES", "15")),
            hmm_iter=int(os.environ.get("BLUETEAM_FORECAST_HMM_ITER", "50")),
            hmm_seed=int(os.environ.get("BLUETEAM_FORECAST_HMM_SEED", "42")),
            volume_min_buckets=int(os.environ.get("BLUETEAM_FORECAST_VOLUME_MIN_BUCKETS", "48")),
            volume_components=int(os.environ.get("BLUETEAM_FORECAST_VOLUME_COMPONENTS", "3")),
            volume_horizon_buckets=int(os.environ.get("BLUETEAM_FORECAST_VOLUME_HORIZON", "24")),
            volume_context_buckets=int(os.environ.get("BLUETEAM_FORECAST_VOLUME_CONTEXT", "24")),
        )

    def validate(self) -> None:
        if self.enabled and not self.store_path:
            raise ConfigurationError(
                "BLUETEAM_FORECAST_ENABLED=true requires BLUETEAM_FORECAST_STORE "
                "(an absolute path); a corpus that cannot persist cannot be forecast from."
            )
        if self.store_path and not os.path.isabs(self.store_path):
            raise ConfigurationError(
                f"BLUETEAM_FORECAST_STORE must be an absolute path (got {self.store_path!r})"
            )
        if self.store_max < 1:
            raise ConfigurationError("BLUETEAM_FORECAST_STORE_MAX must be >= 1")
        if self.retention_days < 1:
            raise ConfigurationError("BLUETEAM_FORECAST_RETENTION_DAYS must be >= 1")
        if not 100 <= self.fetch_page_size <= 5000:
            raise ConfigurationError("BLUETEAM_FORECAST_FETCH_PAGE_SIZE must be 100-5000")
        if not self.fetch_page_size <= self.max_hits <= 1000000:
            raise ConfigurationError(
                "BLUETEAM_FORECAST_MAX_HITS must be >= BLUETEAM_FORECAST_FETCH_PAGE_SIZE "
                "and <= 1000000")
        if self.alpha <= 0:
            raise ConfigurationError("BLUETEAM_FORECAST_ALPHA must be > 0")
        if self.min_sequences < 2:
            raise ConfigurationError("BLUETEAM_FORECAST_MIN_SEQUENCES must be >= 2")
        if self.min_transitions < 1:
            raise ConfigurationError("BLUETEAM_FORECAST_MIN_TRANSITIONS must be >= 1")
        if self.min_support < 1:
            raise ConfigurationError("BLUETEAM_FORECAST_MIN_SUPPORT must be >= 1")
        if not 2 <= self.hmm_components <= 8:
            raise ConfigurationError("BLUETEAM_FORECAST_HMM_COMPONENTS must be 2-8")
        if self.hmm_min_sequences < 2:
            raise ConfigurationError("BLUETEAM_FORECAST_HMM_MIN_SEQUENCES must be >= 2")
        if self.hmm_iter < 1:
            raise ConfigurationError("BLUETEAM_FORECAST_HMM_ITER must be >= 1")
        if self.volume_min_buckets < 8:
            raise ConfigurationError("BLUETEAM_FORECAST_VOLUME_MIN_BUCKETS must be >= 8")
        if not 2 <= self.volume_components <= 6:
            raise ConfigurationError("BLUETEAM_FORECAST_VOLUME_COMPONENTS must be 2-6")
        if not 1 <= self.volume_horizon_buckets <= 336:
            raise ConfigurationError("BLUETEAM_FORECAST_VOLUME_HORIZON must be 1-336 buckets")
        if not 1 <= self.volume_context_buckets <= 336:
            raise ConfigurationError("BLUETEAM_FORECAST_VOLUME_CONTEXT must be 1-336 buckets")


@dataclass
class SourceForecastConfig:
    """Observed-source forecasting settings (blueteam_source_forecast).
    Disabled by default; every output is a candidate observed-source estimate,
    never attribution. The store is PII-adjacent (source IPs), written 0600.
    ``history_days`` is independent of the tactic cap and must fit retention.
    """
    enabled: bool = False
    store_path: str = ""
    history_days: int = 90
    max_rows: int = 200000
    retention_days: int = 365
    min_observations: int = 20
    min_transitions: int = 5
    half_life_days: float = 14.0
    max_candidates: int = 10
    netblock_v4_prefix: int = 24
    netblock_v6_prefix: int = 64
    include_internal: bool = False
    min_geo_coverage: float = 0.2
    require_complete_corpus: bool = True
    eval_horizon_minutes: int = 1440
    eval_step_days: int = 1
    eval_min_train_observations: int = 100

    @classmethod
    def from_env(cls) -> "SourceForecastConfig":
        return cls(
            enabled=_bool(os.environ.get("BLUETEAM_SOURCE_FORECAST_ENABLED", "false"), False),
            store_path=os.environ.get("BLUETEAM_SOURCE_STORE", "").strip(),
            history_days=int(os.environ.get("BLUETEAM_SOURCE_HISTORY_DAYS", "90")),
            max_rows=int(os.environ.get("BLUETEAM_SOURCE_MAX_ROWS", "200000")),
            retention_days=int(os.environ.get("BLUETEAM_SOURCE_RETENTION_DAYS", "365")),
            min_observations=int(os.environ.get("BLUETEAM_SOURCE_MIN_OBSERVATIONS", "20")),
            min_transitions=int(os.environ.get("BLUETEAM_SOURCE_MIN_TRANSITIONS", "5")),
            half_life_days=float(os.environ.get("BLUETEAM_SOURCE_HALF_LIFE_DAYS", "14")),
            max_candidates=int(os.environ.get("BLUETEAM_SOURCE_MAX_CANDIDATES", "10")),
            netblock_v4_prefix=int(os.environ.get("BLUETEAM_SOURCE_NETBLOCK_V4", "24")),
            netblock_v6_prefix=int(os.environ.get("BLUETEAM_SOURCE_NETBLOCK_V6", "64")),
            include_internal=_bool(os.environ.get("BLUETEAM_SOURCE_INCLUDE_INTERNAL", "false"), False),
            min_geo_coverage=float(os.environ.get("BLUETEAM_SOURCE_MIN_GEO_COVERAGE", "0.2")),
            require_complete_corpus=_bool(
                os.environ.get("BLUETEAM_SOURCE_REQUIRE_COMPLETE_CORPUS", "true"), True),
            eval_horizon_minutes=int(os.environ.get("BLUETEAM_SOURCE_EVAL_HORIZON_MINUTES", "1440")),
            eval_step_days=int(os.environ.get("BLUETEAM_SOURCE_EVAL_STEP_DAYS", "1")),
            eval_min_train_observations=int(
                os.environ.get("BLUETEAM_SOURCE_EVAL_MIN_TRAIN_OBSERVATIONS", "100")),
        )

    def validate(self) -> None:
        if self.enabled and not self.store_path:
            raise ConfigurationError(
                "BLUETEAM_SOURCE_FORECAST_ENABLED=true requires BLUETEAM_SOURCE_STORE "
                "(an absolute path); a source model that cannot persist its history "
                "cannot be evaluated."
            )
        if self.store_path and not os.path.isabs(self.store_path):
            raise ConfigurationError(
                f"BLUETEAM_SOURCE_STORE must be an absolute path (got {self.store_path!r})")
        if not 1 <= self.history_days <= 365:
            raise ConfigurationError("BLUETEAM_SOURCE_HISTORY_DAYS must be 1-365")
        if self.history_days > self.retention_days:
            raise ConfigurationError(
                "BLUETEAM_SOURCE_HISTORY_DAYS must not exceed BLUETEAM_SOURCE_RETENTION_DAYS")
        if self.max_rows < 1:
            raise ConfigurationError("BLUETEAM_SOURCE_MAX_ROWS must be >= 1")
        if self.retention_days < 1:
            raise ConfigurationError("BLUETEAM_SOURCE_RETENTION_DAYS must be >= 1")
        if self.min_observations < 2:
            raise ConfigurationError("BLUETEAM_SOURCE_MIN_OBSERVATIONS must be >= 2")
        if self.min_transitions < 1:
            raise ConfigurationError("BLUETEAM_SOURCE_MIN_TRANSITIONS must be >= 1")
        if self.half_life_days <= 0:
            raise ConfigurationError("BLUETEAM_SOURCE_HALF_LIFE_DAYS must be > 0")
        if not 1 <= self.max_candidates <= 50:
            raise ConfigurationError("BLUETEAM_SOURCE_MAX_CANDIDATES must be 1-50")
        if not 1 <= self.netblock_v4_prefix <= 32:
            raise ConfigurationError("BLUETEAM_SOURCE_NETBLOCK_V4 must be 1-32")
        if not 1 <= self.netblock_v6_prefix <= 128:
            raise ConfigurationError("BLUETEAM_SOURCE_NETBLOCK_V6 must be 1-128")
        if not 0.0 <= self.min_geo_coverage <= 1.0:
            raise ConfigurationError("BLUETEAM_SOURCE_MIN_GEO_COVERAGE must be 0-1")
        if not 1 <= self.eval_horizon_minutes <= 10080:
            raise ConfigurationError("BLUETEAM_SOURCE_EVAL_HORIZON_MINUTES must be 1-10080")
        if not 1 <= self.eval_step_days <= 90:
            raise ConfigurationError("BLUETEAM_SOURCE_EVAL_STEP_DAYS must be 1-90")
        if self.eval_min_train_observations < 1:
            raise ConfigurationError(
                "BLUETEAM_SOURCE_EVAL_MIN_TRAIN_OBSERVATIONS must be >= 1")


@dataclass
class LabelConfig:
    """Incident labeling settings (blueteam_incident_label).
    Disabled by default: every backend needs something that is not on a plain
    install, and an enabled labeler that cannot load would report `unavailable`
    on every call.
    Env vars carry the ``LAYA_`` prefix because that is the tool's origin, but the
    default backend is ``onnx`` - it reuses the RAG embedder's ONNX session, so the
    CPU cost is one model already resident rather than a second one. ``laya`` runs
    the real classifier and ``setfit`` a fine-tuned sentence transformer: both need
    CPU torch plus a vendored, pinned weight directory.
    """
    enabled: bool = False
    backend: str = "onnx"
    model_path: str = ""
    model_sha256: str = ""
    allow_download: bool = False
    confidence_floor: float = 0.6
    temperature: float = 0.05
    max_len: int = 1024
    max_concurrency: int = 1

    @classmethod
    def from_env(cls) -> "LabelConfig":
        backend = os.environ.get("BLUETEAM_LAYA_BACKEND", "onnx").strip().lower()
        # One env var, two score distributions: the onnx backend softmaxes cosine
        # similarities and needs sharpening, while Laya and SetFit return an
        # already-softmaxed distribution that must not be sharpened a second time.
        # The default is neutral for both and sharpening for onnx; an explicit value
        # always wins.
        default_temperature = "1.0" if backend in ("laya", "setfit") else "0.05"
        return cls(
            enabled=_bool(os.environ.get("BLUETEAM_LAYA_ENABLED", "false")),
            backend=backend,
            model_path=os.environ.get("BLUETEAM_LAYA_MODEL_PATH", "").strip(),
            model_sha256=os.environ.get("BLUETEAM_LAYA_MODEL_SHA256", "").strip().lower(),
            allow_download=_bool(os.environ.get("BLUETEAM_LAYA_ALLOW_DOWNLOAD", "false")),
            confidence_floor=float(os.environ.get("BLUETEAM_LAYA_CONFIDENCE_FLOOR", "0.6")),
            temperature=float(os.environ.get("BLUETEAM_LAYA_TEMPERATURE") or default_temperature),
            max_len=int(os.environ.get("BLUETEAM_LAYA_MAX_LEN", "1024")),
            max_concurrency=int(os.environ.get("BLUETEAM_LAYA_MAX_CONCURRENCY", "1")),
        )

    def validate(self) -> None:
        if self.backend not in ("onnx", "laya", "setfit"):
            raise ConfigurationError(
                f"BLUETEAM_LAYA_BACKEND must be 'onnx', 'laya' or 'setfit' "
                f"(got {self.backend!r})"
            )
        if not 0.0 < self.confidence_floor < 1.0:
            raise ConfigurationError(
                "BLUETEAM_LAYA_CONFIDENCE_FLOOR must be between 0 and 1 exclusive; "
                "a floor of 1 means no label is ever returned, and 0 means every "
                "label is."
            )
        if self.max_concurrency < 1:
            raise ConfigurationError("BLUETEAM_LAYA_MAX_CONCURRENCY must be >= 1")
        if not 0.0 < self.temperature <= 1.0:
            raise ConfigurationError(
                "BLUETEAM_LAYA_TEMPERATURE must be in (0, 1]; a lower value sharpens "
                "the softmax, and a higher one flattens it past usefulness."
            )
        if not 128 <= self.max_len <= 8192:
            raise ConfigurationError(
                "BLUETEAM_LAYA_MAX_LEN must be between 128 and 8192; Laya's encoder "
                "accepts up to 8192 tokens and the shipped default of 1024 truncates "
                "long alerts."
            )
        if self.enabled and self.backend in ("laya", "setfit"):
            # Fail closed at startup: unpinned weights must never load, and a load
            # that cannot succeed turns every label into `unavailable`.
            if not self.model_path:
                raise ConfigurationError(
                    f"BLUETEAM_LAYA_BACKEND={self.backend} requires "
                    "BLUETEAM_LAYA_MODEL_PATH (the vendored weights directory)."
                )
            if not self.model_sha256:
                raise ConfigurationError(
                    f"BLUETEAM_LAYA_BACKEND={self.backend} requires "
                    "BLUETEAM_LAYA_MODEL_SHA256; run setup.sh to generate it "
                    "from the vendored tree."
                )


# Top level Config aggregating all groups
@dataclass
class Config:
    """Master configuration aggregating all sub-config groups.
    Usage:
        config = Config.from_env()
        config.validate()          # raises ConfigurationError on invalid values
        config.emit_warnings()     # logs warnings for non-fatal issues
    """

    server: ServerConfig = field(default_factory=ServerConfig)
    wazuh_manager: WazuhManagerConfig = field(default_factory=WazuhManagerConfig)
    wazuh_indexer: WazuhIndexerConfig = field(default_factory=WazuhIndexerConfig)
    threat_intel: ThreatIntelConfig = field(default_factory=ThreatIntelConfig)
    misp: MispConfig = field(default_factory=MispConfig)
    sangfor: SangforConfig = field(default_factory=SangforConfig)
    redaction: RedactionConfig = field(default_factory=RedactionConfig)
    attacker_registry: AttackerRegistryConfig = field(default_factory=AttackerRegistryConfig)
    ioc_store: IOCStoreConfig = field(default_factory=IOCStoreConfig)
    operational: OperationalConfig = field(default_factory=OperationalConfig)
    audit: AuditConfig = field(default_factory=AuditConfig)
    limits: LimitsConfig = field(default_factory=LimitsConfig)
    tool_gating: ToolGatingConfig = field(default_factory=ToolGatingConfig)
    rerank: RerankConfig = field(default_factory=RerankConfig)
    rag: RAGConfig = field(default_factory=RAGConfig)
    memory: MemoryConfig = field(default_factory=MemoryConfig)
    ssrf: SSRFConfig = field(default_factory=SSRFConfig)
    yara: YaraConfig = field(default_factory=YaraConfig)
    sigma: SigmaConfig = field(default_factory=SigmaConfig)
    cluster: ClusterConfig = field(default_factory=ClusterConfig)
    forecast: ForecastConfig = field(default_factory=ForecastConfig)
    source: SourceForecastConfig = field(default_factory=SourceForecastConfig)
    label: LabelConfig = field(default_factory=LabelConfig)

    @classmethod
    def from_env(cls) -> "Config":
        """Build a fully-populated Config from environment variables."""
        return cls(
            server=ServerConfig.from_env(),
            wazuh_manager=WazuhManagerConfig.from_env(),
            wazuh_indexer=WazuhIndexerConfig.from_env(),
            threat_intel=ThreatIntelConfig.from_env(),
            misp=MispConfig.from_env(),
            sangfor=SangforConfig.from_env(),
            redaction=RedactionConfig.from_env(),
            attacker_registry=AttackerRegistryConfig.from_env(),
            ioc_store=IOCStoreConfig.from_env(),
            operational=OperationalConfig.from_env(),
            audit=AuditConfig.from_env(),
            limits=LimitsConfig.from_env(),
            tool_gating=ToolGatingConfig.from_env(),
            rerank=RerankConfig.from_env(),
            rag=RAGConfig.from_env(),
            memory=MemoryConfig.from_env(),
            ssrf=SSRFConfig.from_env(),
            yara=YaraConfig.from_env(),
            sigma=SigmaConfig.from_env(),
            cluster=ClusterConfig.from_env(),
            forecast=ForecastConfig.from_env(),
            source=SourceForecastConfig.from_env(),
            label=LabelConfig.from_env(),
        )

    def validate(self) -> None:
        """Validate all config groups. Raises ConfigurationError on the first fatal issue."""
        self.server.validate()
        self.wazuh_manager.validate()
        self.wazuh_indexer.validate()
        self.threat_intel.validate()
        self.misp.validate()
        self.sangfor.validate()
        self.redaction.validate()
        self.attacker_registry.validate()
        self.ioc_store.validate()
        self.operational.validate()
        self.audit.validate()
        self.limits.validate()
        self.tool_gating.validate()
        self.rerank.validate()
        self.rag.validate()
        self.memory.validate()
        self.ssrf.validate()
        self.yara.validate()
        self.sigma.validate()
        self.cluster.validate()
        self.forecast.validate()
        self.source.validate()
        if self.source.store_path:
            source_path = os.path.abspath(self.source.store_path)
            for label, other in (("forecast", self.forecast.store_path),
                                 ("cluster", self.cluster.store_path)):
                if other and os.path.abspath(other) == source_path:
                    raise ConfigurationError(
                        f"BLUETEAM_SOURCE_STORE must be a separate file from the {label} "
                        "store; sharing a file breaks store isolation and mixed backups.")
        self.label.validate()

    def emit_warnings(self) -> None:
        """Log warnings for non-fatal configuration issues.
        Call AFTER validate() succeeds - these are advisory, not blocking.
        """
        if not self.wazuh_manager.url:
            logger.warning("WAZUH_API_URL not set - Manager API tools disabled.")
        if not self.wazuh_manager.verify_ssl:
            logger.warning("WAZUH_API_VERIFY_SSL disabled - TLS OFF for Wazuh Manager API.")
        if not self.wazuh_indexer.verify_ssl:
            logger.warning("WAZUH_INDEXER_VERIFY_SSL disabled - TLS OFF for Wazuh Indexer.")
        if not self.threat_intel.crowdsec_api_key:
            logger.warning("CROWDSEC_API_KEY not set - CrowdSec tools disabled.")
        if not self.threat_intel.abuseipdb_api_key:
            logger.warning("ABUSEIPDB_API_KEY not set - AbuseIPDB lookup disabled.")
        if self.threat_intel.abuseipdb_reporting_enabled:
            if not self.threat_intel.abuseipdb_api_key:
                logger.warning(
                    "BLUETEAM_ABUSEIPDB_REPORTING_ENABLED is true but "
                    "ABUSEIPDB_API_KEY is empty; every report will fail.")
            else:
                logger.warning(
                    "AbuseIPDB reporting is ENABLED - confirmed reports publish to a "
                    "third party. Keep dry_run=true unless an analyst approved the preview.")
        if not self.threat_intel.virustotal_api_key:
            logger.warning("VIRUSTOTAL_API_KEY not set - VirusTotal lookups disabled.")
        else:
            logger.info(
                "VirusTotal budget: %d per %.1fh, auto_rearm=%s, ioc_sharing=%s, state=%s.",
                self.threat_intel.virustotal_budget,
                self.threat_intel.virustotal_budget_hours,
                self.threat_intel.virustotal_auto_rearm,
                self.threat_intel.virustotal_ioc_sharing,
                self.threat_intel.virustotal_state_path)
        if not self.threat_intel.rapidapi_key:
            logger.warning("RAPIDAPI_KEY not set - RapidAPI lookups (IP blacklist / IOC search / breach check) disabled.")
        else:
            logger.info(
                "RapidAPI budget: %d/%d armed for %.1fh; %s; WHOIS %s.",
                self.threat_intel.rapidapi_budget, self.threat_intel.rapidapi_monthly_cap,
                self.threat_intel.rapidapi_budget_hours,
                ("persistent cache " + self.threat_intel.rapidapi_cache_path)
                if self.threat_intel.rapidapi_cache_path else "in-memory cache only",
                "raw in blueteam_ip_intel_bulk" if self.threat_intel.rapidapi_raw_whois
                else "allowlisted everywhere",
            )
            if not self.threat_intel.rapidapi_budget:
                logger.warning(
                    "BLUETEAM_RAPIDAPI_BUDGET=0 - every RapidAPI call is refused "
                    "(fail-closed). Arm it for an incident window."
                )
        if not self.misp.enabled:
            logger.warning("MISP_URL / MISP_API_KEY not set - MISP tools disabled.")
        elif not self.misp.verify_ssl:
            logger.warning("MISP_VERIFYCERT disabled - TLS verification OFF for MISP only.")
        if self.limits.allow_untruncated:
            logger.warning("BLUETEAM_ALLOW_UNTRUNCATED=true - character-limit bypass ENABLED.")
        if self.redaction.allow_forensic_bypass:
            logger.warning(
                "BLUETEAM_ALLOW_FORENSIC_BYPASS=true - forensic raw output enabled "
                "(bypass_redaction/redaction_policy='raw' will be honored)."
            )
        # Reranker availability is enforced hard in RerankConfig.validate()
        # (fail closed at startup), so it is deliberately not warned about here.
        if self.rag.enabled:
            import importlib.util
            if importlib.util.find_spec("fastembed") is None:
                logger.warning(
                    "BLUETEAM_RAG_ENABLED=true but fastembed is not installed - "
                    "retrieval will report unavailable, not result in empty hits."
                )
            elif not os.path.exists(self.rag.db_path):
                logger.warning(
                    "BLUETEAM_RAG_DB=%s does not exist yet - ingest a corpus to "
                    "create it (setup.sh does not seed the store).", self.rag.db_path
                )
        if self.cluster.enabled:
            import importlib.util
            if importlib.util.find_spec("sklearn") is None:
                logger.warning(
                    "BLUETEAM_CLUSTER_ENABLED=true but scikit-learn is not installed - "
                    "blueteam_alert_cluster will report unavailable, not empty clusters."
                )
        if self.forecast.enabled:
            import importlib.util
            if importlib.util.find_spec("hmmlearn") is None:
                logger.warning(
                    "BLUETEAM_FORECAST_ENABLED=true but hmmlearn is not installed - "
                    "kind='hmm' and the volume PoissonHMM will report unavailable."
                )


# Module-level singleton, initialized by mcp_server/__init__.py at startup.
config: Optional[Config] = None
def init_config() -> Config:
    """Build, validate, and store the global Config singleton.
    Called once at server startup, before any tools are registered.
    Returns the config instance (also available as module-level ``config``).
    """
    global config
    config = Config.from_env()
    config.validate()
    # Value validation cannot see the filesystem. A wrong path, an unsafe mode or a
    # foreign owner fails here, at boot, instead of surfacing later as a per-call
    # "unavailable: ..." status that reads like a memory bug.
    config.memory.filesystem_check()
    config.emit_warnings()
    logger.info(
        "Configuration validated - Manager=%s, Indexer=%s, %d threat-intel providers.",
        "enabled" if config.wazuh_manager.url else "disabled",
        "enabled" if config.wazuh_indexer.url else "disabled",
        sum(1 for k in [
            config.threat_intel.crowdsec_api_key,
            config.threat_intel.threatfox_api_key,
            config.threat_intel.abuseipdb_api_key,
            config.threat_intel.virustotal_api_key,
            config.threat_intel.netra_api_key,
            config.threat_intel.argus_api_key,
            config.threat_intel.rapidapi_key,
        ] if k),
    )
    return config
