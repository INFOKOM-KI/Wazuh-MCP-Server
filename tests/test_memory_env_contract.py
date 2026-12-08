#!/usr/bin/env python3
"""The memory configuration contract: what ``from_env`` reads, and what the docs promise.

Two properties, neither enforced before this file existed:

1. Every variable ``MemoryConfig.from_env()`` reads maps to a field. A variable that
   is parsed but wired to the wrong field is silent today: the store just behaves
   differently from what the operator configured.
2. Every variable the code reads is documented in ``setup.sh`` and ``docs/INSTALL.md``.
   The operator path is the installer; a knob that only exists in a docstring is a
   knob nobody sets, and a documented knob nobody reads is worse.

Run: pytest tests/test_memory_env_contract.py -q
"""
from __future__ import annotations
import os
import pathlib

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import pytest

from mcp_server.core.config import MemoryConfig
from mcp_server.core.exceptions import ConfigurationError

ROOT = pathlib.Path(__file__).resolve().parent.parent
SETUP_SH = ROOT / "setup.sh"
INSTALL_MD = ROOT / "docs" / "INSTALL.md"

# Every variable read by MemoryConfig.from_env(). Hardcoded so a renamed or dropped
# variable fails loudly instead of shrinking the coverage list to nothing.
ENV_VARS = (
    "BLUETEAM_MEM_ENABLED",
    "BLUETEAM_MEM_DB",
    "BLUETEAM_MEM_MAX_UNITS_PER_SUBJECT",
    "BLUETEAM_MEM_TTL",
    "BLUETEAM_MEMO_ENABLED",
    "BLUETEAM_DATA_NAMESPACE",
    "BLUETEAM_TENANT_ID",
    "BLUETEAM_MEMO_TTL_SECONDS",
    "BLUETEAM_ANALYSIS_TTL_SECONDS",
    "BLUETEAM_MEMO_INGEST_LAG_SECONDS",
    "BLUETEAM_MEMO_MAX_ROWS",
    "BLUETEAM_PAYLOAD_MAX_BYTES",
    "BLUETEAM_MEMO_DB_BUSY_MS",
)

# Read outside MemoryConfig but required by the same features, so the same doc
# contract applies: the stdio identity label and the optional L3 store.
SUPPORTING_VARS = (
    "BLUETEAM_STDIO_PRINCIPAL",
    "BLUETEAM_RAG_ENABLED",
    "BLUETEAM_RAG_DB",
)


@pytest.fixture
def clean_env(monkeypatch):
    """Drop every memory variable so each test starts from the documented defaults."""
    for name in ENV_VARS + SUPPORTING_VARS:
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def test_defaults_are_the_documented_ones(clean_env):
    memory = MemoryConfig.from_env()
    assert memory.enabled is False
    assert memory.memo_enabled is False
    assert memory.db_path == ""
    assert memory.data_namespace == ""
    assert memory.max_units_per_subject == 50
    assert memory.ttl_seconds == 7776000
    assert memory.tenant_id == "default"
    assert memory.memo_ttl_seconds == 300
    assert memory.analysis_ttl_seconds == 7776000
    assert memory.memo_ingest_lag_seconds == 900
    assert memory.memo_max_rows == 2000
    assert memory.payload_max_bytes == 131072
    assert memory.memo_db_busy_ms == 250


def test_every_variable_round_trips_through_from_env(clean_env):
    values = {
        "BLUETEAM_MEM_ENABLED": "true",
        "BLUETEAM_MEM_DB": "/tmp/roundtrip/memory.db",
        "BLUETEAM_MEM_MAX_UNITS_PER_SUBJECT": "7",
        "BLUETEAM_MEM_TTL": "60",
        "BLUETEAM_MEMO_ENABLED": "true",
        "BLUETEAM_DATA_NAMESPACE": "wazuh-lab",
        "BLUETEAM_TENANT_ID": "tenant-a",
        "BLUETEAM_MEMO_TTL_SECONDS": "120",
        "BLUETEAM_ANALYSIS_TTL_SECONDS": "240",
        "BLUETEAM_MEMO_INGEST_LAG_SECONDS": "30",
        "BLUETEAM_MEMO_MAX_ROWS": "9",
        "BLUETEAM_PAYLOAD_MAX_BYTES": "4096",
        "BLUETEAM_MEMO_DB_BUSY_MS": "111",
    }
    for name, value in values.items():
        clean_env.setenv(name, value)

    memory = MemoryConfig.from_env()

    assert memory.enabled is True
    assert memory.db_path == "/tmp/roundtrip/memory.db"
    assert memory.max_units_per_subject == 7
    assert memory.ttl_seconds == 60
    assert memory.memo_enabled is True
    assert memory.data_namespace == "wazuh-lab"
    assert memory.tenant_id == "tenant-a"
    assert memory.memo_ttl_seconds == 120
    assert memory.analysis_ttl_seconds == 240
    assert memory.memo_ingest_lag_seconds == 30
    assert memory.memo_max_rows == 9
    assert memory.payload_max_bytes == 4096
    assert memory.memo_db_busy_ms == 111


def test_zero_memo_ttl_is_rejected_at_startup():
    """A snapshot TTL of 0 writes rows that are already expired on insert, so the
    cache stores and can never serve. That is indistinguishable from a broken cache,
    so it fails at boot with the variable named. ``ANALYSIS_TTL_SECONDS=0`` keeps its
    documented different meaning (write an analysis already expired) and stays legal.
    """
    with pytest.raises(ConfigurationError, match="BLUETEAM_MEMO_TTL_SECONDS"):
        MemoryConfig(memo_enabled=True, db_path="/tmp/x/memory.db",
                     data_namespace="ns", memo_ttl_seconds=0).validate()


def test_analysis_ttl_zero_stays_allowed():
    MemoryConfig(analysis_ttl_seconds=0).validate()


@pytest.mark.parametrize("name", ENV_VARS + SUPPORTING_VARS)
def test_every_memory_variable_is_documented_in_the_installer(name):
    text = SETUP_SH.read_text(encoding="utf-8")
    assert name in text, (
        f"{name} is read by the server but never appears in setup.sh. "
        "An operator following the installer cannot discover it."
    )


@pytest.mark.parametrize("name", ENV_VARS + SUPPORTING_VARS)
def test_every_memory_variable_is_documented_in_the_install_guide(name):
    text = INSTALL_MD.read_text(encoding="utf-8")
    assert name in text, (
        f"{name} is read by the server but never appears in docs/INSTALL.md."
    )
