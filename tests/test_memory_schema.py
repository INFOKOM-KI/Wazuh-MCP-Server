#!/usr/bin/env python3
"""Result-memory schema, the disabled path, and the config gate.

Two claims matter here. A store with ``BLUETEAM_MEMO_ENABLED=false`` creates no
table and answers every call with nothing, so shipping this code cannot change an
existing deployment. And the three new tables are additive: the units table and its
rows are untouched by the migration.
"""
from __future__ import annotations
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import sqlite3
import pytest

from mcp_server.core import memory_store
from mcp_server.core.config import MemoryConfig, config
from mcp_server.core.exceptions import ConfigurationError

_RESULT_TABLES = {"payload", "memo", "memory_ref", "meta"}


@pytest.fixture
def memory(tmp_path):
    """Restore every field this module touches, whatever the test did."""
    saved = {field: getattr(config.memory, field) for field in
             ("enabled", "db_path", "memo_enabled", "data_namespace", "tenant_id",
              "memo_ttl_seconds", "memo_db_busy_ms")}
    config.memory.db_path = str(tmp_path / "memory.db")
    config.memory.enabled = True
    config.memory.memo_enabled = False
    config.memory.data_namespace = ""
    yield config.memory
    for field, value in saved.items():
        setattr(config.memory, field, value)


def _enable_memo(memory, namespace="test-namespace") -> None:
    memory.memo_enabled = True
    memory.data_namespace = namespace


def _tables(path: str) -> set[str]:
    with sqlite3.connect(path) as conn:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    return {row[0] for row in rows}


def test_disabled_result_memory_creates_no_tables(memory):
    memory_store.memory_stats()  # creates the units schema, nothing else

    assert memory_store.is_result_memory_enabled() is False
    assert _RESULT_TABLES.isdisjoint(_tables(memory.db_path))
    assert memory_store.current_head("k" * 64) is None
    assert memory_store.snapshot_history("k" * 64) == []
    assert memory_store.result_memory_stats() == {"enabled": False}
    assert memory_store.prune_result_memory() == {"status": "disabled"}


def test_enabling_result_memory_creates_the_four_tables(memory):
    _enable_memo(memory)

    assert memory_store.is_result_memory_enabled() is True
    memory_store.result_memory_stats()  # opens a connection, which applies the schema
    assert _RESULT_TABLES <= _tables(memory.db_path)


def test_schema_creation_is_idempotent(memory):
    _enable_memo(memory)
    memory_store.result_memory_stats()
    first = memory_store.result_memory_stats()

    memory_store.result_memory_stats()
    assert memory_store.result_memory_stats() == first
    assert first["payloads"] == first["memos"] == first["snapshots"] == 0
    assert first["capture_gen"] == 0


def test_units_survive_the_result_memory_migration(memory):
    unit = memory_store.record_unit(unit_type="observation", subject="srcip:203.0.113.5",
                                    text="repeated ssh auth failures",
                                    provenance="alert_text", source="test")
    assert unit["status"] == "ok"

    _enable_memo(memory)
    memory_store.result_memory_stats()

    assert memory_store.get_unit(unit["unit"]["unit_id"]) is not None
    assert memory_store.memory_stats()["units"] == 1
    assert _RESULT_TABLES <= _tables(memory.db_path)


# The config gate

def test_defaults_keep_result_memory_off():
    default = MemoryConfig()
    assert default.memo_enabled is False
    assert default.data_namespace == ""
    assert default.memo_ttl_seconds == 300
    default.validate()  # disabled needs nothing


def test_memo_requires_a_database_path():
    with pytest.raises(ConfigurationError, match="BLUETEAM_MEM_DB"):
        MemoryConfig(memo_enabled=True, data_namespace="prod").validate()


def test_memo_requires_an_explicit_namespace():
    with pytest.raises(ConfigurationError, match="BLUETEAM_DATA_NAMESPACE"):
        MemoryConfig(memo_enabled=True, db_path="/tmp/memory.db").validate()


def test_namespace_must_be_a_stable_identity():
    with pytest.raises(ConfigurationError, match="BLUETEAM_DATA_NAMESPACE"):
        MemoryConfig(memo_enabled=True, db_path="/tmp/memory.db",
                     data_namespace="prod cluster/east").validate()


def test_payload_cap_is_bounded():
    with pytest.raises(ConfigurationError, match="BLUETEAM_PAYLOAD_MAX_BYTES"):
        MemoryConfig(payload_max_bytes=512).validate()
    with pytest.raises(ConfigurationError, match="BLUETEAM_PAYLOAD_MAX_BYTES"):
        MemoryConfig(payload_max_bytes=2 * 1024 * 1024).validate()


def test_busy_timeout_is_bounded():
    with pytest.raises(ConfigurationError, match="BLUETEAM_MEMO_DB_BUSY_MS"):
        MemoryConfig(memo_db_busy_ms=0).validate()


def test_a_complete_memo_config_validates():
    MemoryConfig(memo_enabled=True, db_path="/tmp/memory.db",
                 data_namespace="wazuh-prod").validate()
