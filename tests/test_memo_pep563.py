#!/usr/bin/env python3
"""Regression: `memoized()` must resolve a deferred annotation, not only copy it.

A tool module that defers annotations (``from __future__ import annotations``) hands
``inspect.signature`` strings. The adapter resolved ``__annotations__`` but copied the
signature unchanged, so the first ``@mcp.tool`` wrapping it asked pydantic to build a
params model from an unresolvable forward reference and registration failed with
``PydanticUserError: ...Arguments is not fully defined``. That is what
``blueteam_threat_intel_aggregate`` hit the moment it became the first producer.

The probe below writes its annotations as explicit strings, which is the same condition
PEP 563 produces, without needing a second module.

Run: pytest tests/test_memo_pep563.py -q
"""
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import inspect

from pydantic import BaseModel, ConfigDict

from mcp_server import mcp
from mcp_server.core import memory_engine

ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}


class ProbeInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    value: str = "alpha"


async def _deferred(params: "ProbeInput") -> "str":
    return '{"value": "alpha"}'


def test_the_adapter_resolves_the_signature_not_only___annotations__():
    wrapped = memory_engine.memoized(tool_name="pep563_probe")(_deferred)

    parameter = inspect.signature(wrapped).parameters["params"]
    assert parameter.annotation is ProbeInput, (
        "the signature still carries the string annotation, so any consumer that reads "
        "__signature__ gets an unresolvable forward reference")
    assert wrapped.__annotations__["params"] is ProbeInput
    assert wrapped.__annotations__["return"] is str


def test_a_deferred_tool_registers_instead_of_raising_a_pydantic_error():
    name = "pep563_probe"
    try:
        wrapped = memory_engine.memoized(tool_name=name)(_deferred)
        mcp.tool(name=name, annotations=ANNOTATIONS)(wrapped)

        registered = mcp._tool_manager._tools.get(name)
        assert registered is not None, "the tool did not register"
        # Flattened at registration: the schema property is the model's field.
        assert "value" in registered.parameters["properties"]
    finally:
        if name in mcp._tool_manager._tools:
            mcp._tool_manager.remove_tool(name)
