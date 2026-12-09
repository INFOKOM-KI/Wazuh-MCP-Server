#!/usr/bin/env python3
"""Guard: a tool advertises the flat argument schema its documentation shows.

FastMCP builds one schema property per signature parameter, so a tool declared as
``def tool(params: SomeInput)`` once advertised a ``params`` object against docstrings
that showed flat arguments. These tests fail if that shape returns, if a field's
description or bound is lost, or if a flat call stops reaching the tool.

Run: pytest tests/test_tool_schema_flat.py -q
"""
from __future__ import annotations

import asyncio
import inspect
import os

os.environ.setdefault("WAZUH_INDEXER_URL", "https://indexer:9200")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test-indexer-pass")

import pytest
from pydantic import BaseModel, ConfigDict, Field

from mcp_server import mcp
from mcp_server.tools import register_all_tools

ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
               "idempotentHint": True, "openWorldHint": False}
PROBE = "blueteam_schema_probe"


@pytest.fixture(scope="module")
def registry():
    """Every registered tool, so the sweep covers the whole set, not a sample."""
    register_all_tools()
    return mcp._tool_manager._tools


class ProbeInput(BaseModel):
    """Input model for the probe tool."""
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    value: str = Field(..., max_length=16, description="What to echo back.")
    limit: int = Field(default=5, ge=1, le=50, description="How many to return.")


async def _probe(params: ProbeInput) -> str:
    return f"{params.value}:{params.limit}"


@pytest.fixture
def probe():
    mcp.tool(name=PROBE, annotations=ANNOTATIONS)(_probe)
    try:
        yield mcp._tool_manager._tools[PROBE]
    finally:
        mcp._tool_manager.remove_tool(PROBE)


def _input_model(fn):
    """The ``BaseModel`` a tool declares as its one input argument, or None."""
    try:
        sig = inspect.signature(inspect.unwrap(fn), eval_str=True)
    except (NameError, TypeError, ValueError):
        return None
    for param in sig.parameters.values():
        if isinstance(param.annotation, type) and issubclass(param.annotation, BaseModel):
            return param.annotation
    return None


def test_every_declared_input_model_is_expanded(registry):
    wrong = {}
    for name, tool in registry.items():
        model = _input_model(tool.fn)
        if model is None:
            continue  # a test double with an untyped params argument
        exposed = set((tool.parameters or {}).get("properties") or {})
        if exposed != set(model.model_fields):
            wrong[name] = (sorted(exposed), sorted(model.model_fields))
    assert not wrong, f"these tools do not expose their input model's fields: {wrong}"


def test_an_undeclared_argument_is_rejected(registry):
    open_ended = [name for name, tool in registry.items()
                  if (tool.parameters or {}).get("additionalProperties") is not False]
    assert not open_ended, f"these tools accept undeclared arguments: {open_ended}"


def test_field_description_and_bound_reach_the_schema(probe):
    props = probe.parameters["properties"]
    assert props["value"]["description"] == "What to echo back."
    assert props["value"]["maxLength"] == 16
    assert props["limit"] == {**props["limit"], "minimum": 1, "maximum": 50,
                              "default": 5, "description": "How many to return."}
    assert probe.parameters["required"] == ["value"]


def test_a_flat_call_reaches_the_tool_as_its_input_model(probe):
    assert asyncio.run(probe.run({"value": "alpha", "limit": 3})) == "alpha:3"


def test_the_error_names_the_offending_argument(probe):
    with pytest.raises(Exception) as err:
        asyncio.run(probe.run({"value": "alpha", "bogus": 1}))
    assert "bogus" in str(err.value), str(err.value)
    assert "extra_forbidden" in str(err.value)
