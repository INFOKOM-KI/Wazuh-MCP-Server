#!/usr/bin/env python3
"""
© NAuliajati - TangerangKota-CSIRT
Expand a tool's single Pydantic input model into flat MCP arguments.

FastMCP builds one schema property per signature parameter, so ``def tool(params:
SomeInput)`` advertises a ``params`` object against docstrings and worked examples that
all show flat arguments. Flattening happens at registration; in-process callers keep
passing the model.
"""
from __future__ import annotations

import functools
import inspect
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.tools.base import find_context_parameter
from mcp.server.fastmcp.utilities.func_metadata import ArgModelBase
from pydantic import BaseModel

from mcp_server.core import metrics

# An undeclared argument must fail, not vanish. The input models say ``extra="forbid"``;
# after flattening, the model FastMCP generates is what validates.
ArgModelBase.model_config = {**ArgModelBase.model_config, "extra": "forbid"}

# Registering the same callable twice must not expand a model that happens to be
# the only field of another model.
_FLATTENED_ATTR = "_blueteam_flattened"


def flatten_model_param(func: Callable[..., Any]) -> Callable[..., Any]:
    """Swap a lone Pydantic-model parameter for one parameter per model field.

    Args:
        func: The tool function as declared.

    Returns:
        A callable taking the model's fields as keyword arguments, or ``func``
        itself when its whole signature is not a single ``BaseModel`` parameter.
    """
    if getattr(func, _FLATTENED_ATTR, False):
        return func
    try:
        sig = inspect.signature(func, eval_str=True)
    except (NameError, TypeError, ValueError):
        # Unresolvable annotation: let FastMCP report the signature problem.
        return func
    params = list(sig.parameters.values())
    model_params = [p for p in params
                    if isinstance(p.annotation, type) and issubclass(p.annotation, BaseModel)]
    if len(model_params) != 1:
        return func
    model_param = model_params[0]
    model = model_param.annotation

    # A Context parameter is injected by FastMCP and never part of the schema, so it
    # stays. Any other extra parameter means this transform does not apply.
    ctx_name = find_context_parameter(func)
    if any(p.name != ctx_name for p in params if p is not model_param):
        return func

    field_names = set(model.model_fields)
    flat = sig.replace(parameters=[p for p in params if p is not model_param] + [
        inspect.Parameter(
            name,
            inspect.Parameter.KEYWORD_ONLY,
            # The FieldInfo itself is the default: it carries the description, bounds,
            # enum and default_factory, and it keeps a required field required.
            default=field,
            annotation=field.annotation,
        )
        for name, field in model.model_fields.items()
    ])

    @functools.wraps(func)
    async def flattened(**kwargs: Any) -> Any:
        fields = {k: v for k, v in kwargs.items() if k in field_names}
        rest = {k: v for k, v in kwargs.items() if k not in field_names}
        result = func(**{model_param.name: model(**fields), **rest})
        return await result if inspect.isawaitable(result) else result

    flattened.__signature__ = flat
    setattr(flattened, _FLATTENED_ATTR, True)
    return flattened


def measure_response_size(func: Callable[..., Any], tool_name: str) -> Callable[..., Any]:
    """Wrap a registered tool so each response is measured exactly once.

    Measurement sits here rather than in ``_truncate_if_needed`` because 34 registered
    tools never reach that function: ``host_forensics`` returns log text and
    ``wazuh_export`` returns raw JSONL without it. Every tool does pass through
    ``add_tool``, so this is the only point that covers the whole surface.

    The response is returned untouched and exceptions propagate unchanged. Only the
    tool name and character counts are recorded, never the payload.

    Args:
        func: The tool callable as it will be registered.
        tool_name: Registry name, used as the metric label.

    Returns:
        A wrapped callable with the original signature and docstring.
    """
    label = str(tool_name or getattr(func, "__name__", "unknown"))[:64]

    @functools.wraps(func)
    async def measured(*args: Any, **kwargs: Any) -> Any:
        token = metrics.begin_response_probe()
        try:
            result = await func(*args, **kwargs)
        except BaseException:
            metrics.end_response_probe(token)
            raise
        probe = metrics.end_response_probe(token)
        # A non-string return still costs context once serialised, so its repr counts.
        size = len(result) if isinstance(result, str) else len(str(result))
        metrics.record_response_size(label, probe["chars_in"] or size, size,
                                     probe["truncated"])
        return result

    try:
        measured.__signature__ = inspect.signature(func)
    except (NameError, TypeError, ValueError):
        pass
    if getattr(func, _FLATTENED_ATTR, False):
        setattr(measured, _FLATTENED_ATTR, True)
    return measured


class BlueTeamFastMCP(FastMCP):
    """FastMCP that advertises tool arguments flat.

    ``FastMCP.tool`` registers through ``add_tool``, so flattening here covers
    both ``@mcp.tool`` and ``@blueteam_tool``.
    """

    def add_tool(self, fn: Any, **kwargs: Any) -> None:
        name = kwargs.get("name") or getattr(fn, "__name__", "unknown")
        super().add_tool(measure_response_size(flatten_model_param(fn), name), **kwargs)
