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


class BlueTeamFastMCP(FastMCP):
    """FastMCP that advertises tool arguments flat.

    ``FastMCP.tool`` registers through ``add_tool``, so flattening here covers
    both ``@mcp.tool`` and ``@blueteam_tool``.
    """

    def add_tool(self, fn: Any, **kwargs: Any) -> None:
        super().add_tool(flatten_model_param(fn), **kwargs)
