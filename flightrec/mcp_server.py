from __future__ import annotations

import inspect
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any, get_type_hints

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from flightrec.runtime import FlightRecorderSystem, create_flight_recorder
from flightrec.tools import ToolSpec

INTERNAL_PARAMS = frozenset({"_agent_id", "agent_id", "state"})


class BrokerToolError(RuntimeError):
    """Raised when the Flight Recorder broker refuses, holds, or fails a tool call."""


def _make_visible_wrapper(
    spec: ToolSpec,
    system: FlightRecorderSystem,
    token: str,
) -> Callable[..., Any]:
    """Wrap a registered tool so MCP exposes only user-facing args and routes via Broker."""
    orig_sig = inspect.signature(spec.handler)
    visible_params = [
        param
        for name, param in orig_sig.parameters.items()
        if name not in INTERNAL_PARAMS and not name.startswith("_")
    ]
    visible_names = {p.name for p in visible_params}

    try:
        orig_hints = get_type_hints(spec.handler)
    except Exception:  # noqa: BLE001
        orig_hints = dict(getattr(spec.handler, "__annotations__", {}))

    clean_annotations = {
        k: v for k, v in orig_hints.items() if k in visible_names or k == "return"
    }

    def tool_wrapper(*args: Any, **kwargs: Any) -> Any:
        bound = new_sig.bind(*args, **kwargs)
        bound.apply_defaults()
        call_args = dict(bound.arguments)
        result = system.broker.call(
            token=token,
            tool=spec.name,
            args=call_args,
        )
        if not result.ok:
            detail = result.reason or result.error or f"Call {result.decision}"
            raise BrokerToolError(f"[{result.decision.upper()}] {detail}")
        return result.output

    new_sig = orig_sig.replace(parameters=visible_params)
    tool_wrapper.__name__ = spec.name
    tool_wrapper.__qualname__ = spec.name
    tool_wrapper.__doc__ = spec.description
    tool_wrapper.__signature__ = new_sig  # type: ignore[attr-defined]
    tool_wrapper.__annotations__ = clean_annotations
    return tool_wrapper


def build_mcp_server(
    system: FlightRecorderSystem,
    token: str,
    *,
    server_name: str = "flight-recorder",
) -> MCPServer:
    """Create an MCP server bound to a single agent token and shared FlightRecorderSystem."""
    if not token:
        raise ValueError("FLIGHTREC_TOKEN must be provided to start the MCP server")

    server = MCPServer(server_name)
    for spec in system.registry.list_tools():
        wrapper = _make_visible_wrapper(spec, system, token)
        annotations = ToolAnnotations(
            read_only_hint=(spec.kind == "read"),
            destructive_hint=(spec.kind != "read"),
        )
        server.add_tool(
            wrapper,
            name=spec.name,
            description=spec.description,
            annotations=annotations,
        )
    return server


def main() -> None:
    run_dir = os.environ.get("FLIGHTREC_RUN_DIR", "runs/mcp_live")
    run_id = os.environ.get("FLIGHTREC_RUN_ID", "mcp-run")
    token = os.environ.get("FLIGHTREC_TOKEN", "").strip()
    seed = os.environ.get("FLIGHTREC_SEED_DEMO", "0").lower() in ("1", "true", "yes")

    if not token:
        raise SystemExit("Error: FLIGHTREC_TOKEN environment variable is required.")

    system = create_flight_recorder(
        Path(run_dir),
        run_id=run_id,
        seed_demo_data=seed,
        enable_supervisor=True,
    )
    try:
        server = build_mcp_server(system, token)
        server.run(transport="stdio")
    finally:
        system.close()


if __name__ == "__main__":
    main()
