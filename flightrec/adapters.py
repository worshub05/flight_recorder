from __future__ import annotations

import functools
from collections.abc import Callable
from typing import Any

from flightrec.hitl import ApprovalGate, LiveEnvelopeRegistry
from flightrec.provenance import CausalProvenanceGraph


class ContainmentBlockedError(RuntimeError):
    """Raised when Flight Recorder blocks a tool invocation due to containment or envelope policy."""


class AgentSessionGuard:
    """Framework-agnostic runtime guard for LangGraph, CrewAI, AutoGen, and OpenAI Agents SDK tools."""

    def __init__(
        self,
        envelopes: LiveEnvelopeRegistry | None = None,
        provenance: CausalProvenanceGraph | None = None,
        approval_gate: ApprovalGate | None = None,
    ) -> None:
        self.envelopes = envelopes or LiveEnvelopeRegistry()
        self.provenance = provenance or CausalProvenanceGraph()
        self.approval_gate = approval_gate
        self._states: dict[str, str] = {}
        self._seq = 0

    def set_containment(self, agent_id: str, level: str) -> None:
        self._states[agent_id] = level

    def get_containment(self, agent_id: str) -> str:
        return self._states.get(agent_id, "running")

    def guard_tool(
        self,
        agent_id: str,
        tool_name: str,
        *,
        access: str = "read",  # "read" | "write" | "outbox"
        requires_hitl: bool = False,
        resource_arg: str | None = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                self._seq += 1
                seq = self._seq
                state = self.get_containment(agent_id)

                if state in {"hold", "terminate"}:
                    raise ContainmentBlockedError(
                        f"Agent '{agent_id}' is in '{state}' containment"
                    )
                if state == "read-only" and access in {"write", "outbox"}:
                    raise ContainmentBlockedError(
                        f"Agent '{agent_id}' is restricted to read-only mode"
                    )

                env = self.envelopes.get_envelope(agent_id)
                allowed_tools = env.get("allowed_tools")
                if allowed_tools is not None and tool_name not in allowed_tools:
                    raise ContainmentBlockedError(
                        f"Tool '{tool_name}' outside safety envelope for '{agent_id}'"
                    )

                target_key = (
                    str(kwargs.get(resource_arg, tool_name))
                    if resource_arg
                    else tool_name
                )

                if (
                    access == "outbox"
                    and requires_hitl
                    and self.approval_gate is not None
                ):
                    intent = self.approval_gate.hold_intent(
                        agent_id=agent_id, tool=tool_name, arguments=kwargs
                    )
                    self.provenance.record_outbox(
                        seq=seq,
                        agent_id=agent_id,
                        action_id=intent.intent_id,
                        target=target_key,
                    )
                    return {"status": "pending_approval", "intent_id": intent.intent_id}

                result = fn(*args, **kwargs)

                if access == "read":
                    self.provenance.record_read(
                        seq=seq, agent_id=agent_id, key=target_key, version=1
                    )
                elif access == "write":
                    self.provenance.record_write(
                        seq=seq, agent_id=agent_id, key=target_key, version=seq
                    )
                elif access == "outbox":
                    self.provenance.record_outbox(
                        seq=seq,
                        agent_id=agent_id,
                        action_id=f"outbox-{seq}",
                        target=target_key,
                    )
                return result

            return wrapper

        return decorator
