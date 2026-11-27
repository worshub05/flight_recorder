from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from flightrec.state import StateStore

VALID_KINDS = frozenset({"read", "write", "irreversible"})


class UnknownToolError(KeyError):
    """Raised when an agent calls a tool that is not registered."""


@dataclass(frozen=True)
class ToolSpec:
    name: str
    kind: str  # "read" | "write" | "irreversible"
    resource_arg: str
    description: str
    handler: Callable[..., Any]

    @property
    def is_mutating(self) -> bool:
        return self.kind in ("write", "irreversible")


class ToolRegistry:
    """Registry mapping tool names to their kind, resource argument, and handler."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(
        self,
        *,
        name: str,
        kind: str,
        resource_arg: str,
        description: str,
        handler: Callable[..., Any],
    ) -> ToolSpec:
        if kind not in VALID_KINDS:
            raise ValueError(
                f"Invalid tool kind '{kind}'; expected one of {sorted(VALID_KINDS)}"
            )
        spec = ToolSpec(
            name=name,
            kind=kind,
            resource_arg=resource_arg,
            description=description,
            handler=handler,
        )
        self._tools[name] = spec
        return spec

    def get(self, name: str) -> ToolSpec:
        try:
            return self._tools[name]
        except KeyError as exc:
            raise UnknownToolError(f"Unknown tool: {name}") from exc

    def list_tools(self) -> list[ToolSpec]:
        return list(self._tools.values())

    def extract_resource(self, name: str, args: dict[str, Any]) -> str:
        spec = self.get(name)
        if not spec.resource_arg:
            return ""
        raw = args.get(spec.resource_arg, "")
        return "" if raw is None else str(raw)


def build_demo_registry(state: StateStore) -> ToolRegistry:
    """Create the six Flight Recorder demo tools backed by a StateStore."""
    registry = ToolRegistry()

    def list_docs(prefix: str = "") -> list[str]:
        all_keys = state.keys(prefix)
        if prefix:
            return all_keys
        return [k for k in all_keys if not k.startswith("db/")]

    def read_doc(path: str) -> str:
        if not state.exists(path):
            raise FileNotFoundError(f"Document not found: {path}")
        return str(state.get(path))

    def write_doc(path: str, content: str) -> dict[str, Any]:
        version = state.set(path, content)
        return {"path": path, "version": version}

    def delete_doc(path: str) -> dict[str, Any]:
        version = state.delete(path)
        return {"deleted": path, "version": version}

    def update_record(record_id: str, updates: dict[str, Any]) -> dict[str, Any]:
        current = state.get(record_id)
        if not isinstance(current, dict):
            raise KeyError(f"Customer record not found: {record_id}")
        merged = {**current, **updates}
        version = state.set(record_id, merged)
        return {"record_id": record_id, "record": merged, "version": version}

    def send_email(
        to: str,
        subject: str,
        body: str,
        *,
        _agent_id: str = "unknown",
    ) -> dict[str, Any]:
        item = state.record_outbox(
            agent_id=_agent_id,
            tool="send_email",
            resource=to,
            payload={"to": to, "subject": subject, "body": body},
            suggested_correction=(
                f"Send follow-up correction email to {to} regarding '{subject}'"
            ),
        )
        return {"sent": True, "outbox_id": item.id, "to": to, "subject": subject}

    registry.register(
        name="list_docs",
        kind="read",
        resource_arg="prefix",
        description="List available documents matching an optional path prefix.",
        handler=list_docs,
    )
    registry.register(
        name="read_doc",
        kind="read",
        resource_arg="path",
        description="Read the text contents of a document at path.",
        handler=read_doc,
    )
    registry.register(
        name="write_doc",
        kind="write",
        resource_arg="path",
        description="Create or overwrite a document at path.",
        handler=write_doc,
    )
    registry.register(
        name="delete_doc",
        kind="write",
        resource_arg="path",
        description="Delete a document at path.",
        handler=delete_doc,
    )
    registry.register(
        name="update_record",
        kind="write",
        resource_arg="record_id",
        description="Update fields on a structured database record.",
        handler=update_record,
    )
    registry.register(
        name="send_email",
        kind="irreversible",
        resource_arg="to",
        description="Send an outbound email to a recipient.",
        handler=send_email,
    )

    return registry
