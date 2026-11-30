from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from flightrec.journal import Journal, JournalEntry
from flightrec.state import StateStore
from flightrec.tools import ToolRegistry

DEFAULT_MUTATING_TOOLS = frozenset(
    {"write_doc", "delete_doc", "update_record", "send_email"}
)


@dataclass(frozen=True)
class BlameReport:
    resource: str
    last_writer: str | None
    last_call: JournalEntry | None
    previous_value: Any
    current_value: Any
    history: list[JournalEntry]


@dataclass(frozen=True)
class JournalSummary:
    total_entries: int
    attempts: int
    outcomes: int
    controls: int
    allowed: int
    refused: int
    held: int
    by_agent: dict[str, dict[str, int]]
    chain_valid: bool


class AttributionEngine:
    """Queries the append-only journal to attribute writes, refusals, and activity."""

    def __init__(
        self,
        journal: Journal,
        state: StateStore | None = None,
        registry: ToolRegistry | None = None,
    ) -> None:
        self.journal = journal
        self.state = state
        self.registry = registry

    def _is_mutating(self, tool: str) -> bool:
        if self.registry is not None:
            try:
                return self.registry.get(tool).is_mutating
            except KeyError:
                return False
        return tool in DEFAULT_MUTATING_TOOLS

    def blame(self, resource: str) -> BlameReport:
        """Identify the last successful writer for a resource plus its full journal history."""
        entries = self.journal.since(0)
        history = [
            e
            for e in entries
            if e.resource == resource and e.entry_type in ("attempt", "outcome")
        ]

        succeeded_attempts: list[JournalEntry] = []
        pending_by_key: dict[tuple[str, str, str], JournalEntry] = {}

        for entry in history:
            if not self._is_mutating(entry.tool):
                continue
            key = (entry.agent_id, entry.tool, entry.idempotency_key)
            if entry.entry_type == "attempt" and entry.decision == "allowed":
                pending_by_key[key] = entry
            elif entry.entry_type == "outcome" and entry.decision == "allowed":
                outcome_data = json.loads(entry.outcome_json or "{}")
                if outcome_data.get("ok") is True:
                    attempt = pending_by_key.pop(key, None)
                    succeeded_attempts.append(attempt if attempt is not None else entry)

        last_call = succeeded_attempts[-1] if succeeded_attempts else None
        last_writer = last_call.agent_id if last_call is not None else None

        previous_value: Any = None
        if last_call is not None and last_call.snapshot_ref and self.state is not None:
            snap = self.state.get_snapshot(last_call.snapshot_ref)
            if snap is not None and snap.existed:
                previous_value = snap.value

        current_value: Any = (
            self.state.get(resource) if self.state is not None else None
        )

        return BlameReport(
            resource=resource,
            last_writer=last_writer,
            last_call=last_call,
            previous_value=previous_value,
            current_value=current_value,
            history=history,
        )

    def actions_by(
        self, agent_id: str, *, include_control: bool = False
    ) -> list[JournalEntry]:
        """Return all journal entries recorded for agent_id."""
        entries = self.journal.since(0)
        return [
            e
            for e in entries
            if e.agent_id == agent_id and (include_control or e.entry_type != "control")
        ]

    def refused(self, agent_id: str | None = None) -> list[JournalEntry]:
        """Return all refused attempts across the run (or for a single agent)."""
        entries = self.journal.since(0)
        return [
            e
            for e in entries
            if e.decision == "refused" and (agent_id is None or e.agent_id == agent_id)
        ]

    def summary(self) -> JournalSummary:
        """Compute per-agent and overall counts directly from the journal."""
        entries = self.journal.since(0)
        attempts = sum(1 for e in entries if e.entry_type == "attempt")
        outcomes = sum(1 for e in entries if e.entry_type == "outcome")
        controls = sum(1 for e in entries if e.entry_type == "control")
        allowed = sum(
            1 for e in entries if e.entry_type == "attempt" and e.decision == "allowed"
        )
        refused_count = sum(
            1 for e in entries if e.entry_type == "attempt" and e.decision == "refused"
        )
        held = sum(
            1 for e in entries if e.entry_type == "attempt" and e.decision == "held"
        )

        by_agent: dict[str, dict[str, int]] = {}
        for entry in entries:
            if entry.entry_type != "attempt":
                continue
            stats = by_agent.setdefault(
                entry.agent_id,
                {"allowed": 0, "refused": 0, "held": 0, "writes": 0},
            )
            if entry.decision in stats:
                stats[entry.decision] += 1
            if entry.decision == "allowed" and self._is_mutating(entry.tool):
                stats["writes"] += 1

        return JournalSummary(
            total_entries=len(entries),
            attempts=attempts,
            outcomes=outcomes,
            controls=controls,
            allowed=allowed,
            refused=refused_count,
            held=held,
            by_agent=by_agent,
            chain_valid=self.journal.verify().valid,
        )
