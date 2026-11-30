from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import Any

from flightrec.journal import Journal, JournalEntry
from flightrec.locks import ResourceLockManager
from flightrec.state import StateStore
from flightrec.tools import ToolRegistry

DEFAULT_MUTATING_TOOLS = frozenset(
    {"write_doc", "delete_doc", "update_record", "send_email"}
)


@dataclass(frozen=True)
class WriteRecord:
    attempt_seq: int
    outcome_seq: int
    agent_id: str
    tool: str
    resource: str
    snapshot_ref: str
    pre_version: int
    post_version: int


@dataclass(frozen=True)
class PlannedRestore:
    resource: str
    snapshot_ref: str
    target_attempt_seq: int
    newest_attempt_seq: int
    expected_version: int
    previous_value: Any
    current_value: Any
    writes_undone: int


@dataclass(frozen=True)
class RollbackConflict:
    resource: str
    reason: str
    conflicting_agents: list[str]
    target_attempt_seq: int
    expected_version: int
    actual_version: int
    current_value: Any


@dataclass(frozen=True)
class IrreversibleActionItem:
    outbox_id: int
    agent_id: str
    tool: str
    resource: str
    payload: dict[str, Any]
    suggested_correction: str


@dataclass(frozen=True)
class RollbackPlan:
    agent_id: str
    since_seq: int
    restores: list[PlannedRestore]
    conflicts: list[RollbackConflict]
    irreversible_actions: list[IrreversibleActionItem]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RollbackReport:
    agent_id: str
    since_seq: int
    restored: list[PlannedRestore]
    conflicts: list[RollbackConflict]
    irreversible_actions: list[IrreversibleActionItem]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class RollbackEngine:
    """Plans and executes conflict-aware surgical rollback for a single agent."""

    def __init__(
        self,
        *,
        journal: Journal,
        state: StateStore,
        registry: ToolRegistry | None = None,
        locks: ResourceLockManager | None = None,
    ) -> None:
        self.journal = journal
        self.state = state
        self.registry = registry
        self.locks = locks or ResourceLockManager()

    def _tool_kind(self, tool: str) -> str:
        if self.registry is not None:
            try:
                return self.registry.get(tool).kind
            except KeyError:
                pass
        if tool == "send_email":
            return "irreversible"
        if tool in DEFAULT_MUTATING_TOOLS:
            return "write"
        return "read"

    def _collect_successful_writes(self) -> list[WriteRecord]:
        entries = self.journal.since(0)
        pending: dict[tuple[str, str, str], JournalEntry] = {}
        writes: list[WriteRecord] = []

        for entry in entries:
            if self._tool_kind(entry.tool) != "write":
                continue
            key = (entry.agent_id, entry.tool, entry.idempotency_key)
            if entry.entry_type == "attempt" and entry.decision == "allowed":
                pending[key] = entry
            elif entry.entry_type == "outcome" and entry.decision == "allowed":
                outcome = json.loads(entry.outcome_json or "{}")
                attempt = pending.pop(key, None)
                if outcome.get("ok") is True and attempt is not None:
                    snap_ref = attempt.snapshot_ref or entry.snapshot_ref
                    snap = self.state.get_snapshot(snap_ref) if snap_ref else None
                    pre_ver = snap.pre_version if snap is not None else 0
                    writes.append(
                        WriteRecord(
                            attempt_seq=attempt.seq,
                            outcome_seq=entry.seq,
                            agent_id=attempt.agent_id,
                            tool=attempt.tool,
                            resource=attempt.resource,
                            snapshot_ref=snap_ref,
                            pre_version=pre_ver,
                            post_version=pre_ver + 1,
                        )
                    )
        return writes

    def _collect_irreversible_actions(
        self, agent_id: str, since_seq: int
    ) -> list[IrreversibleActionItem]:
        entries = self.journal.since(0)
        matched_count = 0
        total_agent_irreversible = 0
        for entry in entries:
            if (
                entry.entry_type == "outcome"
                and entry.agent_id == agent_id
                and entry.decision == "allowed"
                and self._tool_kind(entry.tool) == "irreversible"
            ):
                outcome = json.loads(entry.outcome_json or "{}")
                if outcome.get("ok") is True:
                    total_agent_irreversible += 1
                    if entry.seq >= since_seq:
                        matched_count += 1

        outbox_items = self.state.list_outbox(agent_id)
        if since_seq > 1 and total_agent_irreversible > 0:
            outbox_items = outbox_items[-matched_count:] if matched_count > 0 else []

        return [
            IrreversibleActionItem(
                outbox_id=item.id,
                agent_id=item.agent_id,
                tool=item.tool,
                resource=item.resource,
                payload=dict(item.payload),
                suggested_correction=item.suggested_correction,
            )
            for item in outbox_items
        ]

    def plan(self, agent_id: str, *, since_seq: int = 1) -> RollbackPlan:
        """Build a surgical rollback plan ordered newest-write-first per resource."""
        all_writes = self._collect_successful_writes()
        target_writes = [
            w
            for w in all_writes
            if w.agent_id == agent_id and w.attempt_seq >= since_seq and w.resource
        ]

        # Group target writes per resource, ordered newest write first
        by_resource: dict[str, list[WriteRecord]] = {}
        for write in target_writes:
            by_resource.setdefault(write.resource, []).append(write)
        for resource_writes in by_resource.values():
            resource_writes.sort(key=lambda w: w.attempt_seq, reverse=True)

        # Process resources in reverse order of their newest write
        ordered_resources = sorted(
            by_resource.keys(),
            key=lambda r: by_resource[r][0].attempt_seq,
            reverse=True,
        )

        restores: list[PlannedRestore] = []
        conflicts: list[RollbackConflict] = []

        for resource in ordered_resources:
            newest_first = by_resource[resource]
            newest_write = newest_first[0]
            earliest_write = newest_first[-1]
            expected_version = newest_write.post_version
            actual_version = self.state.get_version(resource)

            later_other_writers = sorted(
                {
                    w.agent_id
                    for w in all_writes
                    if w.resource == resource
                    and w.agent_id != agent_id
                    and w.attempt_seq > earliest_write.attempt_seq
                }
            )

            if later_other_writers or actual_version != expected_version:
                who = (
                    ", ".join(later_other_writers)
                    if later_other_writers
                    else "concurrent writer"
                )
                conflicts.append(
                    RollbackConflict(
                        resource=resource,
                        reason=(
                            f"Resource '{resource}' was modified after {agent_id} "
                            f"by {who} (expected v{expected_version}, found v{actual_version})"
                        ),
                        conflicting_agents=later_other_writers,
                        target_attempt_seq=earliest_write.attempt_seq,
                        expected_version=expected_version,
                        actual_version=actual_version,
                        current_value=self.state.get(resource),
                    )
                )
                continue

            snap = self.state.get_snapshot(earliest_write.snapshot_ref)
            previous_value = snap.value if (snap is not None and snap.existed) else None
            restores.append(
                PlannedRestore(
                    resource=resource,
                    snapshot_ref=earliest_write.snapshot_ref,
                    target_attempt_seq=earliest_write.attempt_seq,
                    newest_attempt_seq=newest_write.attempt_seq,
                    expected_version=expected_version,
                    previous_value=previous_value,
                    current_value=self.state.get(resource),
                    writes_undone=len(newest_first),
                )
            )

        irreversible = self._collect_irreversible_actions(agent_id, since_seq)
        return RollbackPlan(
            agent_id=agent_id,
            since_seq=since_seq,
            restores=restores,
            conflicts=conflicts,
            irreversible_actions=irreversible,
        )

    def apply(self, plan: RollbackPlan) -> RollbackReport:
        """Apply a RollbackPlan after re-checking live key versions under resource locks."""
        restored: list[PlannedRestore] = []
        conflicts: list[RollbackConflict] = list(plan.conflicts)

        for item in plan.restores:
            with self.locks.acquire(item.resource):
                actual_version = self.state.get_version(item.resource)
                if actual_version != item.expected_version:
                    all_writes = self._collect_successful_writes()
                    later_writers = sorted(
                        {
                            w.agent_id
                            for w in all_writes
                            if w.resource == item.resource
                            and w.agent_id != plan.agent_id
                            and w.attempt_seq > item.target_attempt_seq
                        }
                    )
                    who = (
                        ", ".join(later_writers)
                        if later_writers
                        else "late writer after plan"
                    )
                    conflicts.append(
                        RollbackConflict(
                            resource=item.resource,
                            reason=(
                                f"Late write detected on '{item.resource}' by {who} "
                                f"(expected v{item.expected_version}, found v{actual_version})"
                            ),
                            conflicting_agents=later_writers,
                            target_attempt_seq=item.target_attempt_seq,
                            expected_version=item.expected_version,
                            actual_version=actual_version,
                            current_value=self.state.get(item.resource),
                        )
                    )
                    continue

                new_version = self.state.restore_snapshot(
                    item.resource, item.snapshot_ref
                )
                self.journal.record_control(
                    agent_id=plan.agent_id,
                    action="rollback_restore",
                    resource=item.resource,
                    reason=(
                        f"Restored '{item.resource}' from snapshot {item.snapshot_ref}"
                    ),
                    details={
                        "snapshot_ref": item.snapshot_ref,
                        "from_version": actual_version,
                        "to_version": new_version,
                        "since_seq": plan.since_seq,
                    },
                )
                restored.append(item)

        self.journal.record_control(
            agent_id=plan.agent_id,
            action="rollback_applied",
            reason=(
                f"Applied rollback for {plan.agent_id}: "
                f"{len(restored)} restored, {len(conflicts)} conflicts, "
                f"{len(plan.irreversible_actions)} irreversible"
            ),
            details={
                "since_seq": plan.since_seq,
                "restored_count": len(restored),
                "conflict_count": len(conflicts),
                "irreversible_count": len(plan.irreversible_actions),
            },
        )

        return RollbackReport(
            agent_id=plan.agent_id,
            since_seq=plan.since_seq,
            restored=restored,
            conflicts=conflicts,
            irreversible_actions=list(plan.irreversible_actions),
        )

    def rollback(self, agent_id: str, *, since_seq: int = 1) -> RollbackReport:
        """Convenience helper to plan and apply rollback in one call."""
        plan = self.plan(agent_id, since_seq=since_seq)
        return self.apply(plan)
