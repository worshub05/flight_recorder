from __future__ import annotations

import inspect
import json
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from flightrec.journal import Journal
from flightrec.locks import ResourceLockManager
from flightrec.state import StateStore
from flightrec.tokens import TokenError, TokenIssuer
from flightrec.tools import ToolRegistry, ToolSpec, UnknownToolError


@dataclass(frozen=True)
class GuardRequest:
    agent_id: str
    tool: str
    kind: str
    resource: str
    args: dict[str, Any]
    parent_task: str = ""
    idempotency_key: str = ""


@dataclass(frozen=True)
class GuardDecision:
    decision: str  # "allow" | "deny" | "hold"
    reason: str = ""


GuardFn = Callable[[GuardRequest], GuardDecision | str | None]
PostGuardFn = Callable[[GuardRequest, Any], GuardDecision | str | None]


@dataclass(frozen=True)
class BrokerResult:
    ok: bool
    decision: str  # "allowed" | "refused" | "held"
    agent_id: str
    tool: str
    resource: str
    output: Any = None
    reason: str = ""
    error: str = ""
    snapshot_ref: str = ""
    call_id: str = ""
    deduplicated: bool = False


@dataclass(frozen=True)
class HeldCall:
    call_id: str
    agent_id: str
    parent_task: str
    tool: str
    resource: str
    args: dict[str, Any]
    idempotency_key: str
    reason: str
    status: str
    created_at: float


class Broker:
    """Chokepoint mediating every agent tool call across the 7-step safety pipeline."""

    def __init__(
        self,
        *,
        issuer: TokenIssuer,
        registry: ToolRegistry,
        journal: Journal,
        state: StateStore,
        db_path: str | Path | None = None,
        lock_dir: str | Path | None = None,
    ) -> None:
        self.issuer = issuer
        self.registry = registry
        self.journal = journal
        self.state = state
        resolved_db = (
            str(db_path)
            if db_path is not None
            else (state.db_path if state.db_path != ":memory:" else ":memory:")
        )
        self._db_path = resolved_db
        self._lock = threading.RLock()
        self._guards: list[GuardFn] = []
        self._post_guards: list[PostGuardFn] = []
        self.locks = ResourceLockManager(lock_dir)
        self._conn = sqlite3.connect(
            self._db_path,
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            if self._db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA synchronous=FULL;")
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS idempotency_cache (
                        agent_id TEXT NOT NULL,
                        idempotency_key TEXT NOT NULL,
                        result_json TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        PRIMARY KEY (agent_id, idempotency_key)
                    );
                    """
                )
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS hold_queue (
                        call_id TEXT PRIMARY KEY,
                        agent_id TEXT NOT NULL,
                        parent_task TEXT NOT NULL,
                        tool TEXT NOT NULL,
                        resource TEXT NOT NULL,
                        args_json TEXT NOT NULL,
                        idempotency_key TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        status TEXT NOT NULL,
                        created_at REAL NOT NULL
                    );
                    """
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def add_guard(self, guard: GuardFn) -> None:
        with self._lock:
            self._guards.append(guard)

    def add_post_guard(self, guard: PostGuardFn) -> None:
        with self._lock:
            self._post_guards.append(guard)

    def call(
        self,
        *,
        token: str,
        tool: str,
        args: dict[str, Any] | None = None,
        parent_task: str = "",
        idempotency_key: str = "",
    ) -> BrokerResult:
        call_args = dict(args or {})

        # Step 1: Verify token (signature, expiry, revocation)
        try:
            payload = self.issuer.verify(token, is_write=False)
        except TokenError as exc:
            agent_id = exc.agent_id or "unknown"
            self.journal.record_attempt(
                agent_id=agent_id,
                parent_task=parent_task,
                tool=tool,
                args=call_args,
                idempotency_key=idempotency_key,
                decision="refused",
                reason=str(exc),
            )
            return BrokerResult(
                ok=False,
                decision="refused",
                agent_id=agent_id,
                tool=tool,
                resource="",
                reason=str(exc),
            )

        agent_id = payload.agent_id

        # Step 2: Resolve tool and extract target resource
        try:
            spec = self.registry.get(tool)
        except UnknownToolError as exc:
            self.journal.record_attempt(
                agent_id=agent_id,
                parent_task=parent_task,
                tool=tool,
                args=call_args,
                idempotency_key=idempotency_key,
                decision="refused",
                reason=str(exc),
            )
            return BrokerResult(
                ok=False,
                decision="refused",
                agent_id=agent_id,
                tool=tool,
                resource="",
                reason=str(exc),
            )

        resource = self.registry.extract_resource(tool, call_args)

        # Enforce read-only containment once tool mutability is known
        try:
            self.issuer.verify(token, is_write=spec.is_mutating)
        except TokenError as exc:
            self.journal.record_attempt(
                agent_id=agent_id,
                parent_task=parent_task,
                tool=tool,
                resource=resource,
                args=call_args,
                idempotency_key=idempotency_key,
                decision="refused",
                reason=str(exc),
            )
            return BrokerResult(
                ok=False,
                decision="refused",
                agent_id=agent_id,
                tool=tool,
                resource=resource,
                reason=str(exc),
            )

        # Step 3: Idempotency check
        if idempotency_key:
            cached = self._lookup_idempotent(agent_id, idempotency_key)
            if cached is not None:
                return BrokerResult(
                    ok=cached.ok,
                    decision=cached.decision,
                    agent_id=cached.agent_id,
                    tool=cached.tool,
                    resource=cached.resource,
                    output=cached.output,
                    reason=cached.reason,
                    error=cached.error,
                    snapshot_ref=cached.snapshot_ref,
                    call_id=cached.call_id,
                    deduplicated=True,
                )

        # Step 4: Scope check
        if not payload.allows(tool, resource):
            reason = f"Scope denied for {tool}:{resource}"
            self.journal.record_attempt(
                agent_id=agent_id,
                parent_task=parent_task,
                tool=tool,
                resource=resource,
                args=call_args,
                idempotency_key=idempotency_key,
                decision="refused",
                reason=reason,
            )
            return BrokerResult(
                ok=False,
                decision="refused",
                agent_id=agent_id,
                tool=tool,
                resource=resource,
                reason=reason,
            )

        # Check if an operator pre-approved a held call matching this idempotency key
        pre_approved = (
            self._consume_approved_hold(agent_id, idempotency_key)
            if idempotency_key
            else False
        )

        # Step 5: Shared hold containment + Supervisor guards (allow / deny / hold)
        if not pre_approved:
            if self.issuer.is_held(agent_id):
                decision, reason = (
                    "hold",
                    f"Agent '{agent_id}' is contained in hold mode",
                )
            else:
                decision, reason = self._evaluate_guards(
                    GuardRequest(
                        agent_id=agent_id,
                        tool=tool,
                        kind=spec.kind,
                        resource=resource,
                        args=call_args,
                        parent_task=parent_task,
                        idempotency_key=idempotency_key,
                    )
                )

            if decision == "deny":
                deny_reason = reason or "Denied by supervisor guard"
                self.journal.record_attempt(
                    agent_id=agent_id,
                    parent_task=parent_task,
                    tool=tool,
                    resource=resource,
                    args=call_args,
                    idempotency_key=idempotency_key,
                    decision="refused",
                    reason=deny_reason,
                )
                return BrokerResult(
                    ok=False,
                    decision="refused",
                    agent_id=agent_id,
                    tool=tool,
                    resource=resource,
                    reason=deny_reason,
                )

            if decision == "hold":
                hold_reason = reason or "Held by supervisor guard"
                call_id = self._enqueue_hold(
                    agent_id=agent_id,
                    parent_task=parent_task,
                    tool=tool,
                    resource=resource,
                    args=call_args,
                    idempotency_key=idempotency_key,
                    reason=hold_reason,
                )
                self.journal.record_attempt(
                    agent_id=agent_id,
                    parent_task=parent_task,
                    tool=tool,
                    resource=resource,
                    args=call_args,
                    idempotency_key=idempotency_key,
                    decision="held",
                    reason=hold_reason,
                )
                return BrokerResult(
                    ok=False,
                    decision="held",
                    agent_id=agent_id,
                    tool=tool,
                    resource=resource,
                    reason=hold_reason,
                    call_id=call_id,
                )

        # Steps 6 & 7: Snapshot (under per-resource lock), journal, and execute
        return self._snapshot_journal_execute(
            agent_id=agent_id,
            spec=spec,
            resource=resource,
            call_args=call_args,
            parent_task=parent_task,
            idempotency_key=idempotency_key,
        )

    def _snapshot_journal_execute(
        self,
        *,
        agent_id: str,
        spec: ToolSpec,
        resource: str,
        call_args: dict[str, Any],
        parent_task: str,
        idempotency_key: str,
    ) -> BrokerResult:
        with self.locks.acquire(resource):
            # Step 6: Copy-on-write snapshot before mutation
            snapshot_ref = ""
            if spec.is_mutating and resource:
                snapshot_ref = self.state.capture_snapshot(resource)

            # Step 7a: Journal attempt before executing tool
            self.journal.record_attempt(
                agent_id=agent_id,
                parent_task=parent_task,
                tool=spec.name,
                resource=resource,
                args=call_args,
                idempotency_key=idempotency_key,
                decision="allowed",
                snapshot_ref=snapshot_ref,
            )

            # Step 7b: Execute tool
            try:
                invoke_args = dict(call_args)
                sig = inspect.signature(spec.handler)
                if "_agent_id" in sig.parameters:
                    invoke_args["_agent_id"] = agent_id
                output = spec.handler(**invoke_args)
            except Exception as exc:  # noqa: BLE001
                err_msg = f"{type(exc).__name__}: {exc}"
                self.journal.record_outcome(
                    agent_id=agent_id,
                    parent_task=parent_task,
                    tool=spec.name,
                    resource=resource,
                    idempotency_key=idempotency_key,
                    decision="allowed",
                    snapshot_ref=snapshot_ref,
                    outcome={"ok": False, "error": err_msg},
                )
                return BrokerResult(
                    ok=False,
                    decision="allowed",
                    agent_id=agent_id,
                    tool=spec.name,
                    resource=resource,
                    error=err_msg,
                    snapshot_ref=snapshot_ref,
                )

            # Step 7c: Journal outcome and evaluate post-call guards
            self.journal.record_outcome(
                agent_id=agent_id,
                parent_task=parent_task,
                tool=spec.name,
                resource=resource,
                idempotency_key=idempotency_key,
                decision="allowed",
                snapshot_ref=snapshot_ref,
                outcome={"ok": True, "result": output},
            )
            self._evaluate_post_guards(
                GuardRequest(
                    agent_id=agent_id,
                    tool=spec.name,
                    kind=spec.kind,
                    resource=resource,
                    args=call_args,
                    parent_task=parent_task,
                    idempotency_key=idempotency_key,
                ),
                output,
            )
            result = BrokerResult(
                ok=True,
                decision="allowed",
                agent_id=agent_id,
                tool=spec.name,
                resource=resource,
                output=output,
                snapshot_ref=snapshot_ref,
            )
            if idempotency_key:
                self._save_idempotent(agent_id, idempotency_key, result)
            return result

    def _evaluate_guards(self, request: GuardRequest) -> tuple[str, str]:
        with self._lock:
            guards = list(self._guards)
        for guard in guards:
            raw = guard(request)
            if raw is None:
                continue
            if isinstance(raw, str):
                decision, reason = raw, ""
            else:
                decision, reason = raw.decision, raw.reason
            if decision in ("deny", "hold"):
                return decision, reason
        return "allow", ""

    def _evaluate_post_guards(self, request: GuardRequest, output: Any) -> None:
        with self._lock:
            guards = list(self._post_guards)
        for guard in guards:
            guard(request, output)

    def _lookup_idempotent(
        self, agent_id: str, idempotency_key: str
    ) -> BrokerResult | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT result_json FROM idempotency_cache
                WHERE agent_id = ? AND idempotency_key = ?;
                """,
                (agent_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        data = json.loads(row["result_json"])
        return BrokerResult(**data)

    def _save_idempotent(
        self, agent_id: str, idempotency_key: str, result: BrokerResult
    ) -> None:
        encoded = json.dumps(
            {
                "ok": result.ok,
                "decision": result.decision,
                "agent_id": result.agent_id,
                "tool": result.tool,
                "resource": result.resource,
                "output": result.output,
                "reason": result.reason,
                "error": result.error,
                "snapshot_ref": result.snapshot_ref,
                "call_id": result.call_id,
                "deduplicated": False,
            },
            sort_keys=True,
        )
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO idempotency_cache (
                        agent_id, idempotency_key, result_json, created_at
                    ) VALUES (?, ?, ?, ?);
                    """,
                    (agent_id, idempotency_key, encoded, time.time()),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def _enqueue_hold(
        self,
        *,
        agent_id: str,
        parent_task: str,
        tool: str,
        resource: str,
        args: dict[str, Any],
        idempotency_key: str,
        reason: str,
    ) -> str:
        call_id = f"hold-{uuid.uuid4().hex[:12]}"
        encoded_args = json.dumps(args, sort_keys=True)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO hold_queue (
                        call_id, agent_id, parent_task, tool, resource,
                        args_json, idempotency_key, reason, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'held', ?);
                    """,
                    (
                        call_id,
                        agent_id,
                        parent_task,
                        tool,
                        resource,
                        encoded_args,
                        idempotency_key,
                        reason,
                        time.time(),
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise
        return call_id

    def _consume_approved_hold(self, agent_id: str, idempotency_key: str) -> bool:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                row = self._conn.execute(
                    """
                    SELECT call_id FROM hold_queue
                    WHERE agent_id = ? AND idempotency_key = ? AND status = 'approved'
                    ORDER BY created_at ASC LIMIT 1;
                    """,
                    (agent_id, idempotency_key),
                ).fetchone()
                if row is None:
                    self._conn.execute("COMMIT;")
                    return False
                self._conn.execute(
                    "UPDATE hold_queue SET status = 'released' WHERE call_id = ?;",
                    (str(row["call_id"]),),
                )
                self._conn.execute("COMMIT;")
                return True
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def approve(self, call_id: str) -> HeldCall:
        """Mark a held call as approved in the DB so release() or an agent retry runs it."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                row = self._conn.execute(
                    "SELECT * FROM hold_queue WHERE call_id = ?;", (call_id,)
                ).fetchone()
                if row is None or str(row["status"]) != "held":
                    raise KeyError(f"No active held call with id '{call_id}'")
                self._conn.execute(
                    "UPDATE hold_queue SET status = 'approved' WHERE call_id = ?;",
                    (call_id,),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

        self.journal.record_control(
            agent_id=str(row["agent_id"]),
            action="hold_approved",
            resource=str(row["resource"]),
            details={"call_id": call_id},
        )
        return HeldCall(
            call_id=str(row["call_id"]),
            agent_id=str(row["agent_id"]),
            parent_task=str(row["parent_task"]),
            tool=str(row["tool"]),
            resource=str(row["resource"]),
            args=json.loads(row["args_json"]),
            idempotency_key=str(row["idempotency_key"]),
            reason=str(row["reason"]),
            status="approved",
            created_at=float(row["created_at"]),
        )

    def list_held(self, agent_id: str | None = None) -> list[HeldCall]:
        with self._lock:
            if agent_id is None:
                rows = self._conn.execute(
                    "SELECT * FROM hold_queue WHERE status = 'held' ORDER BY created_at ASC;"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM hold_queue
                    WHERE status = 'held' AND agent_id = ?
                    ORDER BY created_at ASC;
                    """,
                    (agent_id,),
                ).fetchall()
        return [
            HeldCall(
                call_id=str(r["call_id"]),
                agent_id=str(r["agent_id"]),
                parent_task=str(r["parent_task"]),
                tool=str(r["tool"]),
                resource=str(r["resource"]),
                args=json.loads(r["args_json"]),
                idempotency_key=str(r["idempotency_key"]),
                reason=str(r["reason"]),
                status=str(r["status"]),
                created_at=float(r["created_at"]),
            )
            for r in rows
        ]

    def release(self, call_id: str) -> BrokerResult:
        """Approve and immediately execute a held call."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                row = self._conn.execute(
                    "SELECT * FROM hold_queue WHERE call_id = ?;", (call_id,)
                ).fetchone()
                if row is None or str(row["status"]) not in ("held", "approved"):
                    raise KeyError(f"No active held call with id '{call_id}'")
                self._conn.execute(
                    "UPDATE hold_queue SET status = 'released' WHERE call_id = ?;",
                    (call_id,),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

        held = HeldCall(
            call_id=str(row["call_id"]),
            agent_id=str(row["agent_id"]),
            parent_task=str(row["parent_task"]),
            tool=str(row["tool"]),
            resource=str(row["resource"]),
            args=json.loads(row["args_json"]),
            idempotency_key=str(row["idempotency_key"]),
            reason=str(row["reason"]),
            status="released",
            created_at=float(row["created_at"]),
        )
        self.journal.record_control(
            agent_id=held.agent_id,
            action="hold_released",
            resource=held.resource,
            details={"call_id": call_id},
        )
        spec = self.registry.get(held.tool)
        return self._snapshot_journal_execute(
            agent_id=held.agent_id,
            spec=spec,
            resource=held.resource,
            call_args=held.args,
            parent_task=held.parent_task,
            idempotency_key=held.idempotency_key,
        )

    def discard(self, call_id: str, reason: str = "Discarded by operator") -> None:
        """Cancel a held call so it never executes."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                row = self._conn.execute(
                    "SELECT * FROM hold_queue WHERE call_id = ?;", (call_id,)
                ).fetchone()
                if row is None or str(row["status"]) not in ("held", "approved"):
                    raise KeyError(f"No active held call with id '{call_id}'")
                self._conn.execute(
                    "UPDATE hold_queue SET status = 'discarded' WHERE call_id = ?;",
                    (call_id,),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

        self.journal.record_control(
            agent_id=str(row["agent_id"]),
            action="hold_discarded",
            resource=str(row["resource"]),
            reason=reason,
            details={"call_id": call_id},
        )

    def discard_all(
        self, agent_id: str, reason: str = "Discarded all held calls for agent"
    ) -> int:
        """Cancel all pending held calls belonging to agent_id."""
        held_calls = self.list_held(agent_id)
        for item in held_calls:
            self.discard(item.call_id, reason=reason)
        return len(held_calls)
