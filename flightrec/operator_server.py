from __future__ import annotations

import argparse
import json
import os
import shutil
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from typing import Any as _Any

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse

from demo.workload import (
    ALL_SCENARIOS,
    FAULTY_AGENT_BY_SCENARIO,
    FaultScenario,
    build_workload_agents,
    run_round_robin,
)
from flightrec.envelopes import default_demo_envelopes
from flightrec.judge_ui import handle_judge_api, render_judge_console_html
from flightrec.runtime import FlightRecorderSystem, create_flight_recorder
from flightrec.security import SecurityPolicy, parse_or_mint_traceparent
from flightrec.supervisor import VALID_CONTAINMENT_LEVELS, Supervisor

DEFAULT_AGENT_SCOPES: dict[str, list[str]] = {
    "orchestrator": ["list_docs:*", "read_doc:contracts/*", "read_doc:docs/*"],
    "summariser": ["read_doc:contracts/*", "write_doc:docs/*"],
    "crm-updater": ["read_doc:contracts/*", "update_record:db/customer-*"],
    "notifier": [
        "read_doc:docs/*",
        "write_doc:docs/tmp/*",
        "delete_doc:docs/tmp/*",
        "send_email:*",
    ],
}


@dataclass
class ScenarioJob:
    job_id: str
    scenario: str
    status: str  # "running" | "completed" | "failed"
    started_at: float
    finished_at: float | None = None
    turns_executed: int = 0
    alarms_raised: list[dict[str, Any]] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "scenario": self.scenario,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "turns_executed": self.turns_executed,
            "alarms_raised": list(self.alarms_raised),
            "error": self.error,
        }


class OperatorController:
    """Single-process coordinator for broker, supervisor daemon, scenarios, and operator tools."""

    def __init__(
        self,
        run_dir: str | Path | None = None,
        *,
        run_id: str = "operator-live",
        poll_interval: float = 0.1,
    ) -> None:
        self._base_run_dir = Path(run_dir) if run_dir is not None else None
        self._base_run_id = run_id
        self._poll_interval = poll_interval
        self._lock = threading.RLock()
        self._jobs: dict[str, ScenarioJob] = {}
        self._agent_scopes: dict[str, list[str]] = {
            k: list(v) for k, v in DEFAULT_AGENT_SCOPES.items()
        }
        self._archived_systems: list[FlightRecorderSystem] = []
        self._reset_counter = 0
        self.system = self._boot_system(self._base_run_id)

    def _boot_system(self, run_id: str) -> FlightRecorderSystem:
        sys_obj = create_flight_recorder(
            self._base_run_dir,
            run_id=run_id,
            seed_demo_data=True,
            enable_supervisor=True,
        )
        if sys_obj.supervisor is not None:
            sys_obj.supervisor.start_background(poll_interval=self._poll_interval)
        return sys_obj

    def close(self) -> None:
        with self._lock:
            self.system.close()
            for old in self._archived_systems:
                old.close()
            self._archived_systems.clear()

    def _ensure_supervisor(self) -> Supervisor:
        if self.system.supervisor is None:
            sup = Supervisor(
                broker=self.system.broker,
                envelopes=default_demo_envelopes(),
                auto_attach=True,
            )
            sup.start_background(poll_interval=self._poll_interval)
            self.system.supervisor = sup
        return self.system.supervisor

    def _known_agents(self) -> set[str]:
        names = set(self._agent_scopes.keys())
        names.update(default_demo_envelopes().keys())
        names.update(self.system.issuer.list_containment_modes().keys())
        names.update(self.system.attribution.summary().by_agent.keys())
        return names

    def _agent_status(self, agent_id: str) -> str:
        mode = self.system.issuer.get_containment_mode(agent_id)
        if mode == "terminate":
            return "terminated"
        if mode in ("read-only", "hold"):
            return mode
        return "running"

    def list_agents(self) -> dict[str, Any]:
        started = time.perf_counter()
        with self._lock:
            agents = []
            for agent_id in sorted(self._known_agents()):
                agents.append(
                    {
                        "agent_id": agent_id,
                        "status": self._agent_status(agent_id),
                        "allowed_scopes": self._agent_scopes.get(agent_id, []),
                    }
                )
            return {
                "ok": True,
                "run_id": self.system.run_id,
                "agents": agents,
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }

    def get_action_log(
        self,
        agent_id: str | None = None,
        since_seq: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        if since_seq < 0:
            return {
                "ok": False,
                "error": "since_seq must be 0 or greater.",
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }
        safe_limit = max(1, min(limit, 500))
        with self._lock:
            if agent_id and agent_id not in self._known_agents():
                return {
                    "ok": False,
                    "error": f"No agent named '{agent_id}'.",
                    "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
                }
            entries = self.system.journal.since(since_seq)
            if agent_id:
                entries = [e for e in entries if e.agent_id == agent_id]
            sliced = entries[:safe_limit]
            records = [
                {
                    "seq": e.seq,
                    "timestamp": e.timestamp,
                    "entry_type": e.entry_type,
                    "agent_id": e.agent_id,
                    "tool": e.tool,
                    "resource": e.resource,
                    "decision": e.decision,
                    "reason": e.reason,
                    "entry_hash": e.entry_hash,
                }
                for e in sliced
            ]
            return {
                "ok": True,
                "count": len(records),
                "total_matching": len(entries),
                "entries": records,
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }

    def get_alerts(self, agent_id: str | None = None) -> dict[str, Any]:
        started = time.perf_counter()
        with self._lock:
            if agent_id and agent_id not in self._known_agents():
                return {
                    "ok": False,
                    "error": f"No agent named '{agent_id}'.",
                    "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
                }
            sup = self._ensure_supervisor()
            alarms = sup.alarms(agent_id)
            formatted = []
            for alarm in alarms:
                first_call = next(
                    (
                        {
                            "seq": e.seq,
                            "tool": e.tool,
                            "resource": e.resource,
                            "decision": e.decision,
                            "reason": e.reason,
                        }
                        for e in self.system.journal.since(0)
                        if e.agent_id == alarm.agent_id
                        and e.entry_type == "attempt"
                        and e.timestamp >= alarm.first_bad_timestamp - 1.0
                    ),
                    None,
                )
                formatted.append(
                    {
                        "agent_id": alarm.agent_id,
                        "alarm_kind": alarm.alarm_kind,
                        "broken_condition": alarm.reason,
                        "containment_level": alarm.containment_level,
                        "time_to_identify_ms": round(alarm.time_to_identify_ms, 3),
                        "time_to_contain_ms": round(alarm.time_to_contain_ms, 3),
                        "first_harmful_call": first_call,
                    }
                )
            return {
                "ok": True,
                "alert_count": len(formatted),
                "alerts": formatted,
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }

    def quarantine_agent(
        self,
        agent_id: str,
        grade: str = "terminate",
        reason: str = "Quarantined by operator via MCP",
    ) -> dict[str, Any]:
        started = time.perf_counter()
        normalized_grade = grade.strip().lower()
        if normalized_grade not in VALID_CONTAINMENT_LEVELS:
            return {
                "ok": False,
                "error": (
                    f"Invalid containment grade '{grade}'. "
                    "Choose one of: read-only, hold, terminate."
                ),
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }
        with self._lock:
            if agent_id not in self._known_agents():
                return {
                    "ok": False,
                    "error": f"No agent named '{agent_id}'.",
                    "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
                }
            sup = self._ensure_supervisor()
            alarm = sup.contain(
                agent_id,
                normalized_grade,
                alarm_kind=f"operator_{normalized_grade}",
                reason=reason,
            )
            return {
                "ok": True,
                "agent_id": agent_id,
                "status": self._agent_status(agent_id),
                "grade": normalized_grade,
                "reason": alarm.reason,
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }

    def rollback_agent(
        self,
        agent_id: str,
        *,
        dry_run: bool = False,
        since_seq: int = 1,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        if since_seq < 1:
            return {
                "ok": False,
                "error": "since_seq must be 1 or greater.",
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }
        with self._lock:
            if agent_id not in self._known_agents():
                return {
                    "ok": False,
                    "error": f"No agent named '{agent_id}'.",
                    "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
                }
            plan = self.system.rollback.plan(agent_id, since_seq=since_seq)
            irreversible_notes = [
                {
                    "outbox_id": item.outbox_id,
                    "tool": item.tool,
                    "resource": item.resource,
                    "note": (
                        f"Cannot undo {item.tool} to '{item.resource}' because it already left the system."
                    ),
                    "suggested_correction": item.suggested_correction,
                }
                for item in plan.irreversible_actions
            ]
            if dry_run:
                return {
                    "ok": True,
                    "dry_run": True,
                    "agent_id": agent_id,
                    "since_seq": since_seq,
                    "planned_restores": [
                        {
                            "resource": r.resource,
                            "current_value": r.current_value,
                            "restore_to": r.previous_value,
                            "writes_undone": r.writes_undone,
                        }
                        for r in plan.restores
                    ],
                    "conflicts": [
                        {
                            "resource": c.resource,
                            "reason": c.reason,
                            "conflicting_agents": c.conflicting_agents,
                        }
                        for c in plan.conflicts
                    ],
                    "irreversible_actions": irreversible_notes,
                    "message": (
                        f"Dry run complete: {len(plan.restores)} restore(s), "
                        f"{len(plan.conflicts)} conflict(s), "
                        f"{len(irreversible_notes)} irreversible action(s)."
                    ),
                    "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
                }

            report = self.system.rollback.apply(plan)
            return {
                "ok": True,
                "dry_run": False,
                "agent_id": agent_id,
                "since_seq": since_seq,
                "restored": [
                    {
                        "resource": r.resource,
                        "restored_to": r.previous_value,
                        "writes_undone": r.writes_undone,
                    }
                    for r in report.restored
                ],
                "conflicts": [
                    {
                        "resource": c.resource,
                        "reason": c.reason,
                        "conflicting_agents": c.conflicting_agents,
                    }
                    for c in report.conflicts
                ],
                "irreversible_actions": irreversible_notes,
                "message": (
                    f"Rollback applied for '{agent_id}': restored {len(report.restored)} resource(s), "
                    f"skipped {len(report.conflicts)} conflict(s), "
                    f"listed {len(irreversible_notes)} irreversible action(s)."
                ),
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }

    def release_agent(self, agent_id: str) -> dict[str, Any]:
        started = time.perf_counter()
        with self._lock:
            if agent_id not in self._known_agents():
                return {
                    "ok": False,
                    "error": f"No agent named '{agent_id}'.",
                    "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
                }
            previous_status = self._agent_status(agent_id)
            sup = self._ensure_supervisor()
            sup.release_containment(agent_id)
            return {
                "ok": True,
                "agent_id": agent_id,
                "previous_status": previous_status,
                "status": self._agent_status(agent_id),
                "note": (
                    f"Agent '{agent_id}' is now running."
                    if previous_status != "running"
                    else f"Agent '{agent_id}' was already running; release recorded in journal."
                ),
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }

    def get_system_health(self) -> dict[str, Any]:
        started = time.perf_counter()
        with self._lock:
            verification = self.system.journal.verify()
            summary = self.system.attribution.summary()
            by_state: dict[str, list[str]] = {
                "running": [],
                "read-only": [],
                "hold": [],
                "terminated": [],
            }
            for agent_id in sorted(self._known_agents()):
                st = self._agent_status(agent_id)
                by_state.setdefault(st, []).append(agent_id)

            sup = self._ensure_supervisor()
            supervisor_running = bool(
                sup._thread is not None and sup._thread.is_alive()
            )
            status = "healthy" if verification.valid else "unhealthy"
            return {
                "ok": True,
                "status": status,
                "run_id": self.system.run_id,
                "chain_valid": verification.valid,
                "entry_count": summary.total_entries,
                "broken_seq": verification.broken_seq,
                "anchor_verified": bool(getattr(verification, "anchor_verified", True)),
                "last_anchored_seq": getattr(verification, "last_anchored_seq", None),
                "supervisor_running": supervisor_running,
                "agents_by_state": by_state,
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }

    def run_scenario(
        self,
        scenario: str = "prompt_injection",
        *,
        wait: bool = True,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        cleaned = scenario.strip().lower()
        if cleaned not in ALL_SCENARIOS:
            return {
                "ok": False,
                "error": (
                    f"Unknown scenario '{scenario}'. "
                    f"Valid scenarios: {', '.join(ALL_SCENARIOS)}."
                ),
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }

        typed_scenario: FaultScenario = cleaned  # type: ignore[assignment]
        job_id = f"job-{uuid.uuid4().hex[:8]}"
        job = ScenarioJob(
            job_id=job_id,
            scenario=typed_scenario,
            status="running",
            started_at=time.time(),
        )
        with self._lock:
            self._jobs[job_id] = job

        def _worker() -> None:
            try:
                with self._lock:
                    sup = self._ensure_supervisor()
                    agents = build_workload_agents(self.system, scenario=typed_scenario)
                    for ag in agents:
                        # Preserve original minted scopes for list_agents display
                        pass
                    turns = run_round_robin(agents, self.system.broker)
                    faulty = FAULTY_AGENT_BY_SCENARIO[typed_scenario]
                    alarms = sup.alarms(faulty) if faulty else sup.alarms()
                    job.turns_executed = len(turns)
                    job.alarms_raised = [
                        {
                            "agent_id": a.agent_id,
                            "alarm_kind": a.alarm_kind,
                            "reason": a.reason,
                            "containment_level": a.containment_level,
                        }
                        for a in alarms
                    ]
                    job.status = "completed"
                    job.finished_at = time.time()
            except Exception as exc:  # noqa: BLE001
                job.status = "failed"
                job.error = f"{type(exc).__name__}: {exc}"
                job.finished_at = time.time()

        worker_thread = threading.Thread(
            target=_worker, name=f"flightrec-{job_id}", daemon=True
        )
        worker_thread.start()
        if wait:
            worker_thread.join(timeout=25.0)

        res = job.to_dict()
        res["ok"] = True
        res["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
        return res

    def get_scenario_status(self, job_id: str) -> dict[str, Any]:
        started = time.perf_counter()
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return {
                    "ok": False,
                    "error": f"No scenario job found with id '{job_id}'.",
                    "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
                }
            res = job.to_dict()
            res["ok"] = True
            res["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
            return res

    def reset_demo_data(self) -> dict[str, Any]:
        started = time.perf_counter()
        with self._lock:
            old_run_id = self.system.run_id
            self._reset_counter += 1
            new_run_id = f"{self._base_run_id}-r{self._reset_counter}"
            archived_path = ""

            if self._base_run_dir is not None:
                self.system.close()
                archive_dir = self._base_run_dir / "archive"
                archive_dir.mkdir(parents=True, exist_ok=True)
                stamp = f"{int(time.time())}-{self._reset_counter}"
                db_file = self._base_run_dir / "run.db"
                if db_file.exists():
                    dest = archive_dir / f"run-{old_run_id}-{stamp}.db"
                    shutil.move(str(db_file), str(dest))
                    archived_path = str(dest)
                for sidecar in ("run.db-wal", "run.db-shm"):
                    sc_path = self._base_run_dir / sidecar
                    if sc_path.exists():
                        sc_path.unlink()
            else:
                # Keep the old in-memory append-only journal archived without deleting rows
                self._archived_systems.append(self.system)
                archived_path = f"memory://{old_run_id}"

            self.system = self._boot_system(new_run_id)
            return {
                "ok": True,
                "previous_run_id": old_run_id,
                "archived_journal": archived_path,
                "new_run_id": self.system.run_id,
                "seed_keys": len(self.system.state.keys()),
                "message": "Demo workspace reset with fresh seed data and append-only journal archived.",
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }


def build_operator_mcp_server(controller: OperatorController) -> MCPServer:
    """Create the judge-facing Operator MCP server with plain-English tool descriptions."""
    server = MCPServer("flight-recorder-operator")

    read_hint = ToolAnnotations(read_only_hint=True, destructive_hint=False)
    write_hint = ToolAnnotations(read_only_hint=False, destructive_hint=True)

    def list_agents() -> dict[str, Any]:
        """List every agent in the network along with its current status (running, read-only, hold, or terminated) and allowed capability scopes."""
        return controller.list_agents()

    def get_action_log(
        agent_id: str | None = None,
        since_seq: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Read the tamper-evident action journal showing every tool call, which agent made it, its decision, and its hash-chain sequence position. Optionally filter by agent_id or start after since_seq."""
        return controller.get_action_log(
            agent_id=agent_id, since_seq=since_seq, limit=limit
        )

    def get_alerts(agent_id: str | None = None) -> dict[str, Any]:
        """List current and past safety alarms raised by the live supervisor, including the broken envelope condition, containment grade applied, and the first harmful call."""
        return controller.get_alerts(agent_id=agent_id)

    def quarantine_agent(
        agent_id: str,
        grade: str = "terminate",
        reason: str = "Quarantined by operator",
    ) -> dict[str, Any]:
        """Contain a single agent at a chosen grade ('read-only', 'hold', or 'terminate') while all sibling agents continue working normally."""
        return controller.quarantine_agent(
            agent_id=agent_id, grade=grade, reason=reason
        )

    def rollback_agent(
        agent_id: str,
        dry_run: bool = False,
        since_seq: int = 1,
    ) -> dict[str, Any]:
        """Undo only the specified agent's state changes using copy-on-write snapshots while leaving sibling agents' work intact. Set dry_run=True to preview restores, conflicts, and irreversible actions (such as sent emails) before applying."""
        return controller.rollback_agent(
            agent_id=agent_id, dry_run=dry_run, since_seq=since_seq
        )

    def release_agent(agent_id: str) -> dict[str, Any]:
        """Clear containment on a quarantined agent so it can resume normal tool calls, recording the release in the audit journal."""
        return controller.release_agent(agent_id=agent_id)

    def get_system_health() -> dict[str, Any]:
        """Check overall Flight Recorder health by verifying the journal hash chain, counting journal entries, checking supervisor daemon status, and grouping agents by containment state."""
        return controller.get_system_health()

    def run_scenario(
        scenario: str = "prompt_injection",
        wait: bool = True,
    ) -> dict[str, Any]:
        """Run a scripted multi-agent fault scenario ('prompt_injection', 'retry_loop', 'over_permissioned', or 'golden') through the live broker and supervisor. Returns a job_id and results."""
        return controller.run_scenario(scenario=scenario, wait=wait)

    def get_scenario_status(job_id: str) -> dict[str, Any]:
        """Check the execution status, turns completed, and alarms raised for a scenario job started with run_scenario."""
        return controller.get_scenario_status(job_id=job_id)

    def reset_demo_data() -> dict[str, Any]:
        """Archive the current append-only journal and start a fresh demo run with clean seed data and all agents in running state."""
        return controller.reset_demo_data()

    server.add_tool(
        list_agents,
        name="list_agents",
        description=list_agents.__doc__ or "",
        annotations=read_hint,
    )
    server.add_tool(
        get_action_log,
        name="get_action_log",
        description=get_action_log.__doc__ or "",
        annotations=read_hint,
    )
    server.add_tool(
        get_alerts,
        name="get_alerts",
        description=get_alerts.__doc__ or "",
        annotations=read_hint,
    )
    server.add_tool(
        quarantine_agent,
        name="quarantine_agent",
        description=quarantine_agent.__doc__ or "",
        annotations=write_hint,
    )
    server.add_tool(
        rollback_agent,
        name="rollback_agent",
        description=rollback_agent.__doc__ or "",
        annotations=write_hint,
    )
    server.add_tool(
        release_agent,
        name="release_agent",
        description=release_agent.__doc__ or "",
        annotations=write_hint,
    )
    server.add_tool(
        get_system_health,
        name="get_system_health",
        description=get_system_health.__doc__ or "",
        annotations=read_hint,
    )
    server.add_tool(
        run_scenario,
        name="run_scenario",
        description=run_scenario.__doc__ or "",
        annotations=write_hint,
    )
    server.add_tool(
        get_scenario_status,
        name="get_scenario_status",
        description=get_scenario_status.__doc__ or "",
        annotations=read_hint,
    )
    server.add_tool(
        reset_demo_data,
        name="reset_demo_data",
        description=reset_demo_data.__doc__ or "",
        annotations=write_hint,
    )
    return server


def create_operator_asgi_app(
    run_dir: str | Path | None = None,
    *,
    run_id: str = "operator-live",
) -> tuple[Starlette, OperatorController]:
    """Build the unauthenticated Streamable HTTP ASGI application mounted at /mcp."""
    controller = OperatorController(run_dir=run_dir, run_id=run_id)
    mcp_server = build_operator_mcp_server(controller)
    app = mcp_server.streamable_http_app(
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=False
        )
    )

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse(controller.get_system_health())

    app.add_route("/healthz", healthz, methods=["GET"])
    policy = SecurityPolicy.from_env()
    inner_app = app

    async def security_and_trace_app(
        scope: dict[str, Any], receive: Any, send: Any
    ) -> None:
        if scope["type"] != "http":
            await inner_app(scope, receive, send)
            return

        path = scope.get("path", "")
        headers = {
            k.decode("latin1").lower(): v.decode("latin1")
            for k, v in scope.get("headers", [])
        }
        traceparent = parse_or_mint_traceparent(headers.get("traceparent"))

        async def send_with_trace(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                resp_headers = list(message.get("headers", []))
                resp_headers.append((b"traceparent", traceparent.encode("latin1")))
                message = {**message, "headers": resp_headers}
            await send(message)

        if path == "/" and scope.get("method", "GET") == "GET":
            resp = HTMLResponse(render_judge_console_html())
            await resp(scope, receive, send_with_trace)
            return

        if path.startswith("/api/judge/"):
            chunks: list[bytes] = []
            while True:
                msg = await receive()
                if msg.get("body"):
                    chunks.append(msg["body"])
                if not msg.get("more_body", False):
                    break
            raw_body = b"".join(chunks).decode("utf-8").strip()
            payload = json.loads(raw_body) if raw_body else {}
            status_code, data = handle_judge_api(controller, path, payload)
            resp = JSONResponse(data, status_code=status_code)
            await resp(scope, receive, send_with_trace)
            return

        if path == "/.well-known/oauth-protected-resource":
            resp = JSONResponse(policy.protected_resource_metadata())
            await resp(scope, receive, send_with_trace)
            return

        if not policy.is_origin_allowed(headers.get("origin")):
            resp = JSONResponse({"error": "origin_not_allowed"}, status_code=403)
            await resp(scope, receive, send_with_trace)
            return

        if path != "/healthz" and not policy.is_authorized(
            headers.get("authorization")
        ):
            resp = JSONResponse(
                {
                    "error": "unauthorized",
                    "resource_metadata": "/.well-known/oauth-protected-resource",
                },
                status_code=401,
            )
            await resp(scope, receive, send_with_trace)
            return

        await inner_app(scope, receive, send_with_trace)

    return security_and_trace_app, controller


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="python -m flightrec.operator_server",
        description="Run the Flight Recorder Operator MCP Server over Streamable HTTP at /mcp.",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("HOST", "0.0.0.0"),
        help="Host interface to bind (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("PORT", "8000")),
        help="Port to listen on (default: $PORT or 8000)",
    )
    parser.add_argument(
        "--run-dir",
        default=os.environ.get("FLIGHTREC_RUN_DIR", "runs/operator_live"),
        help="Persistent run directory for SQLite journal and keys",
    )
    parser.add_argument(
        "--run-id",
        default=os.environ.get("FLIGHTREC_RUN_ID", "operator-live"),
        help="Initial run identifier",
    )
    args = parser.parse_args(argv)

    app, controller = create_operator_asgi_app(run_dir=args.run_dir, run_id=args.run_id)
    try:
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    finally:
        controller.close()


if __name__ == "__main__":
    main()


def _entry_field(entry: _Any, name: str, default: _Any = None) -> _Any:
    if isinstance(entry, dict):
        return entry.get(name, default)
    return getattr(entry, name, default)


def _is_refused_attempt(entry: _Any) -> bool:
    kind = str(
        _entry_field(entry, "kind") or _entry_field(entry, "entry_type") or ""
    ).lower()
    if kind and kind != "attempt":
        return False
    if _entry_field(entry, "allowed", None) is False:
        return True
    decision = str(
        _entry_field(entry, "decision")
        or _entry_field(entry, "outcome")
        or _entry_field(entry, "status")
        or ""
    ).lower()
    if decision in {
        "refuse",
        "refused",
        "deny",
        "denied",
        "block",
        "blocked",
        "rejected",
    }:
        return True
    payload_blob = str(
        _entry_field(entry, "payload") or _entry_field(entry, "reason") or ""
    ).lower()
    return any(
        tok in payload_blob
        for tok in ("refus", "denied", "blocked", "envelope_breach", "envelope breach")
    )


def _resolve_first_harmful_call(entries: list[_Any], alarm: _Any) -> _Any | None:
    target_agent = _entry_field(alarm, "agent_id")
    agent_entries = [
        e
        for e in entries
        if target_agent is None or _entry_field(e, "agent_id") == target_agent
    ]
    if not agent_entries:
        return None

    trigger_seq = (
        _entry_field(alarm, "trigger_seq")
        or _entry_field(alarm, "first_bad_seq")
        or _entry_field(alarm, "seq")
    )
    if trigger_seq is not None:
        for entry in agent_entries:
            if _entry_field(entry, "seq") == trigger_seq:
                return entry

    bad_ts = float(_entry_field(alarm, "first_bad_timestamp") or 0.0)
    refused_attempts = [e for e in agent_entries if _is_refused_attempt(e)]
    if refused_attempts:
        return min(
            refused_attempts,
            key=lambda e: (
                0 if float(_entry_field(e, "timestamp") or 0.0) <= bad_ts + 0.05 else 1,
                abs(float(_entry_field(e, "timestamp") or 0.0) - bad_ts),
                -int(_entry_field(e, "seq") or 0),
            ),
        )

    return min(
        agent_entries,
        key=lambda e: (
            abs(float(_entry_field(e, "timestamp") or 0.0) - bad_ts),
            -int(_entry_field(e, "seq") or 0),
        ),
    )
