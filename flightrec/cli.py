from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from flightrec.envelopes import load_envelopes
from flightrec.runtime import create_flight_recorder
from flightrec.supervisor import Supervisor


def cmd_status(run_dir: str | Path, *, run_id: str = "mcp-run") -> dict[str, Any]:
    system = create_flight_recorder(run_dir, run_id=run_id)
    try:
        verification = system.journal.verify()
        summary = system.attribution.summary()
        modes = system.issuer.list_containment_modes()
        env_path = Path(run_dir) / "envelopes.json"
        known_agents = set(load_envelopes(env_path).keys())
        known_agents.update(summary.by_agent.keys())
        known_agents.update(modes.keys())

        agents: dict[str, str] = {}
        for agent_id in sorted(known_agents):
            mode = modes.get(agent_id)
            if mode == "terminate":
                agents[agent_id] = "terminated"
            elif mode in ("read-only", "hold"):
                agents[agent_id] = mode
            else:
                agents[agent_id] = "running"

        return {
            "run_id": system.run_id,
            "chain_valid": verification.valid,
            "entries_checked": verification.entries_checked,
            "broken_seq": verification.broken_seq,
            "agents": agents,
            "held_calls": len(system.broker.list_held()),
            "outbox_items": len(system.state.list_outbox()),
        }
    finally:
        system.close()


def cmd_hold(
    run_dir: str | Path,
    agent_id: str,
    *,
    reason: str = "Held by operator via CLI",
    run_id: str = "mcp-run",
) -> dict[str, Any]:
    system = create_flight_recorder(run_dir, run_id=run_id)
    supervisor = Supervisor(broker=system.broker, auto_attach=False)
    try:
        alarm = supervisor.contain(
            agent_id,
            "hold",
            alarm_kind="manual_hold",
            reason=reason,
        )
        return {
            "agent_id": agent_id,
            "status": "hold",
            "reason": alarm.reason,
        }
    finally:
        supervisor.close()
        system.close()


def cmd_resume(
    run_dir: str | Path,
    agent_id: str,
    *,
    run_id: str = "mcp-run",
) -> dict[str, Any]:
    system = create_flight_recorder(run_dir, run_id=run_id)
    supervisor = Supervisor(broker=system.broker, auto_attach=False)
    try:
        supervisor.release_containment(agent_id)
        return {
            "agent_id": agent_id,
            "status": "running",
        }
    finally:
        supervisor.close()
        system.close()


def cmd_terminate(
    run_dir: str | Path,
    agent_id: str,
    *,
    reason: str = "Terminated by operator via CLI",
    run_id: str = "mcp-run",
) -> dict[str, Any]:
    system = create_flight_recorder(run_dir, run_id=run_id)
    supervisor = Supervisor(broker=system.broker, auto_attach=False)
    try:
        alarm = supervisor.contain(
            agent_id,
            "terminate",
            alarm_kind="manual_terminate",
            reason=reason,
        )
        return {
            "agent_id": agent_id,
            "status": "terminated",
            "reason": alarm.reason,
        }
    finally:
        supervisor.close()
        system.close()


def cmd_plan(
    run_dir: str | Path,
    agent_id: str,
    *,
    since_seq: int = 1,
    run_id: str = "mcp-run",
) -> dict[str, Any]:
    system = create_flight_recorder(run_dir, run_id=run_id)
    try:
        plan = system.rollback.plan(agent_id, since_seq=since_seq)
        return plan.to_dict()
    finally:
        system.close()


def cmd_rollback(
    run_dir: str | Path,
    agent_id: str,
    *,
    since_seq: int = 1,
    run_id: str = "mcp-run",
) -> dict[str, Any]:
    system = create_flight_recorder(run_dir, run_id=run_id)
    try:
        report = system.rollback.rollback(agent_id, since_seq=since_seq)
        return report.to_dict()
    finally:
        system.close()


def cmd_verify(run_dir: str | Path, *, run_id: str = "mcp-run") -> dict[str, Any]:
    system = create_flight_recorder(run_dir, run_id=run_id)
    try:
        res = system.journal.verify()
        return {
            "valid": res.valid,
            "entries_checked": res.entries_checked,
            "broken_seq": res.broken_seq,
            "reason": res.reason,
        }
    finally:
        system.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m flightrec.cli",
        description="Flight Recorder operator CLI for containment, rollback, and journal verification.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def _add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--run-dir",
            default="runs/mcp_live",
            help="Run directory containing run.db and secret.key",
        )
        p.add_argument(
            "--run-id",
            default="mcp-run",
            help="Run identifier for new control journal entries",
        )
        p.add_argument(
            "--json",
            action="store_true",
            help="Print structured JSON output",
        )

    p_status = sub.add_parser("status", help="Show chain health and agent statuses")
    _add_common(p_status)

    p_hold = sub.add_parser("hold", help="Place an agent into hold containment")
    _add_common(p_hold)
    p_hold.add_argument("--agent", required=True, help="Agent ID to hold")
    p_hold.add_argument("--reason", default="Held by operator via CLI")

    p_resume = sub.add_parser("resume", help="Release an agent back to running")
    _add_common(p_resume)
    p_resume.add_argument("--agent", required=True, help="Agent ID to resume")

    p_term = sub.add_parser("terminate", help="Terminate an agent immediately")
    _add_common(p_term)
    p_term.add_argument("--agent", required=True, help="Agent ID to terminate")
    p_term.add_argument("--reason", default="Terminated by operator via CLI")

    p_plan = sub.add_parser("plan", help="Preview surgical rollback plan for an agent")
    _add_common(p_plan)
    p_plan.add_argument("--agent", required=True, help="Agent ID to inspect")
    p_plan.add_argument(
        "--since-seq",
        type=int,
        default=1,
        help="Start rollback from sequence number (moment of compromise)",
    )

    p_rb = sub.add_parser("rollback", help="Apply surgical rollback for an agent")
    _add_common(p_rb)
    p_rb.add_argument("--agent", required=True, help="Agent ID to roll back")
    p_rb.add_argument(
        "--since-seq",
        type=int,
        default=1,
        help="Start rollback from sequence number (moment of compromise)",
    )

    p_verify = sub.add_parser("verify", help="Verify hash-chain integrity of journal")
    _add_common(p_verify)

    args = parser.parse_args(argv)

    if args.command == "status":
        payload = cmd_status(args.run_dir, run_id=args.run_id)
    elif args.command == "hold":
        payload = cmd_hold(
            args.run_dir, args.agent, reason=args.reason, run_id=args.run_id
        )
    elif args.command == "resume":
        payload = cmd_resume(args.run_dir, args.agent, run_id=args.run_id)
    elif args.command == "terminate":
        payload = cmd_terminate(
            args.run_dir, args.agent, reason=args.reason, run_id=args.run_id
        )
    elif args.command == "plan":
        payload = cmd_plan(
            args.run_dir,
            args.agent,
            since_seq=args.since_seq,
            run_id=args.run_id,
        )
    elif args.command == "rollback":
        payload = cmd_rollback(
            args.run_dir,
            args.agent,
            since_seq=args.since_seq,
            run_id=args.run_id,
        )
    elif args.command == "verify":
        payload = cmd_verify(args.run_dir, run_id=args.run_id)
    else:  # pragma: no cover
        parser.error(f"Unknown command {args.command}")
        return 2

    if args.json:
        print(json.dumps(payload, indent=2, default=str))
    else:
        for k, v in payload.items():
            print(f"{k}: {v}")

    if args.command == "verify" and not payload.get("valid", False):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
