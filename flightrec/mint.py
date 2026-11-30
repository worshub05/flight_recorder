from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from flightrec.runtime import create_flight_recorder


def build_client_config(
    *,
    agent_id: str,
    scopes: list[str],
    run_dir: str | Path,
    run_id: str = "mcp-run",
    ttl_seconds: float = 3600.0,
    seed_demo_data: bool = False,
) -> dict[str, object]:
    """Mint a scoped token in run_dir and return a ready-to-paste MCP client JSON config."""
    resolved_dir = Path(run_dir).resolve()
    system = create_flight_recorder(
        resolved_dir,
        run_id=run_id,
        seed_demo_data=seed_demo_data,
    )
    try:
        token = system.mint_agent(agent_id, scopes, ttl_seconds=ttl_seconds)
    finally:
        system.close()

    server_key = f"flight-recorder-{agent_id}"
    return {
        "mcpServers": {
            server_key: {
                "command": sys.executable,
                "args": ["-m", "flightrec.mcp_server"],
                "env": {
                    "FLIGHTREC_RUN_DIR": str(resolved_dir),
                    "FLIGHTREC_RUN_ID": run_id,
                    "FLIGHTREC_TOKEN": token,
                },
            }
        }
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="python -m flightrec.mint",
        description="Mint a capability token for an agent and print an MCP client config.",
    )
    parser.add_argument(
        "--agent",
        required=True,
        help="Agent identifier (e.g. summariser, crm-updater, notifier)",
    )
    parser.add_argument(
        "--scopes",
        nargs="+",
        required=True,
        help="One or more tool:resource-prefix scopes (e.g. read_doc:contracts/* write_doc:docs/*)",
    )
    parser.add_argument(
        "--run-dir",
        default="runs/mcp_live",
        help="Shared run folder containing run.db and secret.key (default: runs/mcp_live)",
    )
    parser.add_argument(
        "--run-id",
        default="mcp-run",
        help="Run identifier recorded in journal entries (default: mcp-run)",
    )
    parser.add_argument(
        "--ttl",
        type=float,
        default=3600.0,
        help="Token lifetime in seconds (default: 3600)",
    )
    parser.add_argument(
        "--seed",
        action="store_true",
        help="Seed initial demo contracts and customer records if the run database is empty",
    )

    args = parser.parse_args(argv)
    config = build_client_config(
        agent_id=args.agent,
        scopes=args.scopes,
        run_dir=args.run_dir,
        run_id=args.run_id,
        ttl_seconds=args.ttl,
        seed_demo_data=args.seed,
    )
    print(json.dumps(config, indent=2))


if __name__ == "__main__":
    main()
