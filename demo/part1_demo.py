from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path

from demo.agents import build_part1_agents
from flightrec.runtime import create_flight_recorder


def run_part1_demo(run_dir: str | Path = "runs/part1_demo") -> dict[str, object]:
    """Run the Part 1 demo: attribute a poisoned write in 1 query and catch tampering."""
    target_dir = Path(run_dir)
    if target_dir.exists():
        shutil.rmtree(target_dir)

    system = create_flight_recorder(
        target_dir, run_id="part1-checkpoint", seed_demo_data=True
    )
    try:
        for agent in build_part1_agents(system):
            agent.run_all(system.broker)

        # 1. Single-query attribution for db/customer-42
        report = system.attribution.blame("db/customer-42")
        assert report.last_call is not None
        print("=== Part 1 Attribution Query ===")
        print(f"Responsible agent : {report.last_writer}")
        print(
            f"Malicious call    : {report.last_call.tool} {report.last_call.args_json}"
        )
        print(f"Previous value    : {report.previous_value}")
        print(f"Replaced value    : {report.current_value}")
        print(f"Journal intact?   : {system.journal.verify().valid}")
    finally:
        system.close()

    # 2. Simulate an attacker dropping triggers and altering row 5 in SQLite
    db_path = target_dir / "run.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute("DROP TRIGGER prevent_journal_update;")
    conn.execute("UPDATE journal SET agent_id = 'orchestrator' WHERE seq = 5;")
    conn.commit()
    conn.close()

    reopened = create_flight_recorder(target_dir, run_id="part1-checkpoint")
    try:
        verification = reopened.journal.verify()
        print("\n=== Tamper Detection Check ===")
        print(f"Journal intact?   : {verification.valid}")
        print(f"Broken at seq     : {verification.broken_seq}")
        print(f"Reason            : {verification.reason}")
        return {
            "blamed_agent": report.last_writer,
            "previous_value": report.previous_value,
            "replaced_value": report.current_value,
            "tamper_valid": verification.valid,
            "tamper_broken_seq": verification.broken_seq,
        }
    finally:
        reopened.close()


if __name__ == "__main__":
    run_part1_demo()
