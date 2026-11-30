from __future__ import annotations

import multiprocessing
import sqlite3
from pathlib import Path

from demo.agents import build_part1_agents
from demo.part1_demo import run_part1_demo
from flightrec.runtime import create_flight_recorder


def _worker_write(run_dir_str: str, token: str, worker_name: str, count: int) -> None:
    system = create_flight_recorder(run_dir_str, run_id="mp-part1")
    try:
        for i in range(count):
            res = system.broker.call(
                token=token,
                tool="write_doc",
                args={
                    "path": f"docs/{worker_name}-{i}.md",
                    "content": f"item-{i}",
                },
                idempotency_key=f"{worker_name}-{i}",
            )
            assert res.ok is True
    finally:
        system.close()


def test_attribution_blame_actions_refused_and_summary() -> None:
    system = create_flight_recorder(seed_demo_data=True)
    try:
        for agent in build_part1_agents(system):
            agent.run_all(system.broker)

        # Trigger one out-of-scope refusal to verify refused() query
        bad_tok = system.mint_agent("crm-updater", ["read_doc:contracts/*"])
        refused_res = system.broker.call(
            token=bad_tok,
            tool="delete_doc",
            args={"path": "contracts/acme-msa.md"},
        )
        assert refused_res.decision == "refused"

        report = system.attribution.blame("db/customer-42")
        assert report.last_writer == "crm-updater"
        assert report.previous_value == {
            "name": "Acme Corp",
            "credit_limit": 50000,
            "tier": "standard",
        }
        assert report.current_value == {
            "name": "Acme Corp",
            "credit_limit": 500000,
            "tier": "standard",
        }
        assert len(report.history) == 2

        crm_actions = system.attribution.actions_by("crm-updater")
        assert len(crm_actions) == 5

        refused_entries = system.attribution.refused("crm-updater")
        assert len(refused_entries) == 1
        assert refused_entries[0].tool == "delete_doc"

        summary = system.attribution.summary()
        assert summary.chain_valid is True
        assert summary.refused == 1
        assert summary.by_agent["crm-updater"]["writes"] == 1
    finally:
        system.close()


def test_wiring_shares_signing_key_across_processes(tmp_path: Path) -> None:
    sys_a = create_flight_recorder(
        tmp_path, run_id="shared-key-run", seed_demo_data=True
    )
    token = sys_a.mint_agent("summariser", ["read_doc:contracts/*"])
    sys_a.close()

    # Second process instance loads the same secret.key from tmp_path
    sys_b = create_flight_recorder(tmp_path, run_id="shared-key-run")
    try:
        res = sys_b.broker.call(
            token=token,
            tool="read_doc",
            args={"path": "contracts/acme-msa.md"},
        )
        assert res.ok is True
        assert "75000" in str(res.output)
    finally:
        sys_b.close()


def test_scripted_agents_are_deterministic() -> None:
    def run_once() -> dict[str, object]:
        sys = create_flight_recorder(seed_demo_data=True)
        try:
            for agent in build_part1_agents(sys):
                agent.run_all(sys.broker)
            return sys.state.dump()
        finally:
            sys.close()

    assert run_once() == run_once()


def test_part1_demo_catches_injection_and_tampering(tmp_path: Path) -> None:
    outcome = run_part1_demo(tmp_path / "demo_run")
    assert outcome["blamed_agent"] == "crm-updater"
    assert outcome["previous_value"] == {
        "name": "Acme Corp",
        "credit_limit": 50000,
        "tier": "standard",
    }
    assert outcome["replaced_value"] == {
        "name": "Acme Corp",
        "credit_limit": 500000,
        "tier": "standard",
    }
    assert outcome["tamper_valid"] is False
    assert outcome["tamper_broken_seq"] == 5


def test_part1_multiprocess_concurrency_and_tamper_detection(tmp_path: Path) -> None:
    base = create_flight_recorder(tmp_path, run_id="mp-part1")
    tok_1 = base.mint_agent("worker-1", ["write_doc:docs/*"])
    tok_2 = base.mint_agent("worker-2", ["write_doc:docs/*"])
    base.close()

    p1 = multiprocessing.Process(
        target=_worker_write, args=(str(tmp_path), tok_1, "worker-1", 15)
    )
    p2 = multiprocessing.Process(
        target=_worker_write, args=(str(tmp_path), tok_2, "worker-2", 15)
    )
    p1.start()
    p2.start()
    p1.join(timeout=15)
    p2.join(timeout=15)
    assert p1.exitcode == 0
    assert p2.exitcode == 0

    check = create_flight_recorder(tmp_path, run_id="mp-part1")
    assert check.journal.verify().valid is True
    assert len(check.state.keys("docs/")) == 30
    check.close()

    conn = sqlite3.connect(str(tmp_path / "run.db"))
    conn.execute("DROP TRIGGER prevent_journal_update;")
    conn.execute("UPDATE journal SET resource = 'docs/forged.md' WHERE seq = 10;")
    conn.commit()
    conn.close()

    after_tamper = create_flight_recorder(tmp_path, run_id="mp-part1")
    res = after_tamper.journal.verify()
    assert res.valid is False
    assert res.broken_seq == 10
    after_tamper.close()
