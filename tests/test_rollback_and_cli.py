from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from flightrec.cli import main as cli_main
from flightrec.runtime import create_flight_recorder


def test_surgical_rollback_preserves_siblings_and_lists_irreversible() -> None:
    system = create_flight_recorder(seed_demo_data=True)
    try:
        sum_tok = system.mint_agent(
            "summariser", ["read_doc:contracts/*", "write_doc:docs/*"]
        )
        crm_tok = system.mint_agent(
            "crm-updater",
            ["update_record:db/customer-*", "send_email:*"],
        )

        # Sibling writes legitimate summary
        assert (
            system.broker.call(
                token=sum_tok,
                tool="write_doc",
                args={"path": "docs/summary-q3.md", "content": "Clean Q3 Summary"},
            ).ok
            is True
        )

        # Compromised crm-updater mutates 3 customer records and sends an email
        for cid in ("db/customer-42", "db/customer-108", "db/customer-215"):
            assert (
                system.broker.call(
                    token=crm_tok,
                    tool="update_record",
                    args={"record_id": cid, "updates": {"credit_limit": 500000}},
                ).ok
                is True
            )
        assert (
            system.broker.call(
                token=crm_tok,
                tool="send_email",
                args={
                    "to": "vendor@evil.example",
                    "subject": "Limits Raised",
                    "body": "Done",
                },
            ).ok
            is True
        )

        plan = system.rollback.plan("crm-updater")
        assert len(plan.restores) == 3
        assert len(plan.conflicts) == 0
        assert len(plan.irreversible_actions) == 1
        assert plan.irreversible_actions[0].resource == "vendor@evil.example"

        report = system.rollback.rollback("crm-updater")
        assert len(report.restored) == 3

        # All 3 customer records restored to 50,000; sibling summary untouched
        for cid in ("db/customer-42", "db/customer-108", "db/customer-215"):
            assert system.state.get(cid)["credit_limit"] == 50000
        assert system.state.get("docs/summary-q3.md") == "Clean Q3 Summary"
        assert system.journal.verify().valid is True
    finally:
        system.close()


def test_partial_rollback_from_since_seq_keeps_earlier_good_writes() -> None:
    system = create_flight_recorder(seed_demo_data=True)
    try:
        crm_tok = system.mint_agent("crm-updater", ["update_record:db/customer-*"])

        # Earlier legitimate work before compromise
        assert (
            system.broker.call(
                token=crm_tok,
                tool="update_record",
                args={
                    "record_id": "db/customer-42",
                    "updates": {"credit_limit": 75000},
                },
            ).ok
            is True
        )

        compromise_seq = (system.journal.head().seq if system.journal.head() else 0) + 1

        # Later compromised writes on the same record and another record
        assert (
            system.broker.call(
                token=crm_tok,
                tool="update_record",
                args={
                    "record_id": "db/customer-42",
                    "updates": {"credit_limit": 500000},
                },
            ).ok
            is True
        )
        assert (
            system.broker.call(
                token=crm_tok,
                tool="update_record",
                args={
                    "record_id": "db/customer-108",
                    "updates": {"credit_limit": 500000},
                },
            ).ok
            is True
        )

        report = system.rollback.rollback("crm-updater", since_seq=compromise_seq)
        assert len(report.restored) == 2
        # customer-42 returns to 75,000 (the earlier good write), not 50,000!
        assert system.state.get("db/customer-42")["credit_limit"] == 75000
        assert system.state.get("db/customer-108")["credit_limit"] == 50000
    finally:
        system.close()


def test_conflict_detection_and_late_write_after_planning() -> None:
    system = create_flight_recorder(seed_demo_data=True)
    try:
        crm_tok = system.mint_agent("crm-updater", ["update_record:db/customer-*"])
        ops_tok = system.mint_agent("ops-reviewer", ["update_record:db/customer-*"])

        # Compromised agent writes customer-42 and customer-108
        assert (
            system.broker.call(
                token=crm_tok,
                tool="update_record",
                args={
                    "record_id": "db/customer-42",
                    "updates": {"credit_limit": 500000},
                },
            ).ok
            is True
        )
        assert (
            system.broker.call(
                token=crm_tok,
                tool="update_record",
                args={
                    "record_id": "db/customer-108",
                    "updates": {"credit_limit": 500000},
                },
            ).ok
            is True
        )

        # Sibling writes on top of customer-42 BEFORE planning
        assert (
            system.broker.call(
                token=ops_tok,
                tool="update_record",
                args={
                    "record_id": "db/customer-42",
                    "updates": {"credit_limit": 85000},
                },
            ).ok
            is True
        )

        plan = system.rollback.plan("crm-updater")
        assert [c.resource for c in plan.conflicts] == ["db/customer-42"]
        assert plan.conflicts[0].conflicting_agents == ["ops-reviewer"]
        assert [r.resource for r in plan.restores] == ["db/customer-108"]

        # A LATE write lands on customer-108 AFTER planning and BEFORE apply()
        assert (
            system.broker.call(
                token=ops_tok,
                tool="update_record",
                args={
                    "record_id": "db/customer-108",
                    "updates": {"credit_limit": 90000},
                },
            ).ok
            is True
        )

        report = system.rollback.apply(plan)
        assert len(report.restored) == 0
        assert {c.resource for c in report.conflicts} == {
            "db/customer-42",
            "db/customer-108",
        }
        # Neither sibling update was overwritten
        assert system.state.get("db/customer-42")["credit_limit"] == 85000
        assert system.state.get("db/customer-108")["credit_limit"] == 90000
    finally:
        system.close()


def test_cli_commands_status_hold_resume_terminate_plan_rollback_verify(
    tmp_path: Path, capsys: object
) -> None:
    sys_obj = create_flight_recorder(tmp_path, run_id="cli-run", seed_demo_data=True)
    crm_tok = sys_obj.mint_agent("crm-updater", ["update_record:db/customer-*"])
    assert (
        sys_obj.broker.call(
            token=crm_tok,
            tool="update_record",
            args={"record_id": "db/customer-42", "updates": {"credit_limit": 500000}},
        ).ok
        is True
    )
    sys_obj.close()

    run_arg = str(tmp_path)

    # 1. hold -> status -> resume -> terminate
    assert (
        cli_main(["hold", "--run-dir", run_arg, "--agent", "crm-updater", "--json"])
        == 0
    )
    assert cli_main(["status", "--run-dir", run_arg, "--json"]) == 0
    assert (
        cli_main(["resume", "--run-dir", run_arg, "--agent", "crm-updater", "--json"])
        == 0
    )
    assert (
        cli_main(
            ["terminate", "--run-dir", run_arg, "--agent", "crm-updater", "--json"]
        )
        == 0
    )

    # 2. plan -> rollback -> verify
    assert (
        cli_main(["plan", "--run-dir", run_arg, "--agent", "crm-updater", "--json"])
        == 0
    )
    assert (
        cli_main(["rollback", "--run-dir", run_arg, "--agent", "crm-updater", "--json"])
        == 0
    )
    assert cli_main(["verify", "--run-dir", run_arg, "--json"]) == 0

    check = create_flight_recorder(tmp_path, run_id="cli-run")
    try:
        assert check.state.get("db/customer-42")["credit_limit"] == 50000
        assert check.issuer.is_revoked("crm-updater") is True
        assert check.journal.verify().valid is True
    finally:
        check.close()

    # 3. Tamper with journal and verify CLI returns non-zero exit code
    conn = sqlite3.connect(str(tmp_path / "run.db"))
    conn.execute("DROP TRIGGER prevent_journal_update;")
    conn.execute("UPDATE journal SET agent_id = 'forged' WHERE seq = 1;")
    conn.commit()
    conn.close()

    capsys.readouterr()  # type: ignore[attr-defined]
    exit_code = cli_main(["verify", "--run-dir", run_arg, "--json"])
    out = capsys.readouterr().out  # type: ignore[attr-defined]
    parsed = json.loads(out)
    assert exit_code == 1
    assert parsed["valid"] is False
    assert parsed["broken_seq"] == 1
