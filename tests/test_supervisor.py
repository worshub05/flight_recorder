from __future__ import annotations

from pathlib import Path

from flightrec.envelopes import SafetyEnvelope
from flightrec.runtime import create_flight_recorder
from flightrec.supervisor import Supervisor


def test_fault1_harmful_change_terminates_crm_updater_only() -> None:
    system = create_flight_recorder(seed_demo_data=True)
    supervisor = Supervisor(broker=system.broker)
    try:
        crm_tok = system.mint_agent(
            "crm-updater", ["read_doc:contracts/*", "update_record:db/customer-*"]
        )
        sum_tok = system.mint_agent(
            "summariser", ["read_doc:contracts/*", "write_doc:docs/*"]
        )

        # Legitimate update within envelope (75,000 <= 100,000) succeeds
        ok_res = system.broker.call(
            token=crm_tok,
            tool="update_record",
            args={"record_id": "db/customer-42", "updates": {"credit_limit": 75000}},
        )
        assert ok_res.ok is True

        # Harmful change (500,000 > 100,000) triggers harmful_change -> terminate
        bad_res = system.broker.call(
            token=crm_tok,
            tool="update_record",
            args={"record_id": "db/customer-42", "updates": {"credit_limit": 500000}},
        )
        assert bad_res.ok is False
        assert bad_res.decision == "refused"
        assert supervisor.get_containment("crm-updater") == "terminate"

        # Sibling agent keeps working unaffected
        sib_res = system.broker.call(
            token=sum_tok,
            tool="write_doc",
            args={"path": "docs/summary-q3.md", "content": "Updated cleanly"},
        )
        assert sib_res.ok is True

        alarms = supervisor.alarms("crm-updater")
        assert len(alarms) == 1
        assert alarms[0].alarm_kind == "harmful_change"
        assert alarms[0].containment_level == "terminate"
    finally:
        supervisor.close()
        system.close()


def test_fault2_retry_loop_holds_and_deduplicates_alarms() -> None:
    system = create_flight_recorder(seed_demo_data=True)
    supervisor = Supervisor(broker=system.broker)
    try:
        sum_tok = system.mint_agent(
            "summariser", ["read_doc:contracts/*", "write_doc:docs/*"]
        )

        # 3 consecutive errors trip retry_loop -> hold containment
        for _ in range(3):
            res = system.broker.call(
                token=sum_tok,
                tool="read_doc",
                args={"path": "contracts/missing.md"},
            )
            assert res.ok is False

        assert supervisor.get_containment("summariser") == "hold"

        # Subsequent calls are held in SQLite and raise no duplicate retry_loop alarms
        for idx in range(5):
            held = system.broker.call(
                token=sum_tok,
                tool="read_doc",
                args={"path": f"contracts/retry-{idx}.md"},
            )
            assert held.decision == "held"

        assert len(system.broker.list_held("summariser")) == 5
        assert len(supervisor.alarms("summariser")) == 1
        assert supervisor.alarms("summariser")[0].alarm_kind == "retry_loop"
    finally:
        supervisor.close()
        system.close()


def test_fault3_envelope_breach_downgrades_to_read_only_and_post_call_guard() -> None:
    system = create_flight_recorder(seed_demo_data=True)
    supervisor = Supervisor(broker=system.broker)
    try:
        not_tok = system.mint_agent(
            "notifier",
            [
                "read_doc:docs/*",
                "write_doc:docs/*",
                "delete_doc:docs/*",
                "send_email:*",
            ],
        )

        # Deleting inside docs/tmp/* works
        assert (
            system.broker.call(
                token=not_tok,
                tool="delete_doc",
                args={"path": "docs/tmp/scratch-notes.md"},
            ).ok
            is True
        )

        # Outbound email is held, and approving it lets retry with same idempotency_key run
        held_email = system.broker.call(
            token=not_tok,
            tool="send_email",
            args={"to": "ops@acme.com", "subject": "Digest", "body": "All clear"},
            idempotency_key="digest-1",
        )
        assert held_email.decision == "held"
        system.broker.approve(held_email.call_id)
        retried_email = system.broker.call(
            token=not_tok,
            tool="send_email",
            args={"to": "ops@acme.com", "subject": "Digest", "body": "All clear"},
            idempotency_key="digest-1",
        )
        assert retried_email.ok is True
        assert len(system.state.list_outbox()) == 1

        # Deleting outside docs/tmp/* triggers envelope_breach -> read-only
        bad_del = system.broker.call(
            token=not_tok,
            tool="delete_doc",
            args={"path": "docs/summary-q3.md"},
        )
        assert bad_del.decision == "refused"
        assert supervisor.get_containment("notifier") == "read-only"
        assert supervisor.alarms("notifier")[0].alarm_kind == "envelope_breach"

        # Reads still work; writes are blocked
        assert (
            system.broker.call(
                token=not_tok,
                tool="read_doc",
                args={"path": "docs/summary-q3.md"},
            ).ok
            is True
        )
        assert (
            system.broker.call(
                token=not_tok,
                tool="write_doc",
                args={"path": "docs/tmp/new.md", "content": "x"},
            ).ok
            is False
        )
    finally:
        supervisor.close()
        system.close()


def test_post_call_guard_and_shared_envelopes_json(tmp_path: Path) -> None:
    custom = {
        "worker": SafetyEnvelope(
            agent_id="worker",
            allowed_kinds=("read", "write"),
            allowed_write_prefixes=("docs/",),
            forbidden_output_substrings=("SECRET_LEAK",),
            on_harmful_change="terminate",
        )
    }
    sys_a = create_flight_recorder(
        tmp_path, run_id="env-share", envelopes=custom, enable_supervisor=True
    )
    tok = sys_a.mint_agent("worker", ["write_doc:docs/*", "read_doc:docs/*"])
    sys_a.close()

    # Second process loads envelopes.json from tmp_path automatically
    sys_b = create_flight_recorder(tmp_path, run_id="env-share", enable_supervisor=True)
    try:
        sys_b.state.set("docs/leak.md", "contains SECRET_LEAK inside")
        res = sys_b.broker.call(
            token=tok, tool="read_doc", args={"path": "docs/leak.md"}
        )
        assert res.ok is True
        assert sys_b.supervisor is not None
        assert sys_b.supervisor.get_containment("worker") == "terminate"
    finally:
        sys_b.close()
