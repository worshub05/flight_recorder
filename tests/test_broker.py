from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from flightrec.broker import Broker, GuardDecision, GuardRequest
from flightrec.journal import Journal
from flightrec.state import StateStore
from flightrec.tokens import TokenIssuer
from flightrec.tools import build_demo_registry


def _make_broker(tmp_path: Path) -> tuple[Broker, TokenIssuer, Journal, StateStore]:
    db_path = tmp_path / "run.db"
    issuer = TokenIssuer("test-secret-key")
    journal = Journal(db_path, run_id="test-run")
    state = StateStore(db_path)
    registry = build_demo_registry(state)
    broker = Broker(
        issuer=issuer,
        registry=registry,
        journal=journal,
        state=state,
        db_path=db_path,
        lock_dir=tmp_path / "locks",
    )
    return broker, issuer, journal, state


def test_broker_seven_step_call_paths_and_journalling(tmp_path: Path) -> None:
    broker, issuer, journal, state = _make_broker(tmp_path)
    state.set("contracts/msa.md", "Master Agreement")

    good_tok = issuer.mint("summariser", ["read_doc:contracts/*", "write_doc:docs/*"])

    # 1. Allowed read
    res_read = broker.call(
        token=good_tok,
        tool="read_doc",
        args={"path": "contracts/msa.md"},
    )
    assert res_read.ok is True
    assert res_read.output == "Master Agreement"

    # 2. Allowed write takes snapshot before execution
    res_write = broker.call(
        token=good_tok,
        tool="write_doc",
        args={"path": "docs/out.md", "content": "Summary"},
    )
    assert res_write.ok is True
    assert res_write.snapshot_ref.startswith("snap-")

    # 3. Out-of-scope call refused and journalled
    res_scope = broker.call(
        token=good_tok,
        tool="write_doc",
        args={"path": "contracts/msa.md", "content": "Hacked"},
    )
    assert res_scope.ok is False
    assert res_scope.decision == "refused"
    assert state.get("contracts/msa.md") == "Master Agreement"

    # 4. Unknown tool refused and journalled
    res_unknown = broker.call(token=good_tok, tool="drop_database", args={})
    assert res_unknown.ok is False
    assert res_unknown.decision == "refused"

    # 5. Bad/forged token refused and journalled
    res_bad_tok = broker.call(
        token="forged.token",
        tool="read_doc",
        args={"path": "contracts/msa.md"},
    )
    assert res_bad_tok.ok is False
    assert res_bad_tok.decision == "refused"

    entries = journal.since(0)
    assert len(entries) == 7  # 2*(attempt+outcome) + 3 refused attempts
    assert journal.verify().valid is True

    broker.close()
    state.close()
    journal.close()


def test_idempotency_retried_email_sends_only_once(tmp_path: Path) -> None:
    broker, issuer, journal, state = _make_broker(tmp_path)
    tok = issuer.mint("notifier", ["send_email:*"])

    first = broker.call(
        token=tok,
        tool="send_email",
        args={"to": "client@acme.com", "subject": "Update", "body": "Hello"},
        idempotency_key="email-step-1",
    )
    retry = broker.call(
        token=tok,
        tool="send_email",
        args={"to": "client@acme.com", "subject": "Update", "body": "Hello"},
        idempotency_key="email-step-1",
    )

    assert first.ok is True
    assert first.deduplicated is False
    assert retry.ok is True
    assert retry.deduplicated is True
    assert retry.output == first.output
    assert len(state.list_outbox()) == 1

    broker.close()
    state.close()
    journal.close()


def test_hold_queue_release_and_discard(tmp_path: Path) -> None:
    broker, issuer, journal, state = _make_broker(tmp_path)
    tok = issuer.mint("notifier", ["send_email:*", "write_doc:docs/*"])

    def hold_emails(req: GuardRequest) -> GuardDecision:
        if req.tool == "send_email":
            return GuardDecision("hold", "Outbound email requires approval")
        return GuardDecision("allow")

    broker.add_guard(hold_emails)

    # Held call does not execute until released
    held_1 = broker.call(
        token=tok,
        tool="send_email",
        args={"to": "a@acme.com", "subject": "S1", "body": "B1"},
    )
    held_2 = broker.call(
        token=tok,
        tool="send_email",
        args={"to": "b@acme.com", "subject": "S2", "body": "B2"},
    )
    assert held_1.decision == "held"
    assert held_2.decision == "held"
    assert len(state.list_outbox()) == 0
    assert len(broker.list_held("notifier")) == 2

    # Release first call -> executes now
    released = broker.release(held_1.call_id)
    assert released.ok is True
    assert len(state.list_outbox()) == 1

    # Discard remaining calls for notifier -> never executes
    discarded_count = broker.discard_all("notifier")
    assert discarded_count == 1
    assert len(state.list_outbox()) == 1
    assert len(broker.list_held("notifier")) == 0

    broker.close()
    state.close()
    journal.close()


def test_200_concurrent_writes_and_reentrant_listener(tmp_path: Path) -> None:
    broker, issuer, journal, state = _make_broker(tmp_path)
    state.set("docs/shared.md", "v0")
    tok = issuer.mint("worker", ["write_doc:docs/*", "read_doc:docs/*"])

    # Re-entrant listener: reads a doc inside a journal subscriber callback without deadlocking
    listener_reads: list[str] = []

    def on_entry(entry: object) -> None:
        if (
            getattr(entry, "entry_type", "") == "attempt"
            and getattr(entry, "tool", "") == "write_doc"
            and getattr(entry, "resource", "") == "docs/shared.md"
        ):
            res = broker.call(
                token=tok,
                tool="read_doc",
                args={"path": "docs/shared.md"},
            )
            if res.ok:
                listener_reads.append(str(res.output))

    unsub = journal.subscribe(on_entry)

    def write_once(idx: int) -> bool:
        res = broker.call(
            token=tok,
            tool="write_doc",
            args={"path": "docs/shared.md", "content": f"write-{idx}"},
        )
        return res.ok

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(write_once, range(200)))

    unsub()
    assert all(outcomes)
    assert len(listener_reads) == 200
    # 1 initial seed write + 200 concurrent writes = version 201
    assert state.get_version("docs/shared.md") == 201
    assert journal.verify().valid is True

    broker.close()
    state.close()
    journal.close()
