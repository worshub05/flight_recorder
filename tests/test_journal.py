from __future__ import annotations

import multiprocessing
import sqlite3
from pathlib import Path

import pytest

from flightrec.journal import Journal, JournalEntry


def _multiprocess_writer(db_path_str: str, agent_id: str, count: int) -> None:
    journal = Journal(db_path_str, run_id="mp-run")
    try:
        for i in range(count):
            journal.record_attempt(
                agent_id=agent_id,
                tool="write_doc",
                resource=f"docs/{agent_id}-{i}.md",
                args={"index": i},
            )
    finally:
        journal.close()


def test_append_tail_and_subscribe(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "journal.db", run_id="run-1")
    seen: list[JournalEntry] = []
    unsubscribe = journal.subscribe(seen.append)

    e1 = journal.record_attempt(
        agent_id="crm-updater",
        tool="update_record",
        resource="db/customer-42",
        args={"credit_limit": 75000},
    )
    e2 = journal.record_outcome(
        agent_id="crm-updater",
        tool="update_record",
        resource="db/customer-42",
        outcome={"ok": True},
    )
    e3 = journal.record_control(
        agent_id="crm-updater",
        action="alarm",
        reason="credit_limit exceeded",
    )

    assert e1.seq == 1
    assert e2.seq == 2
    assert e3.seq == 3
    assert [e.seq for e in seen] == [1, 2, 3]
    assert [e.seq for e in journal.since(1)] == [2, 3]
    head = journal.head()
    assert head is not None and head.seq == 3
    assert journal.verify().valid is True

    unsubscribe()
    journal.close()


def test_triggers_refuse_update_and_delete(tmp_path: Path) -> None:
    db_path = tmp_path / "journal.db"
    journal = Journal(db_path, run_id="run-1")
    journal.record_attempt(
        agent_id="summariser", tool="read_doc", resource="contracts/a.md"
    )
    journal.close()

    conn = sqlite3.connect(str(db_path))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE journal SET agent_id = 'evil' WHERE seq = 1;")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("DELETE FROM journal WHERE seq = 1;")
    conn.close()


def test_verify_catches_tampering_even_if_triggers_dropped(tmp_path: Path) -> None:
    db_path = tmp_path / "journal.db"
    journal = Journal(db_path, run_id="run-1")
    journal.record_attempt(agent_id="a1", tool="read_doc", resource="contracts/1.md")
    journal.record_attempt(agent_id="a2", tool="write_doc", resource="docs/2.md")
    journal.record_attempt(agent_id="a3", tool="send_email", resource="bob@example.com")
    journal.close()

    # Simulate an attacker dropping SQLite triggers and editing row 2 directly
    conn = sqlite3.connect(str(db_path))
    conn.execute("DROP TRIGGER prevent_journal_update;")
    conn.execute("UPDATE journal SET agent_id = 'innocent-agent' WHERE seq = 2;")
    conn.commit()
    conn.close()

    reopened = Journal(db_path, run_id="run-1")
    result = reopened.verify()
    assert result.valid is False
    assert result.broken_seq == 2
    reopened.close()


def test_multiprocess_concurrent_appends_keep_intact_chain(tmp_path: Path) -> None:
    db_path = tmp_path / "mp_journal.db"
    # Pre-initialize schema once before spawning workers
    init_journal = Journal(db_path, run_id="mp-run")
    init_journal.close()

    p1 = multiprocessing.Process(
        target=_multiprocess_writer, args=(str(db_path), "agent-alpha", 25)
    )
    p2 = multiprocessing.Process(
        target=_multiprocess_writer, args=(str(db_path), "agent-beta", 25)
    )
    p1.start()
    p2.start()
    p1.join(timeout=15)
    p2.join(timeout=15)

    assert p1.exitcode == 0
    assert p2.exitcode == 0

    journal = Journal(db_path, run_id="mp-run")
    entries = journal.since(0)
    assert len(entries) == 50
    verification = journal.verify()
    assert verification.valid is True
    assert verification.entries_checked == 50
    journal.close()
