import pytest

from flightrec.state import StateStore
from flightrec.tools import UnknownToolError, build_demo_registry


def test_tombstone_delete_keeps_counting_versions() -> None:
    store = StateStore()
    assert store.get_version("docs/a.md") == 0

    v1 = store.set("docs/a.md", "hello")
    assert v1 == 1
    assert store.exists("docs/a.md") is True

    v2 = store.delete("docs/a.md")
    assert v2 == 2
    assert store.exists("docs/a.md") is False
    assert store.get("docs/a.md") is None
    assert store.get_version("docs/a.md") == 2

    # Recreating a deleted key continues from v2 -> v3
    v3 = store.set("docs/a.md", "recreated")
    assert v3 == 3
    assert store.get_version("docs/a.md") == 3
    store.close()


def test_copy_on_write_snapshot_restores_old_and_removes_new() -> None:
    store = StateStore()
    store.set("db/customer-42", {"credit_limit": 50000})

    # Snapshot existing key, mutate it, then restore
    snap_existing = store.capture_snapshot("db/customer-42")
    store.set("db/customer-42", {"credit_limit": 500000})
    assert store.get("db/customer-42") == {"credit_limit": 500000}

    store.restore_snapshot("db/customer-42", snap_existing)
    assert store.get("db/customer-42") == {"credit_limit": 50000}

    # Snapshot a key that did not exist, create it, then restore (removes it)
    snap_new = store.capture_snapshot("docs/rogue.md")
    store.set("docs/rogue.md", "bad content")
    assert store.exists("docs/rogue.md") is True

    store.restore_snapshot("docs/rogue.md", snap_new)
    assert store.exists("docs/rogue.md") is False
    assert store.get_version("docs/rogue.md") == 2
    store.close()


def test_outbox_records_irreversible_emails_and_is_not_restorable() -> None:
    store = StateStore()
    registry = build_demo_registry(store)

    send_fn = registry.get("send_email").handler
    result = send_fn(
        to="cfo@acme.com",
        subject="Credit Approved",
        body="Limit raised to 500k",
        _agent_id="notifier",
    )
    assert result["sent"] is True

    outbox = store.list_outbox()
    assert len(outbox) == 1
    assert outbox[0].agent_id == "notifier"
    assert outbox[0].resource == "cfo@acme.com"
    assert "correction" in outbox[0].suggested_correction
    store.close()


def test_demo_tools_and_resource_extraction() -> None:
    store = StateStore()
    registry = build_demo_registry(store)

    assert registry.get("read_doc").kind == "read"
    assert registry.get("write_doc").kind == "write"
    assert registry.get("send_email").kind == "irreversible"
    assert (
        registry.extract_resource("update_record", {"record_id": "db/customer-42"})
        == "db/customer-42"
    )

    registry.get("write_doc").handler(path="contracts/msa.md", content="Contract v1")
    registry.get("write_doc").handler(path="docs/summary.md", content="Summary v1")
    assert registry.get("list_docs").handler() == [
        "contracts/msa.md",
        "docs/summary.md",
    ]
    assert registry.get("read_doc").handler(path="contracts/msa.md") == "Contract v1"

    store.set("db/customer-42", {"name": "Acme", "credit_limit": 50000})
    updated = registry.get("update_record").handler(
        record_id="db/customer-42", updates={"credit_limit": 75000}
    )
    assert updated["record"]["credit_limit"] == 75000

    registry.get("delete_doc").handler(path="docs/summary.md")
    assert registry.get("list_docs").handler() == ["contracts/msa.md"]

    with pytest.raises(UnknownToolError):
        registry.get("nonexistent_tool")
    store.close()
