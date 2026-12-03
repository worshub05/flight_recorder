from __future__ import annotations

import pytest

from flightrec.hitl import ApprovalGate, LiveEnvelopeRegistry


def test_hitl_approval_gate_enforces_token_and_state():
    gate = ApprovalGate(hmac_key=b"hitl-secret")
    intent = gate.hold_intent("notifier", "send_wire_transfer", {"amount": 50000})
    assert len(gate.list_pending()) == 1

    with pytest.raises(PermissionError):
        gate.resolve_intent(intent.intent_id, "bad-token", "approve")

    resolved = gate.resolve_intent(
        intent.intent_id,
        intent.approval_token,
        "reject_and_rollback",
        operator="shubham",
    )
    assert resolved.status == "rejected_and_rolled_back"
    assert resolved.resolved_by == "shubham"
    assert len(gate.list_pending()) == 0


def test_live_envelope_registry_hot_reload():
    reg = LiveEnvelopeRegistry(
        {"crm-updater": {"allowed_tools": ["read_doc", "update_record"]}}
    )
    rev = reg.hot_reload(
        "crm-updater", {"allowed_tools": ["read_doc"]}, operator="shubham"
    )
    assert rev.version == 2
    assert reg.get_envelope("crm-updater")["allowed_tools"] == ["read_doc"]
    assert len(reg.revisions("crm-updater")) == 2
