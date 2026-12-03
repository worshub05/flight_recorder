from __future__ import annotations

import pytest

from flightrec.adapters import AgentSessionGuard, ContainmentBlockedError
from flightrec.hitl import ApprovalGate, LiveEnvelopeRegistry


def test_guard_tool_enforces_containment_hitl_and_provenance():
    envelopes = LiveEnvelopeRegistry(
        {
            "crm-updater": {
                "allowed_tools": ["read_customer", "update_customer", "notify_slack"]
            }
        }
    )
    gate = ApprovalGate(hmac_key=b"adapter-secret")
    guard = AgentSessionGuard(envelopes=envelopes, approval_gate=gate)

    @guard.guard_tool(
        "crm-updater", "update_customer", access="write", resource_arg="record_id"
    )
    def update_customer(record_id: str, tier: str) -> str:
        return f"updated:{record_id}:{tier}"

    @guard.guard_tool(
        "crm-updater",
        "notify_slack",
        access="outbox",
        requires_hitl=True,
        resource_arg="channel",
    )
    def notify_slack(channel: str, text: str) -> str:
        return "sent"

    assert (
        update_customer(record_id="db/customer-42", tier="enterprise")
        == "updated:db/customer-42:enterprise"
    )
    out = notify_slack(channel="#execs", text="Upgraded customer 42")
    assert out["status"] == "pending_approval"

    guard.set_containment("crm-updater", "read-only")
    with pytest.raises(ContainmentBlockedError):
        update_customer(record_id="db/customer-42", tier="free")
