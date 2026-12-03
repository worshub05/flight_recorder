from __future__ import annotations

from flightrec.provenance import CausalProvenanceGraph


def test_causal_blast_radius_propagates_across_agents():
    graph = CausalProvenanceGraph()
    # Benign earlier write before compromise
    graph.record_write(seq=2, agent_id="crm-updater", key="db/customer-42", version=1)
    # Compromised write at seq 10
    graph.record_write(seq=10, agent_id="crm-updater", key="db/customer-42", version=2)
    # Downstream summariser reads tainted v2 and writes summary v1
    graph.record_read(seq=12, agent_id="summariser", key="db/customer-42", version=2)
    graph.record_write(
        seq=14, agent_id="summariser", key="reports/q4-summary", version=1
    )
    # Downstream notifier reads tainted summary and queues external webhook
    graph.record_read(seq=16, agent_id="notifier", key="reports/q4-summary", version=1)
    graph.record_outbox(
        seq=18, agent_id="notifier", action_id="outbox-99", target="slack:#execs"
    )
    # Unrelated agent reading clean v1 is unaffected
    graph.record_read(seq=20, agent_id="auditor", key="db/customer-42", version=1)

    report = graph.compute_blast_radius(root_agent="crm-updater", from_seq=10)
    assert report.tainted_agents == ["notifier", "summariser"]
    assert [k["key"] for k in report.tainted_keys] == [
        "db/customer-42",
        "reports/q4-summary",
    ]
    assert report.tainted_outbox_ids == ["outbox-99"]
    assert report.containment_actions == {"notifier": "hold", "summariser": "hold"}
