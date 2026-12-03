from __future__ import annotations

import json

from flightrec.witness import (
    ContainmentEvent,
    ExternalWitnessPublisher,
    compute_merkle_root,
)


def test_merkle_root_and_witness_receipt(tmp_path):
    h1 = "a" * 64
    h2 = "b" * 64
    h3 = "c" * 64
    root_three = compute_merkle_root([h1, h2, h3])
    assert len(root_three) == 64
    assert root_three != compute_merkle_root([h1, h2])

    anchor_file = tmp_path / "chain_anchors.jsonl"
    anchor_file.write_text(
        "\n".join(
            [
                json.dumps({"seq": 100, "entry_hash": h1}),
                json.dumps({"seq": 200, "entry_hash": h2}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    emitted: list[dict] = []
    pub = ExternalWitnessPublisher(
        witness_path=tmp_path / "merkle_witness.jsonl",
        hmac_key=b"witness-secret",
        sink=emitted.append,
    )
    receipt = pub.publish_merkle_witness(anchor_file, run_id="run-42")
    assert receipt["anchor_count"] == 2
    assert receipt["max_seq"] == 200
    assert receipt["merkle_root"] == compute_merkle_root([h1, h2])

    pub.emit_event(
        ContainmentEvent(
            event_type="quarantine", agent_id="crm-updater", severity="high"
        )
    )
    assert len(emitted) == 1
    assert emitted[0]["otel_span"]["name"] == "flightrec.quarantine"
