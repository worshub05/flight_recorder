from types import SimpleNamespace

from flightrec.operator_server import _resolve_first_harmful_call


def test_first_harmful_call_picks_refused_attempt_in_fast_run():
    entries = [
        SimpleNamespace(
            seq=5,
            agent_id="worker-1",
            kind="attempt",
            tool="read_doc",
            decision="allow",
            timestamp=1000.002,
        ),
        SimpleNamespace(
            seq=31,
            agent_id="worker-1",
            kind="attempt",
            tool="update_record",
            decision="refuse",
            reason="envelope_breach: db/customer-42",
            timestamp=1000.032,
        ),
    ]
    alarm = SimpleNamespace(
        agent_id="worker-1",
        first_bad_timestamp=1000.032,
    )

    chosen = _resolve_first_harmful_call(entries, alarm)
    assert chosen is not None
    assert chosen.seq == 31
    assert chosen.tool == "update_record"
