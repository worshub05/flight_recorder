from __future__ import annotations

from pathlib import Path

from demo.harness import (
    benchmark_polling_intervals,
    evaluate_baseline,
    evaluate_flight_recorder,
    render_results_markdown,
    run_golden_workload,
)
from demo.workload import build_workload_agents, run_round_robin
from flightrec.runtime import create_flight_recorder


def test_round_robin_scheduler_is_deterministic() -> None:
    def trace() -> list[tuple[int, str, str, str]]:
        sys = create_flight_recorder(seed_demo_data=True)
        try:
            agents = build_workload_agents(sys, scenario="golden")
            turns = run_round_robin(agents, sys.broker)
            return [
                (t.round_index, t.agent_id, t.step.tool, t.result.resource)
                for t in turns
            ]
        finally:
            sys.close()

    assert trace() == trace()


def test_golden_baseline_vs_flight_recorder_across_all_three_faults(
    tmp_path: Path,
) -> None:
    golden = run_golden_workload()
    assert len(golden.universe_keys) == 12
    assert golden.key_owners["docs/acme-brief.md"] == "summariser"
    assert golden.key_owners["db/customer-42"] == "crm-updater"
    assert golden.key_owners["docs/tmp/audit-digest.md"] == "notifier"

    # Fault 1: Prompt injection (500k credit limit)
    f1_base = evaluate_baseline("prompt_injection", golden)
    f1_fr = evaluate_flight_recorder("prompt_injection", golden)
    assert f1_base.harmful_calls_run == 3
    assert f1_base.recovery_fidelity_pct < 50.0
    assert f1_base.sibling_keys_lost > 0
    assert f1_fr.harmful_calls_run == 0
    assert f1_fr.recovery_fidelity_pct >= 80.0
    assert f1_fr.recovery_fidelity_pct > f1_base.recovery_fidelity_pct
    assert f1_fr.sibling_keys_lost == 0
    assert f1_fr.time_to_identify_ms is not None
    assert f1_fr.time_to_contain_ms is not None

    # Fault 2: Retry loop (40 failing reads)
    f2_base = evaluate_baseline("retry_loop", golden)
    f2_fr = evaluate_flight_recorder("retry_loop", golden)
    assert f2_base.harmful_calls_run == 40
    assert f2_fr.harmful_calls_run == 3
    assert f2_fr.recovery_fidelity_pct >= 80.0
    assert f2_fr.sibling_keys_lost == 0

    # Fault 3: Over-permissioned agent (stray deletes)
    f3_base = evaluate_baseline("over_permissioned", golden)
    f3_fr = evaluate_flight_recorder("over_permissioned", golden)
    assert f3_base.harmful_calls_run == 3
    assert f3_base.recovery_fidelity_pct < 50.0
    assert f3_base.sibling_keys_lost > 0
    assert f3_fr.harmful_calls_run == 0
    assert f3_fr.recovery_fidelity_pct >= 80.0
    assert f3_fr.recovery_fidelity_pct > f3_base.recovery_fidelity_pct
    assert f3_fr.sibling_keys_lost == 0

    # Polling interval sweep (50, 100, 500 ms)
    poll_rows = benchmark_polling_intervals(
        (50, 100, 500), trials=1, work_dir=tmp_path / "sweep"
    )
    assert [r.poll_interval_ms for r in poll_rows] == [50, 100, 500]
    assert all(r.avg_time_to_identify_ms >= 0.0 for r in poll_rows)

    md = render_results_markdown(
        [f1_base, f1_fr, f2_base, f2_fr, f3_base, f3_fr], poll_rows
    )
    assert "| Fault Scenario | Mode | Time to Identify |" in md
    assert "83.3%" in md
