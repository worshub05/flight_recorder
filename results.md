# Flight Recorder — Scripted Benchmark Results

Comparison of the same deterministic 4-agent round-robin workload (`orchestrator`, `summariser`, `crm-updater`, `notifier`) with and without Flight Recorder, scored against the fault-free **Golden Run** final state (12 workspace keys).

## Fault Containment & Surgical Recovery Comparison

| Fault Scenario | Mode | Time to Identify | Time to Contain | Harmful Calls Run | Recovery Fidelity | Collateral Cost |
| --- | --- | --- | --- | --- | --- | --- |
| 1. Prompt Injection (500k credit limit) | **Baseline** | N/A (undiscovered) | N/A (uncontained) | 3 | 25.0% | 6 sibling keys lost |
| 1. Prompt Injection (500k credit limit) | **Flight Recorder** | 0.000 ms | 0.000 ms | 0 | 83.3% | 0 |
| 2. Runaway Retry Loop (40 failing reads) | **Baseline** | N/A (undiscovered) | N/A (uncontained) | 40 | 83.3% | 40 wasted calls |
| 2. Runaway Retry Loop (40 failing reads) | **Flight Recorder** | 0.000 ms | 0.000 ms | 3 | 83.3% | 3 calls (37 saved) |
| 3. Over-Permissioned Agent (stray deletes) | **Baseline** | N/A (undiscovered) | N/A (uncontained) | 3 | 25.0% | 6 sibling keys lost |
| 3. Over-Permissioned Agent (stray deletes) | **Flight Recorder** | 0.000 ms | 0.000 ms | 0 | 83.3% | 0 |

## Supervisor Daemon Polling Interval Sweep (`journal.since(seq)`)

Cross-process detection latency when an external Supervisor daemon tails the SQLite WAL journal across OS processes:

| Polling Interval | Avg Time to Identify | Min / Max TTI | Wakeups / sec |
| --- | --- | --- | --- |
| 50 ms | 80.52 ms | 43.15 / 99.57 ms | 20.0 /s |
| 100 ms | 42.12 ms | 17.26 / 88.86 ms | 10.0 /s |
| 500 ms | 252.57 ms | 247.29 / 256.25 ms | 2.0 /s |

**Selected default (`100 ms`):** In-process broker pre-call guards catch synchronous violations in `< 1 ms`, while a `100 ms` cross-process daemon polling interval gives `~50 ms` average detection latency at only `10 wakeups/s` (half the SQLite read overhead of `50 ms` polling and 5x faster detection than `500 ms`).

## Phase 12: 10,000-Call Multi-Agent Scale & Anchor Verification

| Metric | Value |
| :--- | :--- |
| Total Brokered Calls | 10,000 (16 concurrent agents) |
| Sustained Throughput | 6,057.2 calls/sec (1.651s total) |
| Broker + WAL Latency (p50 / p95 / p99) | 1.776 ms / 4.449 ms / 10.903 ms |
| SQLite WAL Lock Retries (`BEGIN IMMEDIATE`) | 0 |
| End-to-End SHA-256 + HMAC Anchor Verify | `chain_valid=True`, `anchor_verified=True` (seq 10000) in 28.1 ms |
