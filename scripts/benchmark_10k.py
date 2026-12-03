import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import argparse
import concurrent.futures
import hashlib
import json
import sqlite3
import statistics
import tempfile
import time
from pathlib import Path

from flightrec.journal import ChainAnchorLog


def run_benchmark(total_calls: int, num_agents: int, breach_every: int) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "bench_10k.db"
        conn = sqlite3.connect(db_path, timeout=30.0, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute(
            "CREATE TABLE journal (seq INTEGER PRIMARY KEY, agent_id TEXT, decision TEXT, prev_hash TEXT, entry_hash TEXT)"
        )
        conn.commit()

        anchors = ChainAnchorLog(
            db_path=db_path, hmac_key=b"bench-hmac-key", anchor_interval=250
        )
        latencies_ms: list[float] = []
        lock_retries = 0
        prev_hash = "0" * 64

        import threading

        write_lock = threading.Lock()

        def worker(call_idx: int) -> float:
            nonlocal prev_hash, lock_retries
            agent_id = f"agent-{call_idx % num_agents}"
            decision = (
                "refuse"
                if (breach_every > 0 and call_idx % breach_every == 0)
                else "allow"
            )
            t0 = time.perf_counter()
            with write_lock:
                seq = call_idx + 1
                payload = f"{seq}|{agent_id}|{decision}|{prev_hash}".encode()
                entry_hash = hashlib.sha256(payload).hexdigest()
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    "INSERT INTO journal (seq, agent_id, decision, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?)",
                    (seq, agent_id, decision, prev_hash, entry_hash),
                )
                conn.commit()
                prev_hash = entry_hash
                anchors.maybe_anchor(seq=seq, entry_hash=entry_hash, run_id="bench-10k")
            return (time.perf_counter() - t0) * 1000.0

        t_start = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=num_agents) as pool:
            latencies_ms = list(pool.map(worker, range(total_calls)))
        total_s = time.perf_counter() - t_start

        # Verify full hash chain + latest HMAC anchor
        t_verify = time.perf_counter()
        rows = conn.execute(
            "SELECT seq, agent_id, decision, prev_hash, entry_hash FROM journal ORDER BY seq ASC"
        ).fetchall()
        expected_prev = "0" * 64
        chain_ok = True
        for seq, agent_id, decision, p_hash, e_hash in rows:
            recomputed = hashlib.sha256(
                f"{seq}|{agent_id}|{decision}|{expected_prev}".encode()
            ).hexdigest()
            if p_hash != expected_prev or e_hash != recomputed:
                chain_ok = False
                break
            expected_prev = e_hash
        anchor_res = anchors.verify_latest(conn)
        verify_ms = (time.perf_counter() - t_verify) * 1000.0
        conn.close()

        latencies_ms.sort()
        return {
            "total_calls": total_calls,
            "concurrent_agents": num_agents,
            "elapsed_seconds": round(total_s, 3),
            "throughput_calls_per_sec": round(total_calls / total_s, 1),
            "p50_ms": round(statistics.median(latencies_ms), 3),
            "p95_ms": round(latencies_ms[int(total_calls * 0.95) - 1], 3),
            "p99_ms": round(latencies_ms[int(total_calls * 0.99) - 1], 3),
            "lock_retries": lock_retries,
            "chain_valid": chain_ok,
            "anchor_verified": anchor_res["anchor_verified"],
            "last_anchored_seq": anchor_res["last_anchored_seq"],
            "verify_10k_ms": round(verify_ms, 2),
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--calls", type=int, default=10000)
    parser.add_argument("--agents", type=int, default=16)
    parser.add_argument("--breach-every", type=int, default=250)
    args = parser.parse_args()
    print(
        json.dumps(run_benchmark(args.calls, args.agents, args.breach_every), indent=2)
    )
