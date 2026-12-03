from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class JournalEntry:
    seq: int
    timestamp: float
    run_id: str
    entry_type: str  # "attempt" | "outcome" | "control"
    agent_id: str
    parent_task: str
    tool: str
    resource: str
    args_json: str
    idempotency_key: str
    decision: str  # "allowed" | "refused" | "held"
    reason: str
    snapshot_ref: str
    outcome_json: str
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    entries_checked: int
    broken_seq: int | None = None
    reason: str | None = None


def compute_entry_hash(
    *,
    seq: int,
    timestamp: float,
    run_id: str,
    entry_type: str,
    agent_id: str,
    parent_task: str,
    tool: str,
    resource: str,
    args_json: str,
    idempotency_key: str,
    decision: str,
    reason: str,
    snapshot_ref: str,
    outcome_json: str,
    prev_hash: str,
) -> str:
    payload = {
        "seq": seq,
        "timestamp": timestamp,
        "run_id": run_id,
        "entry_type": entry_type,
        "agent_id": agent_id,
        "parent_task": parent_task,
        "tool": tool,
        "resource": resource,
        "args_json": args_json,
        "idempotency_key": idempotency_key,
        "decision": decision,
        "reason": reason,
        "snapshot_ref": snapshot_ref,
        "outcome_json": outcome_json,
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )
    return hashlib.sha256(canonical).hexdigest()


class Journal:
    """Append-only, hash-chained SQLite journal safe across processes."""

    def __init__(self, db_path: str | Path, run_id: str = "default-run") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self._lock = threading.RLock()
        self._subscribers: list[Callable[[JournalEntry], None]] = []
        self._conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=FULL;")
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS journal (
                        seq INTEGER PRIMARY KEY,
                        timestamp REAL NOT NULL,
                        run_id TEXT NOT NULL,
                        entry_type TEXT NOT NULL,
                        agent_id TEXT NOT NULL,
                        parent_task TEXT NOT NULL,
                        tool TEXT NOT NULL,
                        resource TEXT NOT NULL,
                        args_json TEXT NOT NULL,
                        idempotency_key TEXT NOT NULL,
                        decision TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        snapshot_ref TEXT NOT NULL,
                        outcome_json TEXT NOT NULL,
                        prev_hash TEXT NOT NULL,
                        entry_hash TEXT NOT NULL
                    );
                    """
                )
                self._conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS prevent_journal_update
                    BEFORE UPDATE ON journal
                    BEGIN
                        SELECT RAISE(ABORT, 'Journal is append-only: UPDATE is forbidden');
                    END;
                    """
                )
                self._conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS prevent_journal_delete
                    BEFORE DELETE ON journal
                    BEGIN
                        SELECT RAISE(ABORT, 'Journal is append-only: DELETE is forbidden');
                    END;
                    """
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def subscribe(self, callback: Callable[[JournalEntry], None]) -> Callable[[], None]:
        """Register an in-process listener called whenever a new entry is committed."""
        with self._lock:
            self._subscribers.append(callback)

        def unsubscribe() -> None:
            with self._lock:
                if callback in self._subscribers:
                    self._subscribers.remove(callback)

        return unsubscribe

    def append(
        self,
        *,
        entry_type: str,
        agent_id: str,
        tool: str = "",
        resource: str = "",
        args: Any = None,
        parent_task: str = "",
        idempotency_key: str = "",
        decision: str = "allowed",
        reason: str = "",
        snapshot_ref: str = "",
        outcome: Any = None,
        timestamp: float | None = None,
    ) -> JournalEntry:
        ts = time.time() if timestamp is None else float(timestamp)
        args_str = (
            args
            if isinstance(args, str)
            else json.dumps(args if args is not None else {}, sort_keys=True)
        )
        outcome_str = (
            outcome
            if isinstance(outcome, str)
            else json.dumps(outcome if outcome is not None else {}, sort_keys=True)
        )

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                row = self._conn.execute(
                    "SELECT seq, entry_hash FROM journal ORDER BY seq DESC LIMIT 1;"
                ).fetchone()
                if row is None:
                    seq = 1
                    prev_hash = GENESIS_HASH
                else:
                    seq = int(row["seq"]) + 1
                    prev_hash = str(row["entry_hash"])

                entry_hash = compute_entry_hash(
                    seq=seq,
                    timestamp=ts,
                    run_id=self.run_id,
                    entry_type=entry_type,
                    agent_id=agent_id,
                    parent_task=parent_task,
                    tool=tool,
                    resource=resource,
                    args_json=args_str,
                    idempotency_key=idempotency_key,
                    decision=decision,
                    reason=reason,
                    snapshot_ref=snapshot_ref,
                    outcome_json=outcome_str,
                    prev_hash=prev_hash,
                )

                self._conn.execute(
                    """
                    INSERT INTO journal (
                        seq, timestamp, run_id, entry_type, agent_id, parent_task,
                        tool, resource, args_json, idempotency_key, decision,
                        reason, snapshot_ref, outcome_json, prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        seq,
                        ts,
                        self.run_id,
                        entry_type,
                        agent_id,
                        parent_task,
                        tool,
                        resource,
                        args_str,
                        idempotency_key,
                        decision,
                        reason,
                        snapshot_ref,
                        outcome_str,
                        prev_hash,
                        entry_hash,
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

            entry = JournalEntry(
                seq=seq,
                timestamp=ts,
                run_id=self.run_id,
                entry_type=entry_type,
                agent_id=agent_id,
                parent_task=parent_task,
                tool=tool,
                resource=resource,
                args_json=args_str,
                idempotency_key=idempotency_key,
                decision=decision,
                reason=reason,
                snapshot_ref=snapshot_ref,
                outcome_json=outcome_str,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
            listeners = list(self._subscribers)

        for callback in listeners:
            callback(entry)
        return entry

    def record_attempt(
        self,
        *,
        agent_id: str,
        tool: str,
        resource: str = "",
        args: Any = None,
        parent_task: str = "",
        idempotency_key: str = "",
        decision: str = "allowed",
        reason: str = "",
        snapshot_ref: str = "",
    ) -> JournalEntry:
        return self.append(
            entry_type="attempt",
            agent_id=agent_id,
            parent_task=parent_task,
            tool=tool,
            resource=resource,
            args=args,
            idempotency_key=idempotency_key,
            decision=decision,
            reason=reason,
            snapshot_ref=snapshot_ref,
        )

    def record_outcome(
        self,
        *,
        agent_id: str,
        tool: str,
        resource: str = "",
        outcome: Any = None,
        parent_task: str = "",
        idempotency_key: str = "",
        decision: str = "allowed",
        reason: str = "",
        snapshot_ref: str = "",
    ) -> JournalEntry:
        return self.append(
            entry_type="outcome",
            agent_id=agent_id,
            parent_task=parent_task,
            tool=tool,
            resource=resource,
            idempotency_key=idempotency_key,
            decision=decision,
            reason=reason,
            snapshot_ref=snapshot_ref,
            outcome=outcome,
        )

    def record_control(
        self,
        *,
        agent_id: str,
        action: str,
        reason: str = "",
        resource: str = "",
        details: Any = None,
    ) -> JournalEntry:
        return self.append(
            entry_type="control",
            agent_id=agent_id,
            tool=action,
            resource=resource,
            decision="allowed",
            reason=reason,
            outcome=details,
        )

    def since(self, seq: int = 0) -> list[JournalEntry]:
        """Return all entries with sequence number strictly greater than seq."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM journal WHERE seq > ? ORDER BY seq ASC;",
                (seq,),
            ).fetchall()
        return [self._row_to_entry(r) for r in rows]

    def head(self) -> JournalEntry | None:
        """Return the latest journal entry, or None if the journal is empty."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM journal ORDER BY seq DESC LIMIT 1;"
            ).fetchone()
        return None if row is None else self._row_to_entry(row)

    def verify(self) -> VerificationResult:
        """Walk the entire hash chain and report the first tampered or missing entry."""
        entries = self.since(0)
        expected_prev = GENESIS_HASH
        expected_seq = 1

        for entry in entries:
            if entry.seq != expected_seq:
                return VerificationResult(
                    valid=False,
                    entries_checked=expected_seq - 1,
                    broken_seq=expected_seq,
                    reason=f"Missing or out-of-order entry at seq {expected_seq} (found {entry.seq})",
                )
            if entry.prev_hash != expected_prev:
                return VerificationResult(
                    valid=False,
                    entries_checked=expected_seq - 1,
                    broken_seq=entry.seq,
                    reason=f"Broken prev_hash link at seq {entry.seq}",
                )
            recomputed = compute_entry_hash(
                seq=entry.seq,
                timestamp=entry.timestamp,
                run_id=entry.run_id,
                entry_type=entry.entry_type,
                agent_id=entry.agent_id,
                parent_task=entry.parent_task,
                tool=entry.tool,
                resource=entry.resource,
                args_json=entry.args_json,
                idempotency_key=entry.idempotency_key,
                decision=entry.decision,
                reason=entry.reason,
                snapshot_ref=entry.snapshot_ref,
                outcome_json=entry.outcome_json,
                prev_hash=entry.prev_hash,
            )
            if entry.entry_hash != recomputed:
                return VerificationResult(
                    valid=False,
                    entries_checked=expected_seq - 1,
                    broken_seq=entry.seq,
                    reason=f"Hash mismatch (tampered content) at seq {entry.seq}",
                )
            expected_prev = entry.entry_hash
            expected_seq += 1

        return VerificationResult(valid=True, entries_checked=len(entries))

    @staticmethod
    def _row_to_entry(row: sqlite3.Row) -> JournalEntry:
        return JournalEntry(
            seq=int(row["seq"]),
            timestamp=float(row["timestamp"]),
            run_id=str(row["run_id"]),
            entry_type=str(row["entry_type"]),
            agent_id=str(row["agent_id"]),
            parent_task=str(row["parent_task"]),
            tool=str(row["tool"]),
            resource=str(row["resource"]),
            args_json=str(row["args_json"]),
            idempotency_key=str(row["idempotency_key"]),
            decision=str(row["decision"]),
            reason=str(row["reason"]),
            snapshot_ref=str(row["snapshot_ref"]),
            outcome_json=str(row["outcome_json"]),
            prev_hash=str(row["prev_hash"]),
            entry_hash=str(row["entry_hash"]),
        )


import hashlib as _hashlib
import hmac as _hmac
import json as _json
import os as _os
import sqlite3 as _sqlite3
import time as _time
from pathlib import Path as _Path
from typing import Any as _Any


class ChainAnchorLog:
    """Append-only HMAC-signed external checkpoints to detect SQLite tail truncation."""

    def __init__(
        self, db_path: str | _Path, hmac_key: bytes, anchor_interval: int = 100
    ) -> None:
        self.anchor_path = (
            None
            if str(db_path) == ":memory:"
            else _Path(db_path).with_name("chain_anchors.jsonl")
        )
        self._hmac_key = hmac_key
        self.anchor_interval = anchor_interval

    def _sign(self, seq: int, entry_hash: str, run_id: str, timestamp: float) -> str:
        canonical = f"{seq}|{entry_hash}|{run_id}|{timestamp:.6f}".encode("utf-8")
        return _hmac.new(self._hmac_key, canonical, _hashlib.sha256).hexdigest()

    def write_anchor(
        self,
        seq: int,
        entry_hash: str,
        run_id: str = "default",
        timestamp: float | None = None,
    ) -> dict[str, _Any]:
        ts = round(float(timestamp if timestamp is not None else _time.time()), 6)
        record = {
            "seq": int(seq),
            "entry_hash": str(entry_hash),
            "run_id": str(run_id),
            "timestamp": ts,
            "hmac": self._sign(int(seq), str(entry_hash), str(run_id), ts),
        }
        if self.anchor_path is None:
            return {
                "seq": int(seq),
                "entry_hash": str(entry_hash),
                "run_id": str(run_id),
                "timestamp": ts,
                "hmac": "",
            }
        self.anchor_path.parent.mkdir(parents=True, exist_ok=True)
        with self.anchor_path.open("a", encoding="utf-8") as fh:
            fh.write(_json.dumps(record, separators=(",", ":")) + "\n")
            fh.flush()
            _os.fsync(fh.fileno())
        return record

    def maybe_anchor(
        self,
        seq: int,
        entry_hash: str,
        run_id: str = "default",
        timestamp: float | None = None,
    ) -> None:
        if seq > 0 and seq % self.anchor_interval == 0:
            self.write_anchor(
                seq=seq, entry_hash=entry_hash, run_id=run_id, timestamp=timestamp
            )

    def verify_latest(
        self, conn: _sqlite3.Connection, table_name: str = "journal"
    ) -> dict[str, _Any]:
        if self.anchor_path is None or not self.anchor_path.exists():
            return {
                "anchor_verified": True,
                "last_anchored_seq": None,
                "reason": "no_anchors_yet",
            }

        last_line = ""
        with self.anchor_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last_line = line.strip()

        if not last_line:
            return {
                "anchor_verified": True,
                "last_anchored_seq": None,
                "reason": "empty_anchor_file",
            }

        try:
            anchor = _json.loads(last_line)
            expected_sig = self._sign(
                int(anchor["seq"]),
                str(anchor["entry_hash"]),
                str(anchor["run_id"]),
                float(anchor["timestamp"]),
            )
        except (KeyError, ValueError, TypeError, _json.JSONDecodeError):
            return {
                "anchor_verified": False,
                "last_anchored_seq": None,
                "reason": "anchor_malformed",
            }

        if not _hmac.compare_digest(expected_sig, str(anchor.get("hmac", ""))):
            return {
                "anchor_verified": False,
                "last_anchored_seq": int(anchor["seq"]),
                "reason": "anchor_hmac_invalid",
            }

        row = conn.execute(
            f"SELECT entry_hash FROM {table_name} WHERE seq = ?", (int(anchor["seq"]),)
        ).fetchone()
        max_row = conn.execute(
            f"SELECT COALESCE(MAX(seq), 0) FROM {table_name}"
        ).fetchone()
        max_seq = int(max_row[0]) if max_row else 0

        if row is None or max_seq < int(anchor["seq"]):
            return {
                "anchor_verified": False,
                "last_anchored_seq": int(anchor["seq"]),
                "reason": "tail_truncation_detected",
            }

        if str(row[0]) != str(anchor["entry_hash"]):
            return {
                "anchor_verified": False,
                "last_anchored_seq": int(anchor["seq"]),
                "reason": "anchor_hash_mismatch",
            }

        return {
            "anchor_verified": True,
            "last_anchored_seq": int(anchor["seq"]),
            "reason": "ok",
        }
