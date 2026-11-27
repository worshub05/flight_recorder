from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class StateRecord:
    key: str
    value: Any
    version: int
    deleted: bool
    updated_at: float


@dataclass(frozen=True)
class SnapshotRecord:
    snapshot_ref: str
    key: str
    existed: bool
    value: Any
    pre_version: int
    created_at: float


@dataclass(frozen=True)
class OutboxItem:
    id: int
    agent_id: str
    tool: str
    resource: str
    payload: dict[str, Any]
    suggested_correction: str
    created_at: float


class StateStore:
    """SQLite-backed versioned key-value store with tombstones, snapshots, and outbox."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self.db_path,
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA synchronous=FULL;")
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS kv_state (
                        key TEXT PRIMARY KEY,
                        value_json TEXT,
                        version INTEGER NOT NULL,
                        deleted INTEGER NOT NULL DEFAULT 0,
                        updated_at REAL NOT NULL
                    );
                    """
                )
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS snapshots (
                        snapshot_ref TEXT PRIMARY KEY,
                        key TEXT NOT NULL,
                        existed INTEGER NOT NULL,
                        value_json TEXT,
                        pre_version INTEGER NOT NULL,
                        created_at REAL NOT NULL
                    );
                    """
                )
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS outbox (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        agent_id TEXT NOT NULL,
                        tool TEXT NOT NULL,
                        resource TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        suggested_correction TEXT NOT NULL,
                        created_at REAL NOT NULL
                    );
                    """
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get(self, key: str, default: Any = None) -> Any:
        rec = self.get_record(key)
        if rec is None or rec.deleted:
            return default
        return rec.value

    def exists(self, key: str) -> bool:
        rec = self.get_record(key)
        return rec is not None and not rec.deleted

    def get_version(self, key: str) -> int:
        """Return the current version of key (including tombstone deletes), or 0 if unseen."""
        rec = self.get_record(key)
        return 0 if rec is None else rec.version

    def get_record(self, key: str) -> StateRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM kv_state WHERE key = ?;", (key,)
            ).fetchone()
        if row is None:
            return None
        deleted = bool(row["deleted"])
        value = (
            None
            if deleted or row["value_json"] is None
            else json.loads(row["value_json"])
        )
        return StateRecord(
            key=str(row["key"]),
            value=value,
            version=int(row["version"]),
            deleted=deleted,
            updated_at=float(row["updated_at"]),
        )

    def set(self, key: str, value: Any) -> int:
        """Write a value and increment the key's version counter."""
        now = time.time()
        encoded = json.dumps(value, sort_keys=True)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                row = self._conn.execute(
                    "SELECT version FROM kv_state WHERE key = ?;", (key,)
                ).fetchone()
                next_version = 1 if row is None else int(row["version"]) + 1
                self._conn.execute(
                    """
                    INSERT INTO kv_state (key, value_json, version, deleted, updated_at)
                    VALUES (?, ?, ?, 0, ?)
                    ON CONFLICT(key) DO UPDATE SET
                        value_json = excluded.value_json,
                        version = excluded.version,
                        deleted = 0,
                        updated_at = excluded.updated_at;
                    """,
                    (key, encoded, next_version, now),
                )
                self._conn.execute("COMMIT;")
                return next_version
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def delete(self, key: str) -> int:
        """Tombstone-delete an active key while incrementing its version counter."""
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                row = self._conn.execute(
                    "SELECT version, deleted FROM kv_state WHERE key = ?;", (key,)
                ).fetchone()
                if row is None or bool(row["deleted"]):
                    raise KeyError(f"Resource not found: {key}")
                next_version = int(row["version"]) + 1
                self._conn.execute(
                    """
                    UPDATE kv_state
                    SET value_json = NULL, version = ?, deleted = 1, updated_at = ?
                    WHERE key = ?;
                    """,
                    (next_version, now, key),
                )
                self._conn.execute("COMMIT;")
                return next_version
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def keys(self, prefix: str = "") -> list[str]:
        """Return sorted active (non-deleted) keys matching prefix."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT key FROM kv_state WHERE deleted = 0 ORDER BY key ASC;"
            ).fetchall()
        all_keys = [str(r["key"]) for r in rows]
        if not prefix:
            return all_keys
        return [k for k in all_keys if k.startswith(prefix)]

    def dump(self) -> dict[str, Any]:
        """Return a dictionary of all active keys and their current values."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT key, value_json FROM kv_state WHERE deleted = 0 ORDER BY key ASC;"
            ).fetchall()
        return {
            str(r["key"]): json.loads(r["value_json"])
            for r in rows
            if r["value_json"] is not None
        }

    def capture_snapshot(self, key: str) -> str:
        """Save a copy-on-write snapshot of a single key's pre-call state."""
        snapshot_ref = f"snap-{uuid.uuid4().hex[:12]}"
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                row = self._conn.execute(
                    "SELECT value_json, version, deleted FROM kv_state WHERE key = ?;",
                    (key,),
                ).fetchone()
                if row is None or bool(row["deleted"]):
                    existed = 0
                    value_json = None
                    pre_version = 0 if row is None else int(row["version"])
                else:
                    existed = 1
                    value_json = str(row["value_json"])
                    pre_version = int(row["version"])

                self._conn.execute(
                    """
                    INSERT INTO snapshots (
                        snapshot_ref, key, existed, value_json, pre_version, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?);
                    """,
                    (snapshot_ref, key, existed, value_json, pre_version, now),
                )
                self._conn.execute("COMMIT;")
                return snapshot_ref
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def get_snapshot(self, snapshot_ref: str) -> SnapshotRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM snapshots WHERE snapshot_ref = ?;", (snapshot_ref,)
            ).fetchone()
        if row is None:
            return None
        existed = bool(row["existed"])
        value = (
            None
            if not existed or row["value_json"] is None
            else json.loads(row["value_json"])
        )
        return SnapshotRecord(
            snapshot_ref=str(row["snapshot_ref"]),
            key=str(row["key"]),
            existed=existed,
            value=value,
            pre_version=int(row["pre_version"]),
            created_at=float(row["created_at"]),
        )

    def restore_snapshot(self, key: str, snapshot_ref: str) -> int:
        """Restore a single key to its captured snapshot state (or remove it if new)."""
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                snap = self._conn.execute(
                    "SELECT * FROM snapshots WHERE snapshot_ref = ?;",
                    (snapshot_ref,),
                ).fetchone()
                if snap is None:
                    raise KeyError(f"Unknown snapshot_ref: {snapshot_ref}")
                if str(snap["key"]) != key:
                    raise ValueError(
                        f"Snapshot {snapshot_ref} belongs to '{snap['key']}', not '{key}'"
                    )

                cur = self._conn.execute(
                    "SELECT version FROM kv_state WHERE key = ?;", (key,)
                ).fetchone()
                next_version = 1 if cur is None else int(cur["version"]) + 1

                if bool(snap["existed"]):
                    self._conn.execute(
                        """
                        INSERT INTO kv_state (key, value_json, version, deleted, updated_at)
                        VALUES (?, ?, ?, 0, ?)
                        ON CONFLICT(key) DO UPDATE SET
                            value_json = excluded.value_json,
                            version = excluded.version,
                            deleted = 0,
                            updated_at = excluded.updated_at;
                        """,
                        (key, snap["value_json"], next_version, now),
                    )
                else:
                    self._conn.execute(
                        """
                        INSERT INTO kv_state (key, value_json, version, deleted, updated_at)
                        VALUES (?, NULL, ?, 1, ?)
                        ON CONFLICT(key) DO UPDATE SET
                            value_json = NULL,
                            version = excluded.version,
                            deleted = 1,
                            updated_at = excluded.updated_at;
                        """,
                        (key, next_version, now),
                    )
                self._conn.execute("COMMIT;")
                return next_version
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def record_outbox(
        self,
        *,
        agent_id: str,
        tool: str,
        resource: str,
        payload: dict[str, Any],
        suggested_correction: str,
    ) -> OutboxItem:
        """Record an irreversible side effect that cannot be undone by rollback."""
        now = time.time()
        encoded = json.dumps(payload, sort_keys=True)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                cursor = self._conn.execute(
                    """
                    INSERT INTO outbox (
                        agent_id, tool, resource, payload_json, suggested_correction, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?);
                    """,
                    (agent_id, tool, resource, encoded, suggested_correction, now),
                )
                row_id = int(cursor.lastrowid or 0)
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

        return OutboxItem(
            id=row_id,
            agent_id=agent_id,
            tool=tool,
            resource=resource,
            payload=dict(payload),
            suggested_correction=suggested_correction,
            created_at=now,
        )

    def list_outbox(self, agent_id: str | None = None) -> list[OutboxItem]:
        with self._lock:
            if agent_id is None:
                rows = self._conn.execute(
                    "SELECT * FROM outbox ORDER BY id ASC;"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM outbox WHERE agent_id = ? ORDER BY id ASC;",
                    (agent_id,),
                ).fetchall()
        return [
            OutboxItem(
                id=int(r["id"]),
                agent_id=str(r["agent_id"]),
                tool=str(r["tool"]),
                resource=str(r["resource"]),
                payload=json.loads(r["payload_json"]),
                suggested_correction=str(r["suggested_correction"]),
                created_at=float(r["created_at"]),
            )
            for r in rows
        ]
