from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class TokenError(Exception):
    """Base error for capability token failures, carrying agent_id when known."""

    def __init__(self, message: str, agent_id: str | None = None) -> None:
        self.agent_id = agent_id
        super().__init__(message)


class TokenForgedError(TokenError):
    """Raised when a token's format or HMAC signature is invalid."""


class TokenExpiredError(TokenError):
    """Raised when a valid token has passed its expiry timestamp."""


class TokenRevokedError(TokenError):
    """Raised when the token's agent has been revoked or terminated."""


class TokenReadOnlyError(TokenError):
    """Raised when a read-only agent attempts a mutating call."""


@dataclass(frozen=True)
class TokenPayload:
    agent_id: str
    scopes: tuple[str, ...]
    issued_at: float
    expires_at: float

    def allows(self, tool: str, resource: str = "") -> bool:
        """Return True if any scope pattern matches tool:resource-prefix."""
        for scope in self.scopes:
            if ":" not in scope:
                continue
            allowed_tool, pattern = scope.split(":", 1)
            if allowed_tool not in ("*", tool):
                continue
            if pattern == "*":
                return True
            if pattern.endswith("*"):
                if resource.startswith(pattern[:-1]):
                    return True
            elif resource == pattern:
                return True
        return False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


class TokenIssuer:
    """Mints and verifies HMAC-SHA256 tokens with optional SQLite containment state."""

    def __init__(
        self,
        secret_key: bytes | str,
        *,
        db_path: str | Path | None = None,
    ) -> None:
        if isinstance(secret_key, str):
            secret_key = secret_key.encode("utf-8")
        if not secret_key:
            raise ValueError("secret_key must not be empty")
        self._key = secret_key
        self._lock = threading.RLock()
        self._revoked: set[str] = set()
        self._read_only: set[str] = set()
        self._held: set[str] = set()
        self._db_path = str(db_path) if db_path is not None else None
        self._conn: sqlite3.Connection | None = None

        if self._db_path is not None:
            if self._db_path != ":memory:":
                Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(
                self._db_path,
                timeout=30.0,
                isolation_level=None,
                check_same_thread=False,
            )
            self._conn.row_factory = sqlite3.Row
            self._init_db()

    def _init_db(self) -> None:
        if self._conn is None:
            return
        with self._lock:
            if self._db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA synchronous=FULL;")
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS agent_containment (
                        agent_id TEXT PRIMARY KEY,
                        mode TEXT NOT NULL,
                        reason TEXT NOT NULL DEFAULT '',
                        updated_at REAL NOT NULL
                    );
                    """
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def mint(
        self,
        agent_id: str,
        scopes: list[str] | tuple[str, ...],
        ttl_seconds: float = 3600.0,
        now: float | None = None,
    ) -> str:
        issued = time.time() if now is None else now
        body: dict[str, Any] = {
            "agent_id": agent_id,
            "scopes": list(scopes),
            "issued_at": issued,
            "expires_at": issued + ttl_seconds,
        }
        raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        payload_b64 = _b64url_encode(raw)
        sig = self._sign(payload_b64)
        return f"{payload_b64}.{sig}"

    def set_containment_mode(
        self, agent_id: str, mode: str | None, reason: str = ""
    ) -> None:
        """Persist containment mode ('read-only' | 'hold' | 'terminate' | None)."""
        with self._lock:
            if self._conn is not None:
                self._conn.execute("BEGIN IMMEDIATE;")
                try:
                    if mode is None:
                        self._conn.execute(
                            "DELETE FROM agent_containment WHERE agent_id = ?;",
                            (agent_id,),
                        )
                    else:
                        self._conn.execute(
                            """
                            INSERT INTO agent_containment (agent_id, mode, reason, updated_at)
                            VALUES (?, ?, ?, ?)
                            ON CONFLICT(agent_id) DO UPDATE SET
                                mode = excluded.mode,
                                reason = excluded.reason,
                                updated_at = excluded.updated_at;
                            """,
                            (agent_id, mode, reason, time.time()),
                        )
                    self._conn.execute("COMMIT;")
                except Exception:
                    self._conn.execute("ROLLBACK;")
                    raise
                return

            self._revoked.discard(agent_id)
            self._read_only.discard(agent_id)
            self._held.discard(agent_id)
            if mode == "terminate":
                self._revoked.add(agent_id)
            elif mode == "read-only":
                self._read_only.add(agent_id)
            elif mode == "hold":
                self._held.add(agent_id)

    def get_containment_mode(self, agent_id: str) -> str | None:
        with self._lock:
            if self._conn is not None:
                row = self._conn.execute(
                    "SELECT mode FROM agent_containment WHERE agent_id = ?;",
                    (agent_id,),
                ).fetchone()
                return None if row is None else str(row["mode"])
            if agent_id in self._revoked:
                return "terminate"
            if agent_id in self._read_only:
                return "read-only"
            if agent_id in self._held:
                return "hold"
            return None

    def list_containment_modes(self) -> dict[str, str]:
        with self._lock:
            if self._conn is not None:
                rows = self._conn.execute(
                    "SELECT agent_id, mode FROM agent_containment ORDER BY agent_id ASC;"
                ).fetchall()
                return {str(r["agent_id"]): str(r["mode"]) for r in rows}
            modes: dict[str, str] = {}
            for a in self._held:
                modes[a] = "hold"
            for a in self._read_only:
                modes[a] = "read-only"
            for a in self._revoked:
                modes[a] = "terminate"
            return modes

    def revoke(self, agent_id: str, reason: str = "") -> None:
        self.set_containment_mode(agent_id, "terminate", reason=reason)

    def set_read_only(
        self, agent_id: str, read_only: bool = True, reason: str = ""
    ) -> None:
        if read_only:
            self.set_containment_mode(agent_id, "read-only", reason=reason)
        elif self.get_containment_mode(agent_id) == "read-only":
            self.set_containment_mode(agent_id, None)

    def set_held(self, agent_id: str, held: bool = True, reason: str = "") -> None:
        if held:
            self.set_containment_mode(agent_id, "hold", reason=reason)
        elif self.get_containment_mode(agent_id) == "hold":
            self.set_containment_mode(agent_id, None)

    def resume(self, agent_id: str) -> None:
        self.set_containment_mode(agent_id, None)

    def is_revoked(self, agent_id: str) -> bool:
        return self.get_containment_mode(agent_id) == "terminate"

    def is_read_only(self, agent_id: str) -> bool:
        return self.get_containment_mode(agent_id) == "read-only"

    def is_held(self, agent_id: str) -> bool:
        return self.get_containment_mode(agent_id) == "hold"

    def verify(
        self,
        token: str,
        *,
        is_write: bool = False,
        now: float | None = None,
    ) -> TokenPayload:
        if "." not in token:
            raise TokenForgedError("Malformed token: missing signature separator")

        payload_b64, sig = token.split(".", 1)
        expected_sig = self._sign(payload_b64)

        unverified_agent: str | None = None
        try:
            raw = _b64url_decode(payload_b64)
            data = json.loads(raw.decode("utf-8"))
            if isinstance(data, dict) and isinstance(data.get("agent_id"), str):
                unverified_agent = data["agent_id"]
        except Exception as exc:
            raise TokenForgedError("Malformed token payload") from exc

        if not hmac.compare_digest(sig, expected_sig):
            raise TokenForgedError(
                f"Invalid token signature for agent '{unverified_agent or 'unknown'}'",
                agent_id=unverified_agent,
            )

        if not isinstance(data, dict):
            raise TokenForgedError("Token payload must be a JSON object")

        try:
            agent_id = str(data["agent_id"])
            scopes = tuple(str(s) for s in data["scopes"])
            issued_at = float(data["issued_at"])
            expires_at = float(data["expires_at"])
        except (KeyError, TypeError, ValueError) as exc:
            raise TokenForgedError("Token missing required fields") from exc

        current_time = time.time() if now is None else now
        if current_time >= expires_at:
            raise TokenExpiredError(
                f"Token expired for agent '{agent_id}'",
                agent_id=agent_id,
            )

        mode = self.get_containment_mode(agent_id)
        if mode == "terminate":
            raise TokenRevokedError(
                f"Agent '{agent_id}' has been revoked",
                agent_id=agent_id,
            )

        if is_write and mode == "read-only":
            raise TokenReadOnlyError(
                f"Agent '{agent_id}' is restricted to read-only mode",
                agent_id=agent_id,
            )

        return TokenPayload(
            agent_id=agent_id,
            scopes=scopes,
            issued_at=issued_at,
            expires_at=expires_at,
        )

    def _sign(self, payload_b64: str) -> str:
        digest = hmac.new(
            self._key, payload_b64.encode("ascii"), hashlib.sha256
        ).digest()
        return _b64url_encode(digest)
