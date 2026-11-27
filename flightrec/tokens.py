from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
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
    """Mints and verifies HMAC-SHA256 scoped capability tokens."""

    def __init__(self, secret_key: bytes | str) -> None:
        if isinstance(secret_key, str):
            secret_key = secret_key.encode("utf-8")
        if not secret_key:
            raise ValueError("secret_key must not be empty")
        self._key = secret_key
        self._revoked: set[str] = set()
        self._read_only: set[str] = set()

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

    def revoke(self, agent_id: str) -> None:
        self._revoked.add(agent_id)

    def set_read_only(self, agent_id: str, read_only: bool = True) -> None:
        if read_only:
            self._read_only.add(agent_id)
        else:
            self._read_only.discard(agent_id)

    def resume(self, agent_id: str) -> None:
        self._revoked.discard(agent_id)
        self._read_only.discard(agent_id)

    def is_revoked(self, agent_id: str) -> bool:
        return agent_id in self._revoked

    def is_read_only(self, agent_id: str) -> bool:
        return agent_id in self._read_only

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

        if agent_id in self._revoked:
            raise TokenRevokedError(
                f"Agent '{agent_id}' has been revoked",
                agent_id=agent_id,
            )

        if is_write and agent_id in self._read_only:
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
