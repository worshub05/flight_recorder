from __future__ import annotations

import hmac
import os
import secrets
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse


def parse_or_mint_traceparent(header_value: str | None) -> str:
    """Validate an incoming W3C traceparent header or mint a fresh 00-trace-span-01 ID."""
    if header_value:
        parts = header_value.strip().split("-")
        if (
            len(parts) == 4
            and len(parts[0]) == 2
            and len(parts[1]) == 32
            and len(parts[2]) == 16
        ):
            return header_value.strip()
    trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    return f"00-{trace_id}-{span_id}-01"


@dataclass(frozen=True)
class SecurityPolicy:
    auth_mode: str = "open"  # "open" | "bearer"
    bearer_token: str | None = None
    strict_origin: bool = False
    allowed_origins: tuple[str, ...] = (
        "http://localhost",
        "http://127.0.0.1",
        "https://flight-recorder-worshub05.fly.dev",
    )
    resource_url: str = "https://flight-recorder-worshub05.fly.dev/mcp"

    @classmethod
    def from_env(cls) -> SecurityPolicy:
        raw_origins = os.getenv("FLIGHTREC_ALLOWED_ORIGINS", "")
        origins = (
            tuple(o.strip().rstrip("/") for o in raw_origins.split(",") if o.strip())
            if raw_origins.strip()
            else cls.allowed_origins
        )
        return cls(
            auth_mode=os.getenv("FLIGHTREC_AUTH_MODE", "open").strip().lower(),
            bearer_token=os.getenv("FLIGHTREC_API_TOKEN"),
            strict_origin=os.getenv("FLIGHTREC_STRICT_ORIGIN", "0").strip()
            in {"1", "true", "yes"},
            allowed_origins=origins,
            resource_url=os.getenv("FLIGHTREC_RESOURCE_URL", cls.resource_url).strip(),
        )

    def is_origin_allowed(self, origin: str | None) -> bool:
        if not self.strict_origin or not origin:
            return True
        normalized = origin.strip().rstrip("/")
        parsed = urlparse(normalized)
        host_origin = (
            f"{parsed.scheme}://{parsed.hostname}"
            if parsed.scheme and parsed.hostname
            else normalized
        )
        return normalized in self.allowed_origins or host_origin in self.allowed_origins

    def is_authorized(self, authorization_header: str | None) -> bool:
        if self.auth_mode == "open":
            return True
        if not self.bearer_token or not authorization_header:
            return False
        prefix = "Bearer "
        if not authorization_header.startswith(prefix):
            return False
        supplied = authorization_header[len(prefix) :].strip()
        return hmac.compare_digest(supplied.encode(), self.bearer_token.encode())

    def protected_resource_metadata(self) -> dict[str, Any]:
        """RFC 9728 OAuth Protected Resource Metadata document for MCP clients."""
        return {
            "resource": self.resource_url,
            "bearer_methods_supported": ["header"],
            "scopes_supported": [
                "flightrec:read",
                "flightrec:contain",
                "flightrec:rollback",
            ],
            "auth_mode": self.auth_mode,
        }
