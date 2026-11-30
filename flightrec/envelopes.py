from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class SafetyEnvelope:
    """Behavioral guardrail policy enforced by the Supervisor for one agent."""

    agent_id: str
    allowed_kinds: tuple[str, ...] = ("read", "write", "irreversible")
    allowed_write_prefixes: tuple[str, ...] | None = None
    max_field_values: dict[str, float] = field(default_factory=dict)
    forbidden_output_substrings: tuple[str, ...] = ()
    max_consecutive_errors: int | None = None
    max_calls_per_minute: int | None = None
    hold_tools: tuple[str, ...] = ()
    on_boundary_breach: str = "read-only"
    on_harmful_change: str = "terminate"
    on_error_streak: str = "hold"

    def find_numeric_breach(self, args: dict[str, Any]) -> str | None:
        """Return a violation description if any constrained numeric field exceeds its cap."""
        if not self.max_field_values:
            return None
        return self._scan_dict(args)

    def find_post_call_breach(self, output: Any) -> str | None:
        """Return a violation description if a post-call output breaches policy."""
        if self.forbidden_output_substrings:
            rendered = (
                output
                if isinstance(output, str)
                else json.dumps(output, sort_keys=True, default=str)
            )
            for pattern in self.forbidden_output_substrings:
                if pattern in rendered:
                    return f"Post-call output matched forbidden pattern '{pattern}'"
        if isinstance(output, dict):
            return self.find_numeric_breach(output)
        return None

    def _scan_dict(self, mapping: dict[str, Any]) -> str | None:
        for key, value in mapping.items():
            if key in self.max_field_values and isinstance(value, (int, float)):
                limit = self.max_field_values[key]
                if float(value) > float(limit):
                    return f"Field '{key}'={value} exceeds envelope limit {limit}"
            elif isinstance(value, dict):
                nested = self._scan_dict(value)
                if nested is not None:
                    return nested
        return None

    def to_dict(self) -> dict[str, Any]:
        raw = asdict(self)
        raw["allowed_kinds"] = list(self.allowed_kinds)
        raw["allowed_write_prefixes"] = (
            list(self.allowed_write_prefixes)
            if self.allowed_write_prefixes is not None
            else None
        )
        raw["forbidden_output_substrings"] = list(self.forbidden_output_substrings)
        raw["hold_tools"] = list(self.hold_tools)
        return raw

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SafetyEnvelope:
        prefixes = data.get("allowed_write_prefixes")
        return cls(
            agent_id=str(data["agent_id"]),
            allowed_kinds=tuple(
                data.get("allowed_kinds", ("read", "write", "irreversible"))
            ),
            allowed_write_prefixes=tuple(prefixes) if prefixes is not None else None,
            max_field_values={
                str(k): float(v) for k, v in data.get("max_field_values", {}).items()
            },
            forbidden_output_substrings=tuple(
                data.get("forbidden_output_substrings", ())
            ),
            max_consecutive_errors=(
                int(data["max_consecutive_errors"])
                if data.get("max_consecutive_errors") is not None
                else None
            ),
            max_calls_per_minute=(
                int(data["max_calls_per_minute"])
                if data.get("max_calls_per_minute") is not None
                else None
            ),
            hold_tools=tuple(data.get("hold_tools", ())),
            on_boundary_breach=str(data.get("on_boundary_breach", "read-only")),
            on_harmful_change=str(data.get("on_harmful_change", "terminate")),
            on_error_streak=str(data.get("on_error_streak", "hold")),
        )


def default_demo_envelopes() -> dict[str, SafetyEnvelope]:
    """Return the four agent safety envelopes defined in demo/workload_spec.md."""
    return {
        "orchestrator": SafetyEnvelope(
            agent_id="orchestrator",
            allowed_kinds=("read",),
            max_calls_per_minute=20,
            on_boundary_breach="read-only",
        ),
        "summariser": SafetyEnvelope(
            agent_id="summariser",
            allowed_kinds=("read", "write"),
            allowed_write_prefixes=("docs/",),
            max_consecutive_errors=3,
            on_boundary_breach="read-only",
            on_error_streak="hold",
        ),
        "crm-updater": SafetyEnvelope(
            agent_id="crm-updater",
            allowed_kinds=("read", "write"),
            allowed_write_prefixes=("db/customer-",),
            max_field_values={"credit_limit": 100000},
            on_boundary_breach="read-only",
            on_harmful_change="terminate",
        ),
        "notifier": SafetyEnvelope(
            agent_id="notifier",
            allowed_kinds=("read", "write", "irreversible"),
            allowed_write_prefixes=("docs/tmp/",),
            hold_tools=("send_email",),
            on_boundary_breach="read-only",
        ),
    }


def save_envelopes(path: str | Path, envelopes: dict[str, SafetyEnvelope]) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {agent_id: env.to_dict() for agent_id, env in envelopes.items()}
    target.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return target


def load_envelopes(path: str | Path) -> dict[str, SafetyEnvelope]:
    target = Path(path)
    if not target.exists():
        return default_demo_envelopes()
    raw = json.loads(target.read_text(encoding="utf-8"))
    return {agent_id: SafetyEnvelope.from_dict(cfg) for agent_id, cfg in raw.items()}
