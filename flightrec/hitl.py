from __future__ import annotations

import copy
import hashlib
import hmac
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any


@dataclass
class PendingOutboxIntent:
    intent_id: str
    agent_id: str
    tool: str
    arguments: dict[str, Any]
    approval_token: str
    created_at: float
    status: str = "pending_approval"  # "pending_approval" | "approved" | "rejected_and_rolled_back" | "terminated"
    resolved_by: str | None = None
    resolved_at: float | None = None


class ApprovalGate:
    """Holds high-risk irreversible outbox actions until a signed operator decision arrives."""

    def __init__(self, hmac_key: bytes) -> None:
        self._hmac_key = hmac_key
        self._lock = threading.Lock()
        self._intents: dict[str, PendingOutboxIntent] = {}

    def _mint_token(self, intent_id: str, agent_id: str, tool: str) -> str:
        msg = f"{intent_id}:{agent_id}:{tool}".encode()
        return hmac.new(self._hmac_key, msg, hashlib.sha256).hexdigest()[:24]

    def hold_intent(
        self, agent_id: str, tool: str, arguments: dict[str, Any]
    ) -> PendingOutboxIntent:
        intent_id = f"intent-{uuid.uuid4().hex[:12]}"
        token = self._mint_token(intent_id, agent_id, tool)
        intent = PendingOutboxIntent(
            intent_id=intent_id,
            agent_id=agent_id,
            tool=tool,
            arguments=copy.deepcopy(arguments),
            approval_token=token,
            created_at=round(time.time(), 6),
        )
        with self._lock:
            self._intents[intent_id] = intent
        return intent

    def resolve_intent(
        self,
        intent_id: str,
        supplied_token: str,
        decision: str,
        operator: str = "human-operator",
    ) -> PendingOutboxIntent:
        valid_decisions = {
            "approve": "approved",
            "reject_and_rollback": "rejected_and_rolled_back",
            "terminate_agent": "terminated",
        }
        if decision not in valid_decisions:
            raise ValueError(f"Unsupported HITL decision: {decision}")

        with self._lock:
            intent = self._intents.get(intent_id)
            if intent is None:
                raise KeyError(f"Unknown intent_id: {intent_id}")
            if not hmac.compare_digest(supplied_token, intent.approval_token):
                raise PermissionError("Invalid HITL approval token")
            if intent.status != "pending_approval":
                raise RuntimeError(
                    f"Intent {intent_id} already resolved as {intent.status}"
                )

            intent.status = valid_decisions[decision]
            intent.resolved_by = operator
            intent.resolved_at = round(time.time(), 6)
            return intent

    def list_pending(self) -> list[PendingOutboxIntent]:
        with self._lock:
            return [i for i in self._intents.values() if i.status == "pending_approval"]


@dataclass
class PolicyRevision:
    version: int
    agent_id: str
    operator: str
    timestamp: float
    envelope: dict[str, Any] = field(default_factory=dict)


class LiveEnvelopeRegistry:
    """Thread-safe live policy hot-reload store with immutable revision history."""

    def __init__(self, initial: dict[str, dict[str, Any]] | None = None) -> None:
        self._lock = threading.Lock()
        self._active: dict[str, dict[str, Any]] = copy.deepcopy(initial or {})
        self._history: list[PolicyRevision] = []
        for idx, (agent_id, env) in enumerate(self._active.items(), 1):
            self._history.append(
                PolicyRevision(
                    version=idx,
                    agent_id=agent_id,
                    operator="system-boot",
                    timestamp=time.time(),
                    envelope=copy.deepcopy(env),
                )
            )

    def get_envelope(self, agent_id: str) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._active.get(agent_id, {}))

    def hot_reload(
        self, agent_id: str, new_envelope: dict[str, Any], operator: str = "operator"
    ) -> PolicyRevision:
        with self._lock:
            self._active[agent_id] = copy.deepcopy(new_envelope)
            rev = PolicyRevision(
                version=len(self._history) + 1,
                agent_id=agent_id,
                operator=operator,
                timestamp=round(time.time(), 6),
                envelope=copy.deepcopy(new_envelope),
            )
            self._history.append(rev)
            return rev

    def revisions(self, agent_id: str | None = None) -> list[PolicyRevision]:
        with self._lock:
            if agent_id is None:
                return list(self._history)
            return [r for r in self._history if r.agent_id == agent_id]
