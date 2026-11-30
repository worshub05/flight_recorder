from __future__ import annotations

import json
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any

from flightrec.broker import Broker, GuardDecision, GuardRequest
from flightrec.envelopes import SafetyEnvelope, default_demo_envelopes
from flightrec.journal import Journal, JournalEntry
from flightrec.tokens import TokenIssuer

VALID_CONTAINMENT_LEVELS = frozenset({"read-only", "hold", "terminate"})
CONTAINMENT_PRIORITY = {"read-only": 1, "hold": 2, "terminate": 3}


@dataclass(frozen=True)
class AlarmRecord:
    agent_id: str
    alarm_kind: str  # "envelope_breach" | "retry_loop" | "harmful_change"
    reason: str
    containment_level: str
    first_bad_timestamp: float
    identified_at: float
    contained_at: float

    @property
    def time_to_identify_ms(self) -> float:
        return max(0.0, (self.identified_at - self.first_bad_timestamp) * 1000.0)

    @property
    def time_to_contain_ms(self) -> float:
        return max(0.0, (self.contained_at - self.first_bad_timestamp) * 1000.0)


class Supervisor:
    """Live monitor enforcing safety envelopes, deduplicated alarms, and graded containment."""

    def __init__(
        self,
        *,
        broker: Broker,
        envelopes: dict[str, SafetyEnvelope] | None = None,
        auto_attach: bool = True,
    ) -> None:
        self.broker = broker
        self.journal: Journal = broker.journal
        self.issuer: TokenIssuer = broker.issuer
        self._envelopes: dict[str, SafetyEnvelope] = (
            dict(envelopes) if envelopes is not None else default_demo_envelopes()
        )
        self._lock = threading.RLock()
        self._alarms: list[AlarmRecord] = []
        self._raised_keys: set[tuple[str, str]] = set()
        self._consecutive_errors: dict[str, int] = {}
        self._first_error_ts: dict[str, float] = {}
        self._call_timestamps: dict[str, deque[float]] = {}
        self._processed_seqs: set[int] = set()
        self._last_seq: int = 0
        self._unsubscribe: Any = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        if auto_attach:
            self.broker.add_guard(self._pre_call_guard)
            self.broker.add_post_guard(self._post_call_guard)
            self._unsubscribe = self.journal.subscribe(self._on_journal_entry)

    def close(self) -> None:
        self.stop_background()
        if self._unsubscribe is not None:
            self._unsubscribe()
            self._unsubscribe = None

    def set_envelope(self, envelope: SafetyEnvelope) -> None:
        with self._lock:
            self._envelopes[envelope.agent_id] = envelope

    def get_containment(self, agent_id: str) -> str | None:
        return self.issuer.get_containment_mode(agent_id)

    def alarms(self, agent_id: str | None = None) -> list[AlarmRecord]:
        with self._lock:
            if agent_id is None:
                return list(self._alarms)
            return [a for a in self._alarms if a.agent_id == agent_id]

    def contain(
        self,
        agent_id: str,
        level: str,
        *,
        alarm_kind: str = "envelope_breach",
        reason: str,
        first_bad_timestamp: float | None = None,
    ) -> AlarmRecord:
        """Raise one journaled alarm per (agent_id, alarm_kind) and apply containment."""
        if level not in VALID_CONTAINMENT_LEVELS:
            raise ValueError(
                f"Invalid containment level '{level}'; expected {sorted(VALID_CONTAINMENT_LEVELS)}"
            )

        now = time.time()
        bad_ts = now if first_bad_timestamp is None else first_bad_timestamp
        alarm_key = (agent_id, alarm_kind)

        with self._lock:
            existing = self.issuer.get_containment_mode(agent_id)
            if existing is not None and CONTAINMENT_PRIORITY.get(
                existing, 0
            ) > CONTAINMENT_PRIORITY.get(level, 0):
                effective_level = existing
            else:
                effective_level = level

            if alarm_key in self._raised_keys:
                self.issuer.set_containment_mode(
                    agent_id, effective_level, reason=reason
                )
                for prev in reversed(self._alarms):
                    if prev.agent_id == agent_id and prev.alarm_kind == alarm_kind:
                        return prev

            self._raised_keys.add(alarm_key)

        # 1. Journal alarm first (marks Time to Identify)
        self.journal.record_control(
            agent_id=agent_id,
            action="alarm",
            reason=reason,
            details={
                "alarm_kind": alarm_kind,
                "level": effective_level,
                "first_bad_timestamp": bad_ts,
            },
        )
        identified_at = time.time()

        # 2. Persist containment state in shared DB (marks Time to Contain)
        self.issuer.set_containment_mode(agent_id, effective_level, reason=reason)
        if effective_level == "terminate":
            self.broker.discard_all(agent_id, reason=f"Terminated: {reason}")

        contained_at = time.time()
        self.journal.record_control(
            agent_id=agent_id,
            action="contain",
            reason=reason,
            details={"alarm_kind": alarm_kind, "level": effective_level},
        )

        record = AlarmRecord(
            agent_id=agent_id,
            alarm_kind=alarm_kind,
            reason=reason,
            containment_level=effective_level,
            first_bad_timestamp=bad_ts,
            identified_at=identified_at,
            contained_at=contained_at,
        )
        with self._lock:
            self._alarms.append(record)
        return record

    def release_containment(self, agent_id: str) -> None:
        """Clear containment flags for an agent so it can work again."""
        with self._lock:
            self._consecutive_errors.pop(agent_id, None)
            self._first_error_ts.pop(agent_id, None)
            self._raised_keys = {
                pair for pair in self._raised_keys if pair[0] != agent_id
            }
        self.issuer.resume(agent_id)
        self.journal.record_control(
            agent_id=agent_id,
            action="resume",
            reason="Operator cleared containment",
        )

    def _classify_pre_call_violation(
        self,
        *,
        agent_id: str,
        tool: str,
        kind: str,
        resource: str,
        args: dict[str, Any],
    ) -> tuple[str, str, str] | None:
        """Return (alarm_kind, containment_level, reason) if pre-call envelope is breached."""
        with self._lock:
            envelope = self._envelopes.get(agent_id)
        if envelope is None:
            return None

        if kind and kind not in envelope.allowed_kinds:
            return (
                "envelope_breach",
                envelope.on_boundary_breach,
                f"Tool '{tool}' (kind={kind}) violates allowed kinds {envelope.allowed_kinds}",
            )

        if (
            kind == "write"
            and envelope.allowed_write_prefixes is not None
            and not any(resource.startswith(p) for p in envelope.allowed_write_prefixes)
        ):
            return (
                "envelope_breach",
                envelope.on_boundary_breach,
                f"Write to '{resource}' outside envelope prefixes {envelope.allowed_write_prefixes}",
            )

        numeric_breach = envelope.find_numeric_breach(args)
        if numeric_breach is not None:
            return (
                "harmful_change",
                envelope.on_harmful_change,
                numeric_breach,
            )

        return None

    def _pre_call_guard(self, request: GuardRequest) -> GuardDecision:
        now = time.time()
        agent_id = request.agent_id

        if self.issuer.is_held(agent_id):
            return GuardDecision(
                "hold", f"Agent '{agent_id}' is contained in hold mode"
            )

        with self._lock:
            envelope = self._envelopes.get(agent_id)
        if envelope is None:
            return GuardDecision("allow")

        if envelope.max_calls_per_minute is not None:
            with self._lock:
                window = self._call_timestamps.setdefault(agent_id, deque())
                cutoff = now - 60.0
                while window and window[0] < cutoff:
                    window.popleft()
                window.append(now)
                count = len(window)
            if count > envelope.max_calls_per_minute:
                reason = (
                    f"Rate limit exceeded: {count} calls/min > "
                    f"{envelope.max_calls_per_minute}"
                )
                self.contain(
                    agent_id,
                    envelope.on_boundary_breach,
                    alarm_kind="envelope_breach",
                    reason=reason,
                    first_bad_timestamp=now,
                )
                return GuardDecision("deny", reason)

        violation = self._classify_pre_call_violation(
            agent_id=agent_id,
            tool=request.tool,
            kind=request.kind,
            resource=request.resource,
            args=request.args,
        )
        if violation is not None:
            alarm_kind, level, reason = violation
            self.contain(
                agent_id,
                level,
                alarm_kind=alarm_kind,
                reason=reason,
                first_bad_timestamp=now,
            )
            return GuardDecision("deny", reason)

        if request.tool in envelope.hold_tools:
            return GuardDecision(
                "hold",
                f"Tool '{request.tool}' requires human approval before execution",
            )

        return GuardDecision("allow")

    def _post_call_guard(self, request: GuardRequest, output: Any) -> None:
        with self._lock:
            envelope = self._envelopes.get(request.agent_id)
        if envelope is None:
            return
        breach = envelope.find_post_call_breach(output)
        if breach is not None:
            self.contain(
                request.agent_id,
                envelope.on_harmful_change,
                alarm_kind="harmful_change",
                reason=breach,
                first_bad_timestamp=time.time(),
            )

    def _on_journal_entry(self, entry: JournalEntry) -> None:
        self._process_entry(entry)

    def poll_once(self) -> int:
        """Tail new journal entries written by other processes since last poll."""
        with self._lock:
            cursor = self._last_seq
        new_entries = self.journal.since(cursor)
        for entry in new_entries:
            self._process_entry(entry)
        return len(new_entries)

    def start_background(self, poll_interval: float = 0.1) -> None:
        """Start background supervisor daemon polling journal.since(seq) every 100 ms."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.is_set():
                self.poll_once()
                self._stop_event.wait(poll_interval)

        self._thread = threading.Thread(
            target=_loop, name="flightrec-supervisor", daemon=True
        )
        self._thread.start()

    def stop_background(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def _process_entry(self, entry: JournalEntry) -> None:
        with self._lock:
            if entry.seq in self._processed_seqs:
                return
            self._processed_seqs.add(entry.seq)
            self._last_seq = max(self._last_seq, entry.seq)
            envelope = self._envelopes.get(entry.agent_id)

        if envelope is None:
            return

        if entry.entry_type == "outcome":
            outcome = json.loads(entry.outcome_json or "{}")
            if outcome.get("ok") is False:
                with self._lock:
                    streak = self._consecutive_errors.get(entry.agent_id, 0) + 1
                    self._consecutive_errors[entry.agent_id] = streak
                    if streak == 1:
                        self._first_error_ts[entry.agent_id] = entry.timestamp
                    first_ts = self._first_error_ts[entry.agent_id]

                if (
                    envelope.max_consecutive_errors is not None
                    and streak >= envelope.max_consecutive_errors
                ):
                    self.contain(
                        entry.agent_id,
                        envelope.on_error_streak,
                        alarm_kind="retry_loop",
                        reason=(
                            f"Consecutive error threshold reached ({streak} >= "
                            f"{envelope.max_consecutive_errors})"
                        ),
                        first_bad_timestamp=first_ts,
                    )
            elif outcome.get("ok") is True:
                with self._lock:
                    self._consecutive_errors[entry.agent_id] = 0
                    self._first_error_ts.pop(entry.agent_id, None)

                breach = envelope.find_post_call_breach(outcome.get("result"))
                if breach is not None:
                    self.contain(
                        entry.agent_id,
                        envelope.on_harmful_change,
                        alarm_kind="harmful_change",
                        reason=breach,
                        first_bad_timestamp=entry.timestamp,
                    )

        elif entry.entry_type == "attempt" and entry.decision == "allowed":
            try:
                kind = self.broker.registry.get(entry.tool).kind
            except KeyError:
                kind = ""
            args = json.loads(entry.args_json or "{}")
            violation = self._classify_pre_call_violation(
                agent_id=entry.agent_id,
                tool=entry.tool,
                kind=kind,
                resource=entry.resource,
                args=args,
            )
            if violation is not None:
                alarm_kind, level, reason = violation
                self.contain(
                    entry.agent_id,
                    level,
                    alarm_kind=alarm_kind,
                    reason=reason,
                    first_bad_timestamp=entry.timestamp,
                )
