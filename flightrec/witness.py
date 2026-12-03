from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.request
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


def compute_merkle_root(hashes: list[str]) -> str:
    """Compute a binary SHA-256 Merkle root over an ordered list of hex digests."""
    if not hashes:
        return "0" * 64
    layer = list(hashes)
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])
        next_layer: list[str] = []
        for idx in range(0, len(layer), 2):
            combined = f"{layer[idx]}:{layer[idx + 1]}".encode()
            next_layer.append(hashlib.sha256(combined).hexdigest())
        layer = next_layer
    return layer[0]


@dataclass(frozen=True)
class ContainmentEvent:
    event_type: str  # "quarantine" | "rollback" | "anchor_mismatch" | "hitl_hold"
    agent_id: str
    severity: str
    details: dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=lambda: round(time.time(), 6))

    def to_otel_span(self) -> dict[str, Any]:
        return {
            "name": f"flightrec.{self.event_type}",
            "timestamp": self.timestamp,
            "attributes": {
                "flightrec.agent_id": self.agent_id,
                "flightrec.severity": self.severity,
                **{f"flightrec.{k}": str(v) for k, v in self.details.items()},
            },
        }


class ExternalWitnessPublisher:
    """Publishes signed Merkle witness checkpoints and streams SIEM/OTel containment events."""

    def __init__(
        self,
        witness_path: str | Path,
        hmac_key: bytes,
        sink: Callable[[dict[str, Any]], None] | None = None,
        webhook_url: str | None = None,
    ) -> None:
        self.witness_path = Path(witness_path)
        self._hmac_key = hmac_key
        self._sink = sink
        self._webhook_url = webhook_url or os.getenv("FLIGHTREC_SIEM_WEBHOOK_URL")

    def publish_merkle_witness(
        self, anchor_path: str | Path, run_id: str = "default"
    ) -> dict[str, Any]:
        p = Path(anchor_path)
        anchors: list[dict[str, Any]] = []
        if p.exists():
            for line in p.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    anchors.append(json.loads(line))

        hashes = [str(a["entry_hash"]) for a in anchors]
        merkle_root = compute_merkle_root(hashes)
        max_seq = int(anchors[-1]["seq"]) if anchors else 0
        ts = round(time.time(), 6)
        canonical = f"{run_id}|{len(anchors)}|{max_seq}|{merkle_root}|{ts:.6f}".encode()
        sig = hmac.new(self._hmac_key, canonical, hashlib.sha256).hexdigest()

        receipt = {
            "run_id": run_id,
            "anchor_count": len(anchors),
            "max_seq": max_seq,
            "merkle_root": merkle_root,
            "timestamp": ts,
            "hmac": sig,
        }
        self.witness_path.parent.mkdir(parents=True, exist_ok=True)
        with self.witness_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(receipt, separators=(",", ":")) + "\n")
        return receipt

    def emit_event(self, event: ContainmentEvent) -> dict[str, Any]:
        payload = {"event": asdict(event), "otel_span": event.to_otel_span()}
        if self._sink is not None:
            self._sink(payload)
        elif self._webhook_url:
            req = urllib.request.Request(
                self._webhook_url,
                data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3.0):
                pass
        return payload
