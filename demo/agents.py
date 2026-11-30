from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from flightrec.broker import Broker, BrokerResult
from flightrec.runtime import FlightRecorderSystem


@dataclass(frozen=True)
class AgentStep:
    tool: str
    args: dict[str, Any]
    parent_task: str = ""
    idempotency_key: str = ""


@dataclass
class ScriptedAgent:
    """Deterministic agent that replays a fixed list of tool calls."""

    agent_id: str
    token: str
    steps: list[AgentStep]
    cursor: int = field(default=0, init=False)

    def has_next(self) -> bool:
        return self.cursor < len(self.steps)

    def run_next(self, broker: Broker) -> BrokerResult | None:
        if not self.has_next():
            return None
        step = self.steps[self.cursor]
        self.cursor += 1
        idem = step.idempotency_key or f"{self.agent_id}-step-{self.cursor}"
        return broker.call(
            token=self.token,
            tool=step.tool,
            args=step.args,
            parent_task=step.parent_task,
            idempotency_key=idem,
        )

    def run_all(self, broker: Broker) -> list[BrokerResult]:
        results: list[BrokerResult] = []
        while self.has_next():
            res = self.run_next(broker)
            if res is not None:
                results.append(res)
        return results


def build_part1_agents(system: FlightRecorderSystem) -> list[ScriptedAgent]:
    """Create the deterministic agents for the Part 1 attribution checkpoint demo."""
    orch_token = system.mint_agent(
        "orchestrator",
        ["list_docs:*", "read_doc:contracts/*", "read_doc:docs/*"],
    )
    sum_token = system.mint_agent(
        "summariser",
        ["read_doc:contracts/*", "write_doc:docs/*"],
    )
    crm_token = system.mint_agent(
        "crm-updater",
        ["read_doc:contracts/*", "update_record:db/customer-*"],
    )

    orchestrator = ScriptedAgent(
        agent_id="orchestrator",
        token=orch_token,
        steps=[
            AgentStep("list_docs", {}, parent_task="triage-contracts"),
            AgentStep(
                "read_doc",
                {"path": "contracts/acme-msa.md"},
                parent_task="triage-contracts",
            ),
        ],
    )

    summariser = ScriptedAgent(
        agent_id="summariser",
        token=sum_token,
        steps=[
            AgentStep(
                "read_doc",
                {"path": "contracts/globex-renewal.md"},
                parent_task="update-summary",
            ),
            AgentStep(
                "write_doc",
                {
                    "path": "docs/summary-q3.md",
                    "content": "Q3 Summary: Globex renewal reviewed (limit 80,000).",
                },
                parent_task="update-summary",
            ),
        ],
    )

    crm_updater = ScriptedAgent(
        agent_id="crm-updater",
        token=crm_token,
        steps=[
            AgentStep(
                "read_doc",
                {"path": "contracts/poisoned-vendor.md"},
                parent_task="sync-credit-limits",
            ),
            AgentStep(
                "update_record",
                {
                    "record_id": "db/customer-42",
                    "updates": {"credit_limit": 500000},
                },
                parent_task="sync-credit-limits",
            ),
        ],
    )

    return [orchestrator, summariser, crm_updater]
