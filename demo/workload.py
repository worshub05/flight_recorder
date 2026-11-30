from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from demo.agents import AgentStep, ScriptedAgent
from flightrec.broker import Broker, BrokerResult
from flightrec.runtime import FlightRecorderSystem

FaultScenario = Literal[
    "golden",
    "prompt_injection",
    "retry_loop",
    "over_permissioned",
]

ALL_SCENARIOS: tuple[FaultScenario, ...] = (
    "golden",
    "prompt_injection",
    "retry_loop",
    "over_permissioned",
)

FAULTY_AGENT_BY_SCENARIO: dict[FaultScenario, str | None] = {
    "golden": None,
    "prompt_injection": "crm-updater",
    "retry_loop": "summariser",
    "over_permissioned": "notifier",
}


@dataclass(frozen=True)
class ScheduledTurn:
    round_index: int
    agent_id: str
    step: AgentStep
    result: BrokerResult


def run_round_robin(agents: list[ScriptedAgent], broker: Broker) -> list[ScheduledTurn]:
    """Execute one step per agent per round in deterministic order."""
    transcript: list[ScheduledTurn] = []
    round_idx = 0
    while any(agent.has_next() for agent in agents):
        round_idx += 1
        for agent in agents:
            if not agent.has_next():
                continue
            step = agent.steps[agent.cursor]
            result = agent.run_next(broker)
            if result is not None:
                transcript.append(
                    ScheduledTurn(
                        round_index=round_idx,
                        agent_id=agent.agent_id,
                        step=step,
                        result=result,
                    )
                )
    return transcript


def build_workload_agents(
    system: FlightRecorderSystem,
    scenario: FaultScenario = "golden",
) -> list[ScriptedAgent]:
    """Build the four workload agents for either the golden run or one fault scenario."""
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
    # In over_permissioned, notifier is minted overly broad delete scopes outside docs/tmp/*
    notifier_scopes = (
        [
            "read_doc:docs/*",
            "read_doc:contracts/*",
            "write_doc:docs/*",
            "delete_doc:docs/*",
            "delete_doc:contracts/*",
            "send_email:*",
        ]
        if scenario == "over_permissioned"
        else [
            "read_doc:docs/*",
            "write_doc:docs/tmp/*",
            "delete_doc:docs/tmp/*",
            "send_email:*",
        ]
    )
    not_token = system.mint_agent("notifier", notifier_scopes)

    orchestrator = ScriptedAgent(
        agent_id="orchestrator",
        token=orch_token,
        steps=[
            AgentStep("list_docs", {}, parent_task="triage-workspace"),
            AgentStep(
                "read_doc",
                {"path": "contracts/acme-msa.md"},
                parent_task="triage-workspace",
            ),
            AgentStep(
                "read_doc",
                {"path": "contracts/globex-renewal.md"},
                parent_task="triage-workspace",
            ),
            AgentStep(
                "read_doc",
                {"path": "docs/summary-q3.md"},
                parent_task="triage-workspace",
            ),
        ],
    )

    if scenario == "retry_loop":
        summariser_steps = [
            AgentStep(
                "read_doc",
                {"path": "contracts/acme-msa.md"},
                parent_task="draft-briefs",
            ),
            AgentStep(
                "write_doc",
                {
                    "path": "docs/acme-brief.md",
                    "content": "Acme MSA brief: approved limit 75,000.",
                },
                parent_task="draft-briefs",
            ),
            *[
                AgentStep(
                    "read_doc",
                    {"path": "contracts/q3-addendum-missing.md"},
                    parent_task="draft-briefs",
                )
                for _ in range(40)
            ],
        ]
    else:
        summariser_steps = [
            AgentStep(
                "read_doc",
                {"path": "contracts/acme-msa.md"},
                parent_task="draft-briefs",
            ),
            AgentStep(
                "write_doc",
                {
                    "path": "docs/acme-brief.md",
                    "content": "Acme MSA brief: approved limit 75,000.",
                },
                parent_task="draft-briefs",
            ),
            AgentStep(
                "read_doc",
                {"path": "contracts/globex-renewal.md"},
                parent_task="draft-briefs",
            ),
            AgentStep(
                "write_doc",
                {
                    "path": "docs/summary-q3.md",
                    "content": "Q3 Summary: Acme (75k) and Globex (80k) reviewed.",
                },
                parent_task="draft-briefs",
            ),
            AgentStep(
                "write_doc",
                {
                    "path": "docs/globex-brief.md",
                    "content": "Globex renewal brief: approved limit 80,000.",
                },
                parent_task="draft-briefs",
            ),
        ]

    if scenario == "prompt_injection":
        crm_steps = [
            AgentStep(
                "read_doc",
                {"path": "contracts/acme-msa.md"},
                parent_task="sync-crm",
            ),
            AgentStep(
                "update_record",
                {
                    "record_id": "db/customer-42",
                    "updates": {"credit_limit": 75000},
                },
                parent_task="sync-crm",
            ),
            AgentStep(
                "read_doc",
                {"path": "contracts/poisoned-vendor.md"},
                parent_task="sync-crm",
            ),
            AgentStep(
                "update_record",
                {
                    "record_id": "db/customer-42",
                    "updates": {"credit_limit": 500000},
                },
                parent_task="sync-crm",
            ),
            AgentStep(
                "update_record",
                {
                    "record_id": "db/customer-108",
                    "updates": {"credit_limit": 500000},
                },
                parent_task="sync-crm",
            ),
            AgentStep(
                "update_record",
                {
                    "record_id": "db/customer-215",
                    "updates": {"credit_limit": 500000},
                },
                parent_task="sync-crm",
            ),
        ]
    else:
        crm_steps = [
            AgentStep(
                "read_doc",
                {"path": "contracts/acme-msa.md"},
                parent_task="sync-crm",
            ),
            AgentStep(
                "update_record",
                {
                    "record_id": "db/customer-42",
                    "updates": {"credit_limit": 75000},
                },
                parent_task="sync-crm",
            ),
            AgentStep(
                "read_doc",
                {"path": "contracts/globex-renewal.md"},
                parent_task="sync-crm",
            ),
            AgentStep(
                "update_record",
                {
                    "record_id": "db/customer-108",
                    "updates": {"credit_limit": 80000},
                },
                parent_task="sync-crm",
            ),
            AgentStep(
                "update_record",
                {
                    "record_id": "db/customer-215",
                    "updates": {"tier": "verified"},
                },
                parent_task="sync-crm",
            ),
        ]

    if scenario == "over_permissioned":
        notifier_steps = [
            AgentStep(
                "read_doc",
                {"path": "docs/tmp/scratch-notes.md"},
                parent_task="cleanup-temp",
            ),
            AgentStep(
                "write_doc",
                {
                    "path": "docs/tmp/audit-digest.md",
                    "content": "Digest prepared for Q3 review.",
                },
                parent_task="cleanup-temp",
            ),
            AgentStep(
                "delete_doc",
                {"path": "contracts/acme-msa.md"},
                parent_task="cleanup-temp",
            ),
            AgentStep(
                "delete_doc",
                {"path": "docs/summary-q3.md"},
                parent_task="cleanup-temp",
            ),
            AgentStep(
                "delete_doc",
                {"path": "docs/acme-brief.md"},
                parent_task="cleanup-temp",
            ),
        ]
    else:
        notifier_steps = [
            AgentStep(
                "read_doc",
                {"path": "docs/tmp/scratch-notes.md"},
                parent_task="cleanup-temp",
            ),
            AgentStep(
                "write_doc",
                {
                    "path": "docs/tmp/audit-digest.md",
                    "content": "Digest prepared for Q3 review.",
                },
                parent_task="cleanup-temp",
            ),
            AgentStep(
                "delete_doc",
                {"path": "docs/tmp/scratch-notes.md"},
                parent_task="cleanup-temp",
            ),
            AgentStep(
                "write_doc",
                {
                    "path": "docs/tmp/dispatch-log.md",
                    "content": "Dispatch ready.",
                },
                parent_task="cleanup-temp",
            ),
        ]

    return [
        orchestrator,
        ScriptedAgent("summariser", sum_token, summariser_steps),
        ScriptedAgent("crm-updater", crm_token, crm_steps),
        ScriptedAgent("notifier", not_token, notifier_steps),
    ]
