from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class TaintNode:
    kind: str  # "kv" | "outbox"
    key: str
    version: int | str
    writer_agent: str
    seq: int


@dataclass
class BlastRadiusReport:
    root_agent: str
    from_seq: int
    tainted_agents: list[str] = field(default_factory=list)
    tainted_keys: list[dict[str, Any]] = field(default_factory=list)
    tainted_outbox_ids: list[str] = field(default_factory=list)
    containment_actions: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_agent": self.root_agent,
            "from_seq": self.from_seq,
            "tainted_agents": self.tainted_agents,
            "tainted_keys": self.tainted_keys,
            "tainted_outbox_ids": self.tainted_outbox_ids,
            "containment_actions": self.containment_actions,
        }


class CausalProvenanceGraph:
    """Tracks cross-agent state mutations and reads to compute surgical cascade rollbacks."""

    def __init__(self) -> None:
        self._writes: list[TaintNode] = []
        # Map (key, version) -> list of (reader_agent, read_seq)
        self._reads_by_state: dict[tuple[str, int | str], list[tuple[str, int]]] = {}
        # Map agent_id -> list of (seq, TaintNode) produced by that agent
        self._outputs_by_agent: dict[str, list[tuple[int, TaintNode]]] = {}

    def record_write(
        self, seq: int, agent_id: str, key: str, version: int | str
    ) -> None:
        node = TaintNode(
            kind="kv", key=key, version=version, writer_agent=agent_id, seq=seq
        )
        self._writes.append(node)
        self._outputs_by_agent.setdefault(agent_id, []).append((seq, node))

    def record_read(
        self, seq: int, agent_id: str, key: str, version: int | str
    ) -> None:
        self._reads_by_state.setdefault((key, version), []).append((agent_id, seq))

    def record_outbox(
        self, seq: int, agent_id: str, action_id: str, target: str = ""
    ) -> None:
        node = TaintNode(
            kind="outbox",
            key=target or action_id,
            version=action_id,
            writer_agent=agent_id,
            seq=seq,
        )
        self._outputs_by_agent.setdefault(agent_id, []).append((seq, node))

    def compute_blast_radius(
        self, root_agent: str, from_seq: int = 0
    ) -> BlastRadiusReport:
        """BFS over causal read/write edges starting from root_agent writes >= from_seq."""
        queue: deque[tuple[str, int]] = deque([(root_agent, from_seq)])
        visited_agent_seq: dict[str, int] = {root_agent: from_seq}
        tainted_kv: dict[tuple[str, int | str], TaintNode] = {}
        tainted_outbox: list[str] = []

        while queue:
            agent, min_seq = queue.popleft()
            for out_seq, node in self._outputs_by_agent.get(agent, []):
                if out_seq < min_seq:
                    continue
                if node.kind == "kv":
                    tainted_kv[(node.key, node.version)] = node
                    for reader_agent, read_seq in self._reads_by_state.get(
                        (node.key, node.version), []
                    ):
                        if read_seq >= out_seq and reader_agent != agent:
                            prev_min = visited_agent_seq.get(reader_agent)
                            if prev_min is None or read_seq < prev_min:
                                visited_agent_seq[reader_agent] = read_seq
                                queue.append((reader_agent, read_seq))
                elif node.kind == "outbox":
                    outbox_id = str(node.version)
                    if outbox_id not in tainted_outbox:
                        tainted_outbox.append(outbox_id)

        downstream_agents = sorted(a for a in visited_agent_seq if a != root_agent)
        return BlastRadiusReport(
            root_agent=root_agent,
            from_seq=from_seq,
            tainted_agents=downstream_agents,
            tainted_keys=[
                {
                    "key": n.key,
                    "version": n.version,
                    "writer_agent": n.writer_agent,
                    "seq": n.seq,
                }
                for n in sorted(tainted_kv.values(), key=lambda x: x.seq)
            ],
            tainted_outbox_ids=tainted_outbox,
            containment_actions={agent: "hold" for agent in downstream_agents},
        )
