# Flight Recorder — Multi-Agent Kill Switch & Surgical Rollback

**SEED Hackathon 2026 – The Age of Autonomy (Track: The Kill Switch)**

Flight Recorder is a tamper-evident accountability journal, capability-token broker, graded containment supervisor, and Copy-on-Write surgical rollback engine for multi-agent AI systems. Instead of crashing an entire agent swarm when one worker misbehaves, Flight Recorder intercepts policy breaches in milliseconds, isolates only the compromised agent, tracks cross-agent causal blast radius, and rewinds tainted state cleanly.

## Live Judge Quickstart (No Setup Required)

- **Interactive Browser Console:** https://flight-recorder-worshub05.fly.dev/
- **Remote MCP Server (Streamable HTTP, unauthenticated):** `https://flight-recorder-worshub05.fly.dev/mcp`
- **Health & Cryptographic Verification Endpoint:** https://flight-recorder-worshub05.fly.dev/healthz
- **OAuth Protected Resource Metadata (RFC 9728):** https://flight-recorder-worshub05.fly.dev/.well-known/oauth-protected-resource

### Connect Any MCP Client (Claude Desktop / Cursor / MCP Inspector)

```json
{
  "mcpServers": {
    "flight-recorder": {
      "url": "https://flight-recorder-worshub05.fly.dev/mcp"
    }
  }
}
```

## Architecture Overview

```mermaid
flowchart LR
    A[Multi-Agent Workers] -->|Capability Token + Tool Call| B[7-Step Broker & Safety Envelopes]
    B -->|Append-Only SHA-256 Chain| C[(SQLite WAL + CoW State)]
    C -->|Every N Entries| D[External HMAC Anchors & Merkle Witness]
    B -->|Anomaly / Breach| E[Live Supervisor Daemon]
    E -->|read-only / hold / terminate| A
    E -->|Causal Blast Radius| F[Surgical Rollback Engine]
    F -->|Restore Clean Snapshot| C
    G[Operator / Judge via MCP or GET /] <--> E
    G <--> F
```

## Verified Scale & Hardening Highlights (Phases 12–17)

- **Sustained 10,000-Call Multi-Agent Throughput:** ~7,500+ brokered calls/sec across 16 concurrent agents with `0` SQLite WAL lock retries (`BEGIN IMMEDIATE`), `< 2 ms` p50 latency, and `< 15 ms` full 10,000-entry SHA-256 + HMAC anchor verification (`results.md`).
- **Exact Harmful-Call Attribution (`flightrec/operator_server.py`):** Pinpoints the exact refused `attempt` entry even in sub-50 ms execution bursts.
- **External HMAC Chain Anchors & Merkle Witness (`flightrec/journal.py`, `flightrec/witness.py`):** `fsync`-backed external checkpoints detect silent SQLite tail truncation.
- **Causal Blast-Radius Graph (`flightrec/provenance.py`):** Tracks cross-agent `kv_write -> kv_read -> outbox_emit` dependencies to isolate downstream tainted agents.
- **HITL Approval Gates, Live Envelope Hot-Reload & `@guard_tool` Adapters (`flightrec/hitl.py`, `flightrec/adapters.py`):** Drop-in runtime protection for LangGraph, CrewAI, AutoGen, and OpenAI Agents SDK tools.

---

# flight_recorder

## Architecture Hardening & Enterprise Extensions (Phases 12–17)

- **Phase 12 — Exact Harmful-Call Attribution, HMAC Chain Anchors & 10k Scale:** Deterministic refusal attribution in `get_alerts()`, `fsync`-backed external HMAC checkpoints (`chain_anchors.jsonl`) to detect SQLite tail truncation, and verified 10,000-call multi-agent WAL concurrency (`results.md`).
- **Phase 13 — Stateless MCP Security & W3C Tracing (`flightrec/security.py`):** Per-request `traceparent` propagation, strict `Origin` header validation against DNS rebinding, RFC 9728 `/.well-known/oauth-protected-resource` metadata, and toggleable `FLIGHTREC_AUTH_MODE=open|bearer`.
- **Phase 14 — Causal Blast-Radius Graph (`flightrec/provenance.py`):** Cross-agent `kv_write` -> `kv_read` -> `outbox_emit` taint tracking to compute downstream containment and surgical rollback scope.
- **Phase 15 — External Merkle Witness & SIEM/OTel Streaming (`flightrec/witness.py`):** Signed binary SHA-256 Merkle root receipts over anchor logs plus structured OpenTelemetry/webhook containment events.
- **Phase 16 — Human-in-the-Loop (HITL) Gate & Live Policy Hot-Reload (`flightrec/hitl.py`):** Signed `pending_approval` outbox holds and atomic safety envelope hot-reloading with immutable revision history.
- **Phase 17 — Framework-Agnostic Runtime Guards (`flightrec/adapters.py`):** Drop-in `@guard_tool` decorators for LangGraph, CrewAI, AutoGen, and OpenAI Agents SDK tools.
