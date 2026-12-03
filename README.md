# flight_recorder

## Architecture Hardening & Enterprise Extensions (Phases 12–17)

- **Phase 12 — Exact Harmful-Call Attribution, HMAC Chain Anchors & 10k Scale:** Deterministic refusal attribution in `get_alerts()`, `fsync`-backed external HMAC checkpoints (`chain_anchors.jsonl`) to detect SQLite tail truncation, and verified 10,000-call multi-agent WAL concurrency (`results.md`).
- **Phase 13 — Stateless MCP Security & W3C Tracing (`flightrec/security.py`):** Per-request `traceparent` propagation, strict `Origin` header validation against DNS rebinding, RFC 9728 `/.well-known/oauth-protected-resource` metadata, and toggleable `FLIGHTREC_AUTH_MODE=open|bearer`.
- **Phase 14 — Causal Blast-Radius Graph (`flightrec/provenance.py`):** Cross-agent `kv_write` -> `kv_read` -> `outbox_emit` taint tracking to compute downstream containment and surgical rollback scope.
- **Phase 15 — External Merkle Witness & SIEM/OTel Streaming (`flightrec/witness.py`):** Signed binary SHA-256 Merkle root receipts over anchor logs plus structured OpenTelemetry/webhook containment events.
- **Phase 16 — Human-in-the-Loop (HITL) Gate & Live Policy Hot-Reload (`flightrec/hitl.py`):** Signed `pending_approval` outbox holds and atomic safety envelope hot-reloading with immutable revision history.
- **Phase 17 — Framework-Agnostic Runtime Guards (`flightrec/adapters.py`):** Drop-in `@guard_tool` decorators for LangGraph, CrewAI, AutoGen, and OpenAI Agents SDK tools.
