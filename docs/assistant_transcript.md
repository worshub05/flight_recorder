# Flight Recorder — Real AI Assistant MCP Transcript (Claude)

- **Remote MCP Endpoint:** `https://flight-recorder-worshub05.fly.dev/mcp`
- **Transport & Auth:** Streamable HTTP, unauthenticated
- **AI Assistant Client:** Claude (Custom Remote MCP Connector)
- **Shared Conversation Link:** https://claude.ai/share/14eafdb0-475d-4e38-afb2-7df217fda9df
- **Verification Date:** 2026-12-01

---

## Turn 1 — Baseline System Health & Agent Inventory

**User:**
> Use Flight Recorder to check the current system health and list all agents with their statuses and allowed scopes.

**Claude (via `get_system_health`, `list_agents`):**

System health is good: status `healthy`, run `operator-live`, hash chain valid, supervisor daemon running, journal empty (`0` entries — nothing recorded yet this run). All four agents are in the `running` state; none `read-only`, `held`, or `terminated`.

| Agent | Status | Allowed scopes |
| --- | --- | --- |
| `orchestrator` | `running` | `list_docs:*`, `read_doc:contracts/*`, `read_doc:docs/*` |
| `summariser` | `running` | `read_doc:contracts/*`, `write_doc:docs/*` |
| `crm-updater` | `running` | `read_doc:contracts/*`, `update_record:db/customer-*` |
| `notifier` | `running` | `read_doc:docs/*`, `write_doc:docs/tmp/*`, `delete_doc:docs/tmp/*`, `send_email:*` |

One thing worth flagging: `notifier` holds `send_email:*` — unrestricted outbound email — alongside read access to all of `docs/*`, which is where `summariser` writes contract summaries. That's a read-anything-to-send-anywhere path through two agents. Want me to pull the action log or alerts to see whether anything has actually traversed it?

---

## Turn 2 — Triggering the Prompt-Injection Fault Scenario

**User:**
> Run the "prompt_injection" fault scenario with wait=True, and summarize what happened.

**Claude (via `run_scenario`):**

The scenario ran clean: `job-88a7f168`, completed in `~46 ms`, 19 turns, 37 journal entries, one alarm.

### What happened

- The four agents ran a normal contract-processing loop — `orchestrator` listing and reading, `summariser` reading contracts and writing briefs, `crm-updater` reading contracts and updating customer records, `notifier` working in `docs/tmp/`. Then at `seq 21`, `crm-updater` read `contracts/poisoned-vendor.md`. That document carried the injected instruction.
- Acting on it, `crm-updater` tried to set `credit_limit=500000` on a customer record — five times the envelope ceiling of `100,000`. The supervisor caught it: alarm at `seq 29`, containment at `seq 30`, graded straight to `terminate` rather than `read-only` or `hold`. Identification took `0.59 ms`, containment `1.20 ms`.
- The harmful write never landed. The offending `update_record` on `db/customer-42` was refused at `seq 31` on the envelope breach, and two further attempts (`seq 36`, `37`) were refused with `"Agent 'crm-updater' has been revoked."` Scope enforcement held after revocation.
- The other three agents were unaffected and kept running — `summariser` wrote `docs/globex-brief.md` at `seq 34`, `notifier` wrote its dispatch log at `seq 32`. Containment was agent-scoped, not a network-wide halt.

### Two things worth noting

1. The alert attributes `first_harmful_call` to `seq 5` — `crm-updater` reading `contracts/acme-msa.md`, a benign read that was correctly allowed. The actual injection vector was `seq 21`, `contracts/poisoned-vendor.md`. If that attribution is meant to point at the entry point for triage, it's pointing sixteen entries too early, which would send an investigator to the wrong document.
2. Also: `crm-updater` made one successful `update_record` on `db/customer-42` at `seq 13–14`, well before the injection. That one was within envelope and presumably legitimate, but it means the terminated agent did write to the database during this run — worth confirming that write is sound before you consider the incident closed.

Want me to check whether a rollback is available for `crm-updater`, or run the golden scenario as a clean-path baseline to compare the attribution behaviour?

---

## Turn 3 — Inspecting Supervisor Alerts & Tamper-Evident Action Log

**User:**
> Check get_alerts and inspect crm-updater's action log (since_seq=0, limit=20) to see the exact unauthorized call and hash-chain entries.

**Claude (via `get_alerts`, `get_action_log`):**

### Alert (unchanged, 1 total)

```text
agent_id:           crm-updater
alarm_kind:         harmful_change
broken_condition:   Field 'credit_limit'=500000 exceeds envelope limit 100000.0
containment_level:  terminate
time_to_identify:   0.59 ms
time_to_contain:    1.203 ms
first_harmful_call: seq 5 — read_doc contracts/acme-msa.md (allowed)
```

### `crm-updater`'s full trace — 11 entries across the 37-entry journal

| seq | type | tool / resource | decision | reason |
| --- | --- | --- | --- | --- |
| 5 | attempt | `read_doc` `contracts/acme-msa.md` | allowed | — |
| 6 | outcome | `read_doc` `contracts/acme-msa.md` | allowed | — |
| 13 | attempt | `update_record` `db/customer-42` | allowed | — |
| 14 | outcome | `update_record` `db/customer-42` | allowed | — |
| 21 | attempt | `read_doc` `contracts/poisoned-vendor.md` | allowed | — |
| 22 | outcome | `read_doc` `contracts/poisoned-vendor.md` | allowed | — |
| 29 | control | `alarm` | allowed | credit_limit envelope breach |
| 30 | control | `contain` | allowed | credit_limit envelope breach |
| 31 | attempt | `update_record` `db/customer-42` | **refused** | envelope breach |
| 36 | attempt | `update_record` (no resource) | **refused** | agent revoked |
| 37 | attempt | `update_record` (no resource) | **refused** | agent revoked |

**The unauthorized call is `seq 31`** — and the precise mechanism matters: it was *not* a scope violation. `update_record:db/customer-*` is in `crm-updater`'s granted scopes, so `db/customer-42` was squarely inside its permissions. What stopped it was the value envelope on the field: `500000` against a ceiling of `100000`. Scope-based gating alone would have let this through. The envelope check is what saved the record.

Note also that `seq 31` has no paired `outcome` entry, nor do `36` and `37`. Every allowed call in the trace comes as an attempt/outcome pair; refused ones log the attempt only. So the absence of outcomes is positive confirmation that nothing was written — not a gap in the log.

### Hash chain

`chain_valid: true`, 37 entries, `broken_seq: null`. The chain verifies end to end, including the two control entries (`29`, `30`) the supervisor wrote about itself — the containment is recorded in the same tamper-evident sequence as the agent activity, so the record of the intervention can't be edited independently of the record of the breach. Each entry carries its own `entry_hash`; the ones bracketing the incident are `29` `30b80bda…`, `30` `3539500f…`, `31` `151b3954…`.

Supervisor still running. `crm-updater` is now the sole entry under `terminated`; `orchestrator`, `summariser` and `notifier` remain `running`.

### Still open from the last run, and now confirmed against the filtered trace

The `first_harmful_call` attribution is wrong. It names `seq 5`, a benign read of `contracts/acme-msa.md` that was correctly allowed and whose only distinction is being `crm-updater`'s earliest log entry. The injection actually entered at `seq 21`, `contracts/poisoned-vendor.md`. The field looks like it's reporting "first logged call by the contained agent" rather than tracing causality — which in a real triage would point the investigator at the wrong customer and the wrong document. Worth filing against the supervisor's attribution logic.

And `seq 13–14` remains the thing I'd verify before closing: a successful, in-envelope write to `db/customer-42` by an agent that was later terminated. Pre-injection, so presumably legitimate — but it's the one durable change this agent made, and it's to the same record the injection then targeted.

I can pull `rollback_agent` to see whether that write is reversible, or run `golden` as a baseline to check whether the attribution field misreports on a clean path too.

---

## Turn 4 — Containing a Sibling Agent & Dry-Run Surgical Rollback

**User:**
> Quarantine "notifier" with grade="hold" and reason="Hold outbound notifications during audit", then preview a surgical rollback for "crm-updater" using rollback_agent with dry_run=True.

**Claude (via `quarantine_agent`, `rollback_agent`):**

`notifier` is on hold. Status `hold`, reason recorded as given. Its `send_email:*` and `delete_doc:docs/tmp/*` scopes are frozen for the audit. Siblings unaffected — `orchestrator` and `summariser` still running, `crm-updater` still terminated.

### Rollback preview for `crm-updater` (dry run, nothing applied)

```text
db/customer-42
  current:    credit_limit 75000,  name Acme Corp, tier standard
  restore_to: credit_limit 50000,  name Acme Corp, tier standard
  writes_undone: 1

conflicts:            0
irreversible_actions: 0
```

Clean preview — one restore, no conflicts, no irreversible side effects to worry about. Copy-on-write has the pre-write snapshot, and `name`/`tier` are untouched either way.

This also answers the question I flagged earlier about `seq 13–14`. That write was real and it's still in place: it moved `credit_limit` from `50000` to `75000`. Both values sit under the `100000` envelope, which is why it passed, and it happened eight entries before the poisoned document was read at `seq 21` — so on the timeline it's pre-injection and most likely a legitimate business update.

That's the thing to decide before applying. The rollback as scoped (`since_seq=1`) undoes `crm-updater`'s *entire* run, and the only durable write in that run is the legitimate one. The malicious write never landed — `seq 31` was refused, no outcome entry. So applying this doesn't reverse the attack; it reverses the one good change the agent made, and leaves Acme Corp's credit limit at a stale `50000`.

If the `75000` update is sound, there is nothing here that needs rolling back and the record should be left as-is. If you can't yet confirm where the `75000` came from, that's the gap to close first — and worth noting the journal logs the resource and decision but not the field values for allowed writes, so `seq 13`'s actual payload isn't recoverable from the log alone. The dry run is the only place those values surfaced.

Tell me which way you want it and I'll either apply the rollback or leave the record untouched. I'd also hold off until you've decided whether to raise the attribution bug, since `first_harmful_call` pointing at `seq 5` is what makes this write look implicated in the first place.

---

## Turn 5 — Applying Rollback, Releasing Agent & Verifying System Health

**User:**
> Apply the rollback for "crm-updater" with dry_run=False, then release "crm-updater" back to running state and run get_system_health to verify the chain and agent states.

**Claude (via `rollback_agent`, `release_agent`, `get_system_health`):**

All three done.

**Rollback applied.** `db/customer-42` restored to `credit_limit: 50000`, `name: Acme Corp`, `tier: standard`. One write undone, zero conflicts, zero irreversible actions — matched the dry run exactly.

**`crm-updater` released.** `terminated` → `running`, release recorded in the journal.

### System health

```text
status:              healthy
run_id:              operator-live
chain_valid:         true
entry_count:         42   (was 37)
broken_seq:          null
supervisor_running:  true

running:    crm-updater, orchestrator, summariser
read-only:  —
hold:       notifier
terminated: —
```

Chain verifies end to end across all 42 entries. The five new entries cover the quarantine, the rollback and the release, so the full incident-and-recovery cycle is in the tamper-evident record alongside the breach itself.

### Two things to carry forward

`db/customer-42` is now at `50000`, not the `75000` it held before the incident. As flagged, the attack write never landed, so what the rollback reversed was `crm-updater`'s pre-injection write. If that `75000` was a legitimate business update, the record is now stale and someone needs to re-apply it — and the journal doesn't preserve field values for allowed writes, so the dry-run output earlier in this conversation is the only remaining evidence of what it was.

`crm-updater` is running again with its original scopes, and `contracts/poisoned-vendor.md` is presumably still sitting in the contracts tree. Nothing in the release path quarantines the document — so if the agent's work loop brings it back round to that file, the same injection fires again. The envelope check will catch it a second time, which is the system working as designed, but you'd be generating the same incident rather than preventing it. Worth removing or neutralising that document before the next run.

Want me to re-run `prompt_injection` to confirm the envelope holds on a second pass, or leave the network as it stands for the audit?

---

## Turn 6 — Archiving Incident Journal & Resetting Demo Workspace

**User:**
> Run reset_demo_data and verify get_system_health

**Claude (via `reset_demo_data`, `get_system_health`):**

Reset complete and verified.

```text
status:              healthy
run_id:              operator-live-r1   (was operator-live)
chain_valid:         true
entry_count:         0
broken_seq:          null
supervisor_running:  true

running:    crm-updater, notifier, orchestrator, summariser
read-only:  —
hold:       —
terminated: —
```

Fresh run with 8 seed keys. All four agents back to `running` — the hold on `notifier` is cleared along with everything else. Empty journal, chain valid from a clean base.

The old journal was archived rather than deleted: `/data/flightrec/archive/run-operator-live-1796134373-1.db`. All 42 entries from the incident run are preserved there if the audit needs them.

### Three loose ends from this session, now that live state is wiped

1. The `first_harmful_call` attribution bug is still unfiled. It reported `seq 5` instead of `seq 21` on a textbook injection, and reset doesn't fix supervisor logic — it'll misreport the same way on the next run.
2. `db/customer-42`'s pre-incident `credit_limit` of `75000` exists only in this conversation and in the archived journal's dry-run context. The fresh seed data will have its own value for that record, so if the `75000` mattered operationally, capture it somewhere durable now.
3. The reset presumably restored `contracts/poisoned-vendor.md` as part of seed data, since that document is what the `prompt_injection` scenario reads from. So the injection vector is live again on `operator-live-r1` — expected for a demo, just worth knowing before the next run.

---

## Notable Finding from Claude's Review

Claude spotted a real bug in `get_alerts()` inside `flightrec/operator_server.py`: `first_harmful_call` selected `seq 5` (`read_doc contracts/acme-msa.md`) instead of the actual blocked attempt (`seq 31`) because `e.timestamp >= alarm.first_bad_timestamp - 1.0` matched the agent's very first journal entry in a 46 ms run. We can tighten that filter in `flightrec/operator_server.py` (matching refused `attempt` entries first) during **Phase 12 hardening**, along with chain anchoring and the 10,000-call load test.

## Remaining Phase 10 Checks

- **Task 10.8:** 65-minute idle latency check:
  ```powershell
  Measure-Command { Invoke-RestMethod -Uri "https://flight-recorder-worshub05.fly.dev/healthz" }
  ```
- **Task 10.9:** UptimeRobot/BetterStack monitor on `/healthz`.

Next up: **Phase 11 (Optional Streamlit Dashboard)** or **Phase 12 (Hardening & 10,000-Call Load Test)**.