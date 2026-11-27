# Flight Recorder — One-Page Design Note

## 1. Scope Format (`tool:resource-prefix`)
Every capability token lists allowed `tool:resource-prefix` patterns:
- `read_doc:contracts/*`
- `write_doc:docs/tmp/*`
- `update_record:db/customer-*`
- `send_email:*`

## 2. The Broker's 7 Steps (In Exact Order)
1. **Verify token:** Check the HMAC signature, expiry time, and whether the agent is revoked or read-only (if invalid, still log the refusal against that `agent_id`).
2. **Resolve tool:** Find the tool in the registry, read its kind (`read`, `write`, or `irreversible`), and extract the target `resource` name from its arguments.
3. **Idempotency check:** Check `(agent_id, idempotency_key)` so a retried call never runs twice.
4. **Scope check:** Confirm the token's `tool:resource-prefix` covers this tool and resource.
5. **Guards:** Run supervisor envelope checks and return `allow`, `deny`, or `hold`.
6. **Snapshot:** If the tool modifies state, lock that single resource and save a copy-on-write snapshot of its current value and version.
7. **Journal and execute:** Write an `attempt` row to SQLite, run the tool, write an `outcome` row, and release the lock.

## 3. Journal Entry Fields
Every row stored in the SQLite journal contains these exact columns:
- `seq`
- `timestamp`
- `run_id`
- `entry_type` (`attempt` | `outcome` | `control`)
- `agent_id`
- `parent_task`
- `tool`
- `resource`
- `args_json`
- `idempotency_key`
- `decision` (`allowed` | `refused` | `held`)
- `reason`
- `snapshot_ref`
- `outcome_json`
- `prev_hash`
- `entry_hash`

## 4. Hooks Part 2 Relies On
- **Guards & Hold Queue:** Pre-call guard callback returning `allow`, `deny`, or `hold`, plus `release(call_id)`, `discard(call_id)`, and `discard_all(agent_id)`.
- **Journal Tailing:** `subscribe(callback)` for in-process listeners and `since(seq)` / `head()` so the supervisor daemon can poll SQLite across processes.
- **Containment State:** Shared database flags `revoke(agent_id)`, `set_read_only(agent_id)`, `hold_agent(agent_id)`, and `resume(agent_id)` enforced by every MCP process.
- **Versioned Snapshots:** State store methods `get_version(resource)` and `restore_snapshot(resource, snapshot_ref)` (including tombstone deletes so deleted keys keep counting versions).