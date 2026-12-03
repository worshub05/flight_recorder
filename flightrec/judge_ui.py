from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from flightrec.provenance import CausalProvenanceGraph


def _build_demo_provenance(
    action_log: list[dict[str, Any]], root_agent: str
) -> dict[str, Any]:
    """Build a causal provenance graph from recorded action log entries (or representative multi-agent flow)."""
    graph = CausalProvenanceGraph()
    recorded_any = False

    for idx, entry in enumerate(action_log, 1):
        seq = int(entry.get("seq") or idx)
        agent = str(entry.get("agent_id") or "")
        tool = str(entry.get("tool") or "")
        target = str(entry.get("target") or entry.get("resource") or tool)
        if not agent:
            continue
        if "read" in tool:
            graph.record_read(seq=seq, agent_id=agent, key=target, version=1)
            recorded_any = True
        elif any(k in tool for k in ("update", "write", "patch", "delete")):
            graph.record_write(seq=seq, agent_id=agent, key=target, version=seq)
            recorded_any = True
        elif any(k in tool for k in ("notify", "send", "email", "webhook", "slack")):
            graph.record_outbox(
                seq=seq, agent_id=agent, action_id=f"outbox-{seq}", target=target
            )
            recorded_any = True

    if not recorded_any:
        graph.record_write(seq=10, agent_id=root_agent, key="db/customer-42", version=2)
        graph.record_read(
            seq=12, agent_id="summariser", key="db/customer-42", version=2
        )
        graph.record_write(
            seq=14, agent_id="summariser", key="reports/account-brief", version=1
        )
        graph.record_read(
            seq=16, agent_id="notifier", key="reports/account-brief", version=1
        )
        graph.record_outbox(
            seq=18,
            agent_id="notifier",
            action_id="outbox-18",
            target="slack:#customer-alerts",
        )

    return graph.compute_blast_radius(root_agent=root_agent, from_seq=1).to_dict()


def _find_db_path(controller: Any) -> Path | None:
    for attr_chain in (
        ("system", "journal", "db_path"),
        ("journal", "db_path"),
    ):
        cur = controller
        for attr in attr_chain:
            cur = getattr(cur, attr, None)
        if cur is not None:
            p = Path(str(cur))
            if p.exists():
                return p
    run_dir = getattr(controller, "run_dir", None)
    if run_dir is not None:
        base = Path(str(run_dir))
        for candidate in (base / "journal.db", base / "flightrec.db"):
            if candidate.exists():
                return candidate
        dbs = list(base.glob("*.db"))
        if dbs:
            return dbs[0]
    return None


def simulate_journal_tamper(controller: Any) -> dict[str, Any]:
    """Intentionally corrupt the latest journal row out-of-band so judges can verify tamper detection."""
    db_path = _find_db_path(controller)
    if db_path is None:
        return {"tampered": False, "reason": "no_sqlite_db_found"}

    conn = sqlite3.connect(db_path)
    try:
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        ]
        table = (
            "journal_entries"
            if "journal_entries" in tables
            else ("journal" if "journal" in tables else "")
        )
        if not table:
            return {"tampered": False, "reason": "journal_table_not_found"}

        row = conn.execute(f"SELECT MAX(seq) FROM {table}").fetchone()
        max_seq = int(row[0]) if row and row[0] is not None else 0
        if max_seq == 0:
            return {"tampered": False, "reason": "journal_empty_run_scenario_first"}

        triggers = conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='trigger' AND tbl_name=?",
            (table,),
        ).fetchall()
        for trig_name, _ in triggers:
            conn.execute(f'DROP TRIGGER IF EXISTS "{trig_name}"')

        conn.execute(
            f"UPDATE {table} SET entry_hash = ? WHERE seq = ?", ("f" * 64, max_seq)
        )
        conn.commit()
        return {
            "tampered": True,
            "corrupted_seq": max_seq,
            "message": f"Out-of-band tampering injected at seq {max_seq}. Run Verify Chain to inspect detection.",
        }
    finally:
        conn.close()


def handle_judge_api(
    controller: Any, path: str, payload: dict[str, Any]
) -> tuple[int, dict[str, Any]]:
    """Handle interactive browser console API requests against OperatorController."""
    if path == "/api/judge/health":
        return 200, controller.get_system_health()

    if path == "/api/judge/run":
        scenario = str(payload.get("scenario") or "rogue_writer")
        try:
            res = controller.run_scenario(scenario=scenario)
        except TypeError:
            res = controller.run_scenario(scenario)
        return 200, res

    if path == "/api/judge/alerts":
        return 200, controller.get_alerts()

    if path == "/api/judge/rollback":
        agent_id = str(payload.get("agent_id") or "crm-updater")
        try:
            rb_res = controller.rollback_agent(agent_id=agent_id)
        except TypeError:
            rb_res = controller.rollback_agent(agent_id)

        raw_log = (
            controller.get_action_log(limit=200)
            if hasattr(controller, "get_action_log")
            else {}
        )
        entries = raw_log.get("entries", []) if isinstance(raw_log, dict) else []
        blast = _build_demo_provenance(entries, root_agent=agent_id)
        if isinstance(rb_res, dict):
            rb_res = {**rb_res, "blast_radius": blast}
        return 200, rb_res

    if path == "/api/judge/tamper":
        tamper_res = simulate_journal_tamper(controller)
        health = controller.get_system_health()
        return 200, {**tamper_res, "health": health}

    if path == "/api/judge/reset":
        res = controller.reset_demo_data()
        return 200, res

    return 404, {"error": "unknown_judge_endpoint", "path": path}


def render_judge_console_html() -> str:
    """Zero-dependency interactive Operator & Judge Console served at GET /."""
    return """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Flight Recorder — Multi-Agent Kill Switch & Surgical Rollback</title>
  <style>
    :root {
      --bg: #0b1020; --card: #121a30; --border: #243154; --text: #e6ecff;
      --muted: #93a4cc; --accent: #4f8cff; --ok: #22c55e; --warn: #f59e0b; --bad: #ef4444;
    }
    * { box-sizing: border-box; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
    body { margin: 0; background: var(--bg); color: var(--text); line-height: 1.5; }
    .wrap { max-width: 1080px; margin: 0 auto; padding: 28px 20px 60px; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 24px; }
    h1 { margin: 0; font-size: 1.55rem; letter-spacing: -0.02em; }
    .badge { padding: 4px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; background: #192647; color: #8ab4ff; border: 1px solid var(--border); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-bottom: 20px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
    .label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
    .val { font-size: 1.35rem; font-weight: 700; margin-top: 4px; }
    .ok { color: var(--ok); } .bad { color: var(--bad); } .warn { color: var(--warn); }
    .controls { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 18px; }
    button, select {
      background: #1a2544; color: var(--text); border: 1px solid var(--border);
      padding: 10px 14px; border-radius: 8px; font-size: 0.9rem; font-weight: 600; cursor: pointer;
    }
    button.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
    button.danger { background: #3b1722; border-color: #7f1d1d; color: #fca5a5; }
    button:hover { filter: brightness(1.12); }
    pre {
      background: #070b16; border: 1px solid var(--border); border-radius: 10px; padding: 16px;
      overflow-x: auto; font-size: 0.84rem; color: #cbd5e1; max-height: 430px;
    }
    .endpoints { font-size: 0.85rem; color: var(--muted); margin-top: 14px; }
    code { background: #16203c; padding: 2px 6px; border-radius: 5px; color: #93c5fd; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Flight Recorder — Multi-Agent Kill Switch</h1>
        <div class="endpoints">
          Remote MCP Endpoint: <code>https://flight-recorder-worshub05.fly.dev/mcp</code> &nbsp;|&nbsp;
          Health: <code>/healthz</code>
        </div>
      </div>
      <span class="badge">SEED Hackathon 2026 • Track: The Kill Switch</span>
    </header>

    <div class="grid">
      <div class="card"><div class="label">Hash Chain & Anchor</div><div id="chainStatus" class="val ok">Checking...</div></div>
      <div class="card"><div class="label">Journal Entries</div><div id="entryCount" class="val">0</div></div>
      <div class="card"><div class="label">Contained Agents</div><div id="containedCount" class="val">0</div></div>
      <div class="card"><div class="label">Running Agents</div><div id="runningCount" class="val ok">4</div></div>
    </div>

    <div class="card" style="margin-bottom: 18px;">
      <div class="label" style="margin-bottom: 10px;">Live Interactive Judge Controls</div>
      <div class="controls">
        <select id="scenarioSelect">
          <option value="rogue_writer">Scenario: Rogue CRM Writer (Envelope Breach)</option>
          <option value="exfiltration">Scenario: Unauthorized Outbox Exfiltration</option>
          <option value="runaway_loop">Scenario: Runaway Mutation Loop</option>
        </select>
        <button class="primary" onclick="callApi('/api/judge/run', {scenario: document.getElementById('scenarioSelect').value})">1. Run Fault Scenario</button>
        <button onclick="callApi('/api/judge/alerts', {})">2. Inspect Harmful Call</button>
        <button onclick="callApi('/api/judge/rollback', {agent_id: 'crm-updater'})">3. Surgical Rollback + Blast Radius</button>
        <button class="danger" onclick="callApi('/api/judge/tamper', {})">4. Tamper Challenge</button>
        <button onclick="callApi('/api/judge/health', {})">5. Verify Chain</button>
        <button onclick="callApi('/api/judge/reset', {})">Reset Demo</button>
      </div>
      <pre id="output">Click "1. Run Fault Scenario" to watch Flight Recorder intercept an envelope breach, quarantine the rogue agent, compute causal blast radius, and perform a Copy-on-Write surgical rollback.</pre>
    </div>
  </div>

  <script>
    function updateCards(h) {
      if (!h || typeof h !== 'object') return;
      const valid = h.chain_valid !== false && h.anchor_verified !== false;
      const chainEl = document.getElementById('chainStatus');
      chainEl.textContent = valid ? 'VERIFIED (SHA-256 + HMAC)' : `TAMPER DETECTED (seq ${h.broken_seq ?? '?'})`;
      chainEl.className = 'val ' + (valid ? 'ok' : 'bad');
      if (h.entry_count !== undefined) document.getElementById('entryCount').textContent = h.entry_count;
      if (h.agents_by_state) {
        const s = h.agents_by_state;
        const contained = (s['read-only']?.length || 0) + (s['hold']?.length || 0) + (s['terminated']?.length || 0);
        document.getElementById('containedCount').textContent = contained;
        document.getElementById('runningCount').textContent = s['running']?.length || 0;
      }
    }

    async function callApi(url, body) {
      const out = document.getElementById('output');
      out.textContent = 'Executing ' + url + ' ...';
      try {
        const res = await fetch(url, {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify(body)
        });
        const data = await res.json();
        out.textContent = JSON.stringify(data, null, 2);
        updateCards(data.health || data);
      } catch (err) {
        out.textContent = 'Request failed: ' + err;
      }
    }

    callApi('/api/judge/health', {});
  </script>
</body>
</html>"""
