# Flight Recorder — Public MCP Hosting & Operations Runbook

## 1. Hosting Architecture (Tasks 10.1–10.3)
- **Host:** Fly.io (`https://<app-name>.fly.dev/mcp`), always-on (`min_machines_running = 1`, `auto_stop_machines = "off"`).
- **Persistent Disk:** 1 GB volume `flightrec_data` mounted at `/data/flightrec`, storing `run.db`, `secret.key`, `envelopes.json`, and `archive/`.
- **Security Posture:** The `/mcp` endpoint is intentionally unauthenticated for jury access, serves synthetic demo data only, and contains **no** LLM API keys or personal secrets. No IP or country blocks are configured.

## 2. Initial Deploy Commands (Task 10.4)
```bash
fly auth login
fly apps create flight-recorder-mcp
fly volumes create flightrec_data --region lhr --size 1 --app flight-recorder-mcp
fly deploy --app flight-recorder-mcp