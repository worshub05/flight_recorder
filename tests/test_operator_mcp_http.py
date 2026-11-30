from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from pathlib import Path
from typing import Any

import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from flightrec.operator_server import create_operator_asgi_app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _parse_tool_json(result: Any) -> dict[str, Any]:
    assert not result.is_error, f"Unexpected MCP tool error: {result}"
    assert result.content, "Expected non-empty content from MCP tool"
    text = getattr(result.content[0], "text", "")
    return json.loads(text)


async def _drive_full_judge_story(mcp_url: str) -> None:
    async with streamable_http_client(mcp_url) as (read_stream, write_stream):  # noqa: SIM117
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()

            # 1. Verify all 10 judge tools are exposed without authentication
            listed = await session.list_tools()
            tool_names = {t.name for t in listed.tools}
            expected_tools = {
                "list_agents",
                "get_action_log",
                "get_alerts",
                "quarantine_agent",
                "rollback_agent",
                "release_agent",
                "get_system_health",
                "run_scenario",
                "get_scenario_status",
                "reset_demo_data",
            }
            assert expected_tools.issubset(tool_names)

            # 2. Initial health and agent listing
            health = _parse_tool_json(await session.call_tool("get_system_health", {}))
            assert health["status"] == "healthy"
            assert health["chain_valid"] is True

            agents_before = _parse_tool_json(await session.call_tool("list_agents", {}))
            assert len(agents_before["agents"]) == 4

            # 3. Run prompt-injection scenario and verify job status + alert + containment
            scen = _parse_tool_json(
                await session.call_tool(
                    "run_scenario", {"scenario": "prompt_injection", "wait": True}
                )
            )
            assert scen["ok"] is True
            assert scen["status"] == "completed"
            job_status = _parse_tool_json(
                await session.call_tool(
                    "get_scenario_status", {"job_id": scen["job_id"]}
                )
            )
            assert job_status["status"] == "completed"

            alerts = _parse_tool_json(await session.call_tool("get_alerts", {}))
            assert alerts["alert_count"] >= 1
            assert alerts["alerts"][0]["agent_id"] == "crm-updater"

            log_res = _parse_tool_json(
                await session.call_tool(
                    "get_action_log", {"agent_id": "crm-updater", "since_seq": 0}
                )
            )
            assert log_res["count"] >= 3

            # 4. Quarantine notifier to hold while siblings keep working
            q_res = _parse_tool_json(
                await session.call_tool(
                    "quarantine_agent",
                    {
                        "agent_id": "notifier",
                        "grade": "hold",
                        "reason": "Hold outbound notifications during audit",
                    },
                )
            )
            assert q_res["ok"] is True
            assert q_res["status"] == "hold"

            # 5. Dry-run and apply rollback for crm-updater
            rb_dry = _parse_tool_json(
                await session.call_tool(
                    "rollback_agent", {"agent_id": "crm-updater", "dry_run": True}
                )
            )
            assert rb_dry["ok"] is True
            assert rb_dry["dry_run"] is True

            rb_apply = _parse_tool_json(
                await session.call_tool(
                    "rollback_agent", {"agent_id": "crm-updater", "dry_run": False}
                )
            )
            assert rb_apply["ok"] is True
            assert rb_apply["dry_run"] is False

            # 6. Release crm-updater (plus double-release edge case)
            rel_1 = _parse_tool_json(
                await session.call_tool("release_agent", {"agent_id": "crm-updater"})
            )
            assert rel_1["ok"] is True
            assert rel_1["status"] == "running"

            rel_2 = _parse_tool_json(
                await session.call_tool("release_agent", {"agent_id": "crm-updater"})
            )
            assert rel_2["ok"] is True
            assert "already running" in rel_2["note"]

            # 7. Plain-words errors for unknown inputs (never crash or hang)
            bad_agent = _parse_tool_json(
                await session.call_tool("quarantine_agent", {"agent_id": "ghost-bot"})
            )
            assert bad_agent["ok"] is False
            assert "No agent named 'ghost-bot'" in bad_agent["error"]

            # 8. Reset demo data archives old journal and starts clean
            reset_res = _parse_tool_json(await session.call_tool("reset_demo_data", {}))
            assert reset_res["ok"] is True
            assert reset_res["seed_keys"] == 8

            health_after = _parse_tool_json(
                await session.call_tool("get_system_health", {})
            )
            assert health_after["status"] == "healthy"
            assert health_after["agents_by_state"]["terminated"] == []


def test_operator_mcp_streamable_http_end_to_end(tmp_path: Path) -> None:
    port = _find_free_port()
    app, controller = create_operator_asgi_app(
        run_dir=tmp_path / "op_run", run_id="http-judge-test"
    )
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    try:
        deadline = time.time() + 5.0
        while not server.started and time.time() < deadline:
            time.sleep(0.02)
        assert server.started is True

        asyncio.run(_drive_full_judge_story(f"http://127.0.0.1:{port}/mcp"))
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        controller.close()
