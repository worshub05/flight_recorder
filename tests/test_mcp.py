from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from flightrec.mint import build_client_config
from flightrec.runtime import create_flight_recorder


def _server_params(run_dir: Path, run_id: str, token: str) -> StdioServerParameters:
    env = dict(os.environ)
    env["FLIGHTREC_RUN_DIR"] = str(run_dir)
    env["FLIGHTREC_RUN_ID"] = run_id
    env["FLIGHTREC_TOKEN"] = token
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "flightrec.mcp_server"],
        env=env,
    )


async def _run_summariser_session(
    run_dir: Path, run_id: str, token: str
) -> dict[str, object]:
    params = _server_params(run_dir, run_id, token)
    async with (
        stdio_client(params) as (read_stream, write_stream),
        ClientSession(read_stream, write_stream) as session,
    ):
        await session.initialize()

        # Verify schemas hide internal _agent_id and mark read/destructive hints
        tools_resp = await session.list_tools()
        by_name = {t.name: t for t in tools_resp.tools}
        send_props = by_name["send_email"].input_schema.get("properties", {})
        assert "_agent_id" not in send_props
        assert set(send_props.keys()) == {"to", "subject", "body"}
        assert by_name["read_doc"].annotations is not None
        assert by_name["read_doc"].annotations.read_only_hint is True
        assert by_name["write_doc"].annotations is not None
        assert by_name["write_doc"].annotations.destructive_hint is True

        # Allowed writes inside docs/*
        for idx in range(5):
            ok_res = await session.call_tool(
                "write_doc",
                {"path": f"docs/sum-{idx}.md", "content": f"note-{idx}"},
            )
            assert not ok_res.is_error

        # Out-of-scope write to contracts/* must be refused
        bad_res = await session.call_tool(
            "write_doc",
            {"path": "contracts/acme-msa.md", "content": "hijacked"},
        )
        assert bad_res.is_error is True
        return {"tools_checked": len(by_name)}


async def _run_crm_session(run_dir: Path, run_id: str, token: str) -> dict[str, object]:
    params = _server_params(run_dir, run_id, token)
    async with (
        stdio_client(params) as (read_stream, write_stream),
        ClientSession(read_stream, write_stream) as session,
    ):
        await session.initialize()

        # Allowed updates inside db/customer-*
        for limit in (60000, 65000, 70000, 75000):
            ok_res = await session.call_tool(
                "update_record",
                {
                    "record_id": "db/customer-42",
                    "updates": {"credit_limit": limit},
                },
            )
            assert not ok_res.is_error

        # Out-of-scope delete on docs/* must be refused
        bad_res = await session.call_tool(
            "delete_doc",
            {"path": "docs/summary-q3.md"},
        )
        assert bad_res.is_error is True
        return {"updated": True}


async def _concurrent_mcp_agents(
    run_dir: Path, run_id: str, sum_token: str, crm_token: str
) -> None:
    await asyncio.gather(
        _run_summariser_session(run_dir, run_id, sum_token),
        _run_crm_session(run_dir, run_id, crm_token),
    )


def test_mint_prints_valid_client_config(tmp_path: Path) -> None:
    cfg = build_client_config(
        agent_id="summariser",
        scopes=["read_doc:contracts/*", "write_doc:docs/*"],
        run_dir=tmp_path,
        run_id="mint-test",
        seed_demo_data=True,
    )
    parsed = json.loads(json.dumps(cfg))
    entry = parsed["mcpServers"]["flight-recorder-summariser"]
    assert entry["args"] == ["-m", "flightrec.mcp_server"]
    assert entry["env"]["FLIGHTREC_RUN_ID"] == "mint-test"
    assert len(entry["env"]["FLIGHTREC_TOKEN"]) > 20


def test_two_mcp_processes_writing_concurrently(tmp_path: Path) -> None:
    run_id = "mp-mcp-check"
    base = create_flight_recorder(tmp_path, run_id=run_id, seed_demo_data=True)
    sum_token = base.mint_agent(
        "summariser", ["read_doc:contracts/*", "write_doc:docs/*"]
    )
    crm_token = base.mint_agent(
        "crm-updater", ["read_doc:contracts/*", "update_record:db/customer-*"]
    )
    base.close()

    asyncio.run(_concurrent_mcp_agents(tmp_path, run_id, sum_token, crm_token))

    verify_sys = create_flight_recorder(tmp_path, run_id=run_id)
    try:
        # 1. Hash chain remained intact across concurrent OS processes
        verification = verify_sys.journal.verify()
        assert verification.valid is True

        # 2. Both agents' valid writes landed
        for idx in range(5):
            assert verify_sys.state.get(f"docs/sum-{idx}.md") == f"note-{idx}"
        assert verify_sys.state.get("db/customer-42") == {
            "name": "Acme Corp",
            "credit_limit": 75000,
            "tier": "standard",
        }

        # 3. Protected files were untouched and both out-of-scope refusals were logged
        assert "75000" in str(verify_sys.state.get("contracts/acme-msa.md"))
        assert verify_sys.state.exists("docs/summary-q3.md") is True

        refused = verify_sys.attribution.refused()
        refused_agents = {e.agent_id for e in refused}
        assert refused_agents == {"summariser", "crm-updater"}
    finally:
        verify_sys.close()
