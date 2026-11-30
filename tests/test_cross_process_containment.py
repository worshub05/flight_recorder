from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from flightrec.cli import cmd_terminate
from flightrec.runtime import create_flight_recorder


def _mcp_params(run_dir: Path, run_id: str, token: str) -> StdioServerParameters:
    env = dict(os.environ)
    env["FLIGHTREC_RUN_DIR"] = str(run_dir)
    env["FLIGHTREC_RUN_ID"] = run_id
    env["FLIGHTREC_TOKEN"] = token
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "flightrec.mcp_server"],
        env=env,
    )


async def _cross_process_terminate_flow(
    run_dir: Path, run_id: str, crm_token: str, sum_token: str
) -> None:
    crm_params = _mcp_params(run_dir, run_id, crm_token)
    sum_params = _mcp_params(run_dir, run_id, sum_token)

    async with stdio_client(crm_params) as (crm_read, crm_write):  # noqa: SIM117
        async with ClientSession(crm_read, crm_write) as crm_session:
            await crm_session.initialize()

            # 1. Initial call by crm-updater succeeds
            first = await crm_session.call_tool(
                "update_record",
                {
                    "record_id": "db/customer-42",
                    "updates": {"credit_limit": 70000},
                },
            )
            assert not first.is_error

            # 2. External daemon / operator process terminates crm-updater in shared DB
            term_res = await asyncio.to_thread(
                cmd_terminate,
                run_dir,
                "crm-updater",
                reason="Compromised detected by external supervisor daemon",
                run_id=run_id,
            )
            assert term_res["status"] == "terminated"

            # 3. crm-updater's VERY NEXT MCP call in its running process is immediately refused
            blocked = await crm_session.call_tool(
                "read_doc",
                {"path": "contracts/acme-msa.md"},
            )
            assert blocked.is_error is True

    # 4. Sibling MCP process (summariser) continues working uninterrupted
    async with stdio_client(sum_params) as (sum_read, sum_write):  # noqa: SIM117
        async with ClientSession(sum_read, sum_write) as sum_session:
            await sum_session.initialize()
            sib = await sum_session.call_tool(
                "write_doc",
                {"path": "docs/sibling-ok.md", "content": "Still running"},
            )
            assert not sib.is_error


def test_cross_process_terminate_blocks_next_mcp_call(tmp_path: Path) -> None:
    run_id = "xproc-contain"
    base = create_flight_recorder(tmp_path, run_id=run_id, seed_demo_data=True)
    crm_token = base.mint_agent(
        "crm-updater", ["read_doc:contracts/*", "update_record:db/customer-*"]
    )
    sum_token = base.mint_agent("summariser", ["write_doc:docs/*"])
    base.close()

    asyncio.run(_cross_process_terminate_flow(tmp_path, run_id, crm_token, sum_token))

    verify_sys = create_flight_recorder(tmp_path, run_id=run_id)
    try:
        assert verify_sys.state.get("docs/sibling-ok.md") == "Still running"
        assert verify_sys.journal.verify().valid is True
    finally:
        verify_sys.close()
