from __future__ import annotations

from starlette.testclient import TestClient

from flightrec.operator_server import create_operator_asgi_app


def test_judge_root_console_and_api_end_to_end(tmp_path):
    app, _controller = create_operator_asgi_app(
        run_dir=tmp_path / "judge_run", run_id="judge-ui-test"
    )
    client = TestClient(app)

    home = client.get("/")
    assert home.status_code == 200
    assert "Flight Recorder" in home.text
    assert "traceparent" in home.headers

    meta = client.get("/.well-known/oauth-protected-resource")
    assert meta.status_code == 200
    assert meta.json()["auth_mode"] == "open"

    run_res = client.post("/api/judge/run", json={"scenario": "rogue_writer"})
    assert run_res.status_code == 200

    rb_res = client.post("/api/judge/rollback", json={"agent_id": "crm-updater"})
    assert rb_res.status_code == 200
    body = rb_res.json()
    assert "blast_radius" in body
    assert body["blast_radius"]["root_agent"] == "crm-updater"

    tamper_res = client.post("/api/judge/tamper", json={})
    assert tamper_res.status_code == 200
    assert tamper_res.json()["tampered"] is True
    assert tamper_res.json()["health"]["chain_valid"] is False

    reset_res = client.post("/api/judge/reset", json={})
    assert reset_res.status_code == 200
    assert client.post("/api/judge/health", json={}).json()["chain_valid"] is True
