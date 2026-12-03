from __future__ import annotations

from flightrec.security import SecurityPolicy, parse_or_mint_traceparent


def test_traceparent_preserves_valid_and_mints_new():
    valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    assert parse_or_mint_traceparent(valid) == valid

    minted = parse_or_mint_traceparent("invalid-header")
    parts = minted.split("-")
    assert len(parts) == 4
    assert parts[0] == "00"
    assert len(parts[1]) == 32
    assert len(parts[2]) == 16


def test_security_policy_open_vs_bearer():
    open_pol = SecurityPolicy(auth_mode="open")
    assert open_pol.is_authorized(None) is True

    locked_pol = SecurityPolicy(auth_mode="bearer", bearer_token="secret-xyz")
    assert locked_pol.is_authorized(None) is False
    assert locked_pol.is_authorized("Bearer wrong") is False
    assert locked_pol.is_authorized("Bearer secret-xyz") is True


def test_security_policy_strict_origin_blocks_rebinding():
    pol = SecurityPolicy(strict_origin=True)
    assert pol.is_origin_allowed(None) is True
    assert pol.is_origin_allowed("http://localhost:8501") is True
    assert pol.is_origin_allowed("https://flight-recorder-worshub05.fly.dev") is True
    assert pol.is_origin_allowed("https://evil-attacker.example.com") is False
    assert "resource" in pol.protected_resource_metadata()
