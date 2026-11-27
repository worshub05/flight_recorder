import pytest

from flightrec.tokens import (
    TokenExpiredError,
    TokenForgedError,
    TokenIssuer,
    TokenReadOnlyError,
    TokenRevokedError,
)


def test_token_round_trip_and_scopes() -> None:
    issuer = TokenIssuer("super-secret-key")
    token = issuer.mint(
        "crm-updater",
        ["read_doc:contracts/*", "update_record:db/customer-*"],
        ttl_seconds=60,
        now=1000.0,
    )

    payload = issuer.verify(token, now=1010.0)
    assert payload.agent_id == "crm-updater"
    assert payload.allows("read_doc", "contracts/acme-msa.md")
    assert payload.allows("update_record", "db/customer-42")
    assert not payload.allows("delete_doc", "contracts/acme-msa.md")
    assert not payload.allows("update_record", "db/admin-1")


def test_forged_token_rejected() -> None:
    issuer = TokenIssuer("super-secret-key")
    token = issuer.mint("summariser", ["read_doc:contracts/*"], now=1000.0)
    # Tamper with the payload part before the dot
    payload_part, sig_part = token.split(".", 1)
    tampered = f"{payload_part[:-2]}AA.{sig_part}"

    with pytest.raises(TokenForgedError):
        issuer.verify(tampered, now=1005.0)


def test_wrong_key_rejected() -> None:
    issuer_a = TokenIssuer("key-a")
    issuer_b = TokenIssuer("key-b")
    token = issuer_a.mint("summariser", ["read_doc:*"], now=1000.0)

    with pytest.raises(TokenForgedError) as exc_info:
        issuer_b.verify(token, now=1005.0)
    assert exc_info.value.agent_id == "summariser"


def test_expired_token_still_names_agent() -> None:
    issuer = TokenIssuer("super-secret-key")
    token = issuer.mint("notifier", ["send_email:*"], ttl_seconds=10, now=1000.0)

    with pytest.raises(TokenExpiredError) as exc_info:
        issuer.verify(token, now=1015.0)
    assert exc_info.value.agent_id == "notifier"
    assert "notifier" in str(exc_info.value)


def test_revoked_agent_rejected_and_named() -> None:
    issuer = TokenIssuer("super-secret-key")
    token = issuer.mint("crm-updater", ["update_record:db/customer-*"], now=1000.0)
    issuer.revoke("crm-updater")

    with pytest.raises(TokenRevokedError) as exc_info:
        issuer.verify(token, now=1005.0)
    assert exc_info.value.agent_id == "crm-updater"


def test_read_only_agent_allows_reads_and_blocks_writes() -> None:
    issuer = TokenIssuer("super-secret-key")
    token = issuer.mint(
        "notifier",
        ["read_doc:docs/*", "delete_doc:docs/*"],
        now=1000.0,
    )
    issuer.set_read_only("notifier", True)

    # Reading still works
    payload = issuer.verify(token, is_write=False, now=1005.0)
    assert payload.agent_id == "notifier"

    # Writing is blocked and still names the agent
    with pytest.raises(TokenReadOnlyError) as exc_info:
        issuer.verify(token, is_write=True, now=1005.0)
    assert exc_info.value.agent_id == "notifier"

    # Resuming restores write access
    issuer.resume("notifier")
    issuer.verify(token, is_write=True, now=1006.0)
